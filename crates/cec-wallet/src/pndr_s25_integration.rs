//! One explicit fresh S25 owner IPC flow. The parent supplies fresh signed
//! baseline history and actual private services, then signs one offline suffix
//! for the exact released candidate. No financial verifier token is constructed.
//! All fixture metadata/keys/configuration stay under the private S25 root.
use crate::{
    pndr_api::{self as api, Command, DisplayState, FinancialState, RequestState, Response},
    pndr_owner_runtime::{OwnerRuntimeConfig, OwnerRuntimeHandle, PinnedFile},
    pndr_s17_fixture::{
        Check, EnrollmentRefs, Fixture, Receiver, need, new_dir, read_private, write_private_new,
    },
    pndr_s18_capacity::Owner,
    pndr_send_protection as protection,
    runtime_client::RuntimeClient,
    runtime_ipc::ResponseStatus,
    wallet_store::{
        CurrentState,
        pndr_recovery::{self, PinnedArchiveWorker},
    },
};
use cec_crypto::{pndr_contacts::ContactIssuer, pndr_nd1::Package};
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline";
const AMOUNT: u64 = 500;
const MEMO: &str = "S25 fixed private request";
fn checked<T>(value: std::result::Result<T, impl Sized>, stage: &'static str) -> Check<T> {
    value.map_err(|_| stage)
}
fn wait(path: &Path, seconds: u64) -> Check {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !path.exists() {
        need(Instant::now() < end, "S25_PARENT_HANDOFF_DEADLINE")?;
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}
fn role(name: &str) -> Check<PinnedFile> {
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or("S25_ROLE_ENVIRONMENT")?;
    let sha256_hex = std::env::var(format!("{name}_SHA256")).map_err(|_| "S25_ROLE_ENVIRONMENT")?;
    need(
        path.is_absolute() && api::hex_id(&sha256_hex, 64),
        "S25_ROLE_IDENTITY",
    )?;
    Ok(PinnedFile { path, sha256_hex })
}
fn pin(path: &Path, cap: usize) -> Check<Value> {
    let bytes = read_private(path, cap)?;
    Ok(json!({"path":path,"sha256_hex":hex::encode(Sha256::digest(bytes.as_slice()))}))
}
fn role_value(name: &str) -> Check<Value> {
    let p = role(name)?;
    Ok(json!({"path":p.path,"sha256_hex":p.sha256_hex}))
}
fn json_new(path: &Path, value: &Value) -> Check {
    let raw = Zeroizing::new(checked(
        serde_json::to_vec(value),
        "S25_PRIVATE_CONFIG_ENCODING",
    )?);
    write_private_new(path, &raw)
}
fn marker(f: &Fixture, name: &str) -> Check {
    write_private_new(&f.cases.join(name), b"S25_PRIVATE_PHASE_READY\n")
}
fn phase(stage: &'static str) {
    // Fixed public vocabulary only. No IDs, private paths or payloads.
    println!("S25_PHASE {stage}");
    use std::io::Write;
    let _ = std::io::stdout().flush();
}
fn s25_alice(f: &Fixture, archive: &PinnedArchiveWorker, continuation: bool) -> Check<Owner> {
    use crate::pndr_envelope::DeliveryGrant;
    use crate::pndr_s18_capacity::context;
    use cec_crypto::pndr_nd1::Purpose;
    let root = f.cases.join("alice");
    let mut receiver = if continuation {
        let (wallet, view) = checked(
            crate::pndr_import_history::reopen(
                &root.join("wallet"),
                &root.join("keyring"),
                &f.genesis,
                &root.join("public-pages"),
            ),
            "S25_PRE_COORDINATOR_WALLET_REOPEN",
        )?;
        Receiver { wallet, view, root }
    } else {
        f.fresh_sender("alice")?
    };
    let (status, _, _) = checked(
        receiver.wallet.runtime_status(),
        "S25_PRE_COORDINATOR_STATE",
    )?;
    let (notes, locks) = checked(
        receiver.wallet.store.inspection_notes_and_locks(),
        "S25_PRE_COORDINATOR_NOTES",
    )?;
    need(
        status.active_ordinary == 0
            && status.active_recovery == 0
            && status.intent_count == 0
            && checked(
                receiver.wallet.store.pndr_send_commands(32),
                "S25_PRE_COORDINATOR_SENDS",
            )?
            .is_empty()
            && checked(
                receiver
                    .wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S25_PRE_COORDINATOR_COMMANDS",
            )?
            .is_empty()
            && notes.len() == 1
            && notes[0].value == 700
            && locks.is_empty(),
        "S25_PRE_COORDINATOR_NO_SPENDING",
    )?;
    let expected = f.expected_nf(0, 0, 1)?;
    need(
        notes[0].nullifier == expected
            && receiver
                .wallet
                .pndr_eligible(&mut receiver.view, expected)
                .is_ok(),
        "S25_ORIGINAL_FUNDING_ELIGIBLE",
    )?;
    let original = checked(
        pndr_recovery::joint_enrollment(&mut receiver.wallet.store),
        "S25_ORIGINAL_ENROLLMENT_IDENTITY",
    )?;
    let recovery = receiver.root.join("recovery");
    let backend = recovery.join("original-recovery-backend");
    if continuation {
        need(
            read_private(&receiver.root.join("original"), 160)?.as_slice() == original.0,
            "S25_RETAINED_ORIGINAL_IDENTITY",
        )?;
        read_private(&backend, 16384)?; // Existing backend is retained, never re-enrolled.
    } else {
        write_private_new(&receiver.root.join("original"), &original.0)?;
        new_dir(&recovery)?;
        checked(
            archive.enroll_original(&original, &backend, &recovery),
            "S25_ORIGINAL_RECOVERY_ENROLLMENT",
        )?;
    }
    let ring = checked(
        receiver.wallet.store.pndr_ring(),
        "S25_RETAINED_DELIVERY_RING",
    )?;
    let note_context = context(f, Purpose::Note, 1)?;
    let reference_context = context(f, Purpose::LaterReference, 1)?;
    let note = ring
        .iter()
        .find(|grant| grant.context == note_context.encode().as_slice())
        .ok_or("S25_RETAINED_ROLE1_NOTE")?;
    let reference = ring
        .iter()
        .find(|grant| grant.context == reference_context.encode().as_slice())
        .ok_or("S25_RETAINED_ROLE1_REFERENCE")?;
    let seed = Zeroizing::new(note.seed.ok_or("S25_RETAINED_ROLE1_SEED")?);
    need(
        reference.seed == Some(*seed),
        "S25_RETAINED_ROLE1_SEED_MATCH",
    )?;
    let retained_root = receiver.root.join("role-1-retained-key");
    new_dir(&retained_root)?;
    let existing_key = checked(
        archive.protect_delivery_key(
            &original,
            &backend,
            &note_context,
            &reference_context,
            &seed,
            &retained_root,
        ),
        "S25_PROTECT_ACTUAL_ENROLLED_ROLE1",
    )?;
    need(
        existing_key.delivery_public() == f.raw("delivery-generation-1-public.bin")?.as_slice(),
        "S25_ACTUAL_ENROLLED_ROLE1_PUBLIC",
    )?;
    drop(ring);
    let change_root = receiver.root.join("role-2");
    new_dir(&change_root)?;
    let mut change_seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(change_seed.as_mut());
    let change_key = checked(
        archive.protect_delivery_key(
            &original,
            &backend,
            &context(f, Purpose::Note, 2)?,
            &context(f, Purpose::LaterReference, 2)?,
            &change_seed,
            &change_root,
        ),
        "S25_PROTECT_FRESH_CHANGE_KEY",
    )?;
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        checked(
            receiver.wallet.pndr_enroll_delivery(
                &mut receiver.view,
                &DeliveryGrant::new(*change_seed, context(f, purpose, 2)?),
            ),
            "S25_ENROLL_FRESH_CHANGE_KEY",
        )?;
    }
    checked(
        receiver.wallet.refresh_view(&mut receiver.view),
        "S25_ENROLLMENT_REFRESH",
    )?;
    Owner::from_s25_enrollment(
        receiver,
        original,
        backend,
        [Some(existing_key), Some(change_key)],
    )
}
fn path_blob(raw: &mut Vec<u8>, path: &Path) -> Check {
    let bytes = path.to_str().ok_or("S25_PRIVATE_PATH")?.as_bytes();
    raw.extend((bytes.len() as u32).to_be_bytes());
    raw.extend(bytes);
    Ok(())
}
struct Card {
    root: String,
    bytes: Vec<u8>,
}
fn card(
    f: &Fixture,
    owner: &Owner,
    seed_owner: usize,
    role: u8,
    refs: protection::EnrolledContactReferences,
    name: &str,
    issuer: &ContactIssuer,
) -> Check<Card> {
    let key = owner.key(role)?;
    let checked = f.original_policy_with_issuer(
        seed_owner,
        role,
        key.delivery_public(),
        &EnrollmentRefs {
            recovery_key: key
                .recovery_public()
                .try_into()
                .map_err(|_| "S25_RECOVERY_PUBLIC")?,
            directory: refs.directory,
            arrangement: refs.arrangement,
            policy: refs.policy,
            locator: key.digest(),
        },
        &f.cases.join(name),
        100,
        900,
        issuer,
    )?;
    Ok(Card {
        root: hex::encode(issuer.public_key().contact_exchange_bytes()),
        bytes: checked.signed_bundle().to_vec(),
    })
}
fn verify(client: &RuntimeClient, card: &Card, label: &str) -> Check {
    let output = checked(
        client.contact_payment(Command::VerifyContact {
            root_hex: card.root.clone(),
            label: label.into(),
            history_b64: vec![cec_api::encode(&card.bytes)],
        }),
        "S25_OWNER_CONTACT_IPC",
    )?;
    need(
        matches!(output, Response::Contact { .. }),
        "S25_AUTHENTICATED_CONTACT_VIEW",
    )
}
fn request_floor(path: &Path) -> Check<Value> {
    let raw = read_private(path, 200)?;
    need(raw.len() == 200, "S25_ORIGINAL_REQUEST_FLOOR")?;
    Ok(
        json!({"network_hex":hex::encode(&raw[..32]),"service_hex":hex::encode(&raw[32..64]),
        "namespace_hex":hex::encode(&raw[64..96]),"catalog_hex":hex::encode(&raw[96..128]),
        "config_hex":hex::encode(&raw[128..160]),"count":u64::from_be_bytes(raw[160..168].try_into().map_err(|_|"S25_ORIGINAL_REQUEST_FLOOR")?),
        "tail_hex":hex::encode(&raw[168..200])}),
    )
}
fn configuration(
    f: &Fixture,
    owner: &Owner,
    index: usize,
    own: &Card,
    change: &Card,
    peer: &Card,
    recipient_key: &Path,
    sender_key: &Path,
    authority: &Path,
) -> Check<Value> {
    let base = Path::new(ROOT);
    let service = base.join("p");
    let root = &owner.receiver.root;
    let context = f.genesis.ledger().context();
    let request_kit = service.join(["alice-request-kit", "bob-request-kit"][index]);
    let outgoing_kit = service.join(["bob-request-kit", "alice-request-kit"][index]);
    let mut outgoing = serde_json::Map::new();
    outgoing.insert(peer.root.clone(), pin(&outgoing_kit, 16384)?);
    Ok(json!({
        "schema":"cec-pndr-owner-runtime-v1","owner_root":base,
        "wallet_directory":root.join("wallet"),"keyring_directory":root.join("keyring"),
        "socket":base.join(["a.sock","b.sock"][index]),"open_mode":"unpublished",
        "expected":{"network_hex":hex::encode(context.network),"config_hex":hex::encode(context.config),
            "profile_hex":hex::encode(context.profile),"genesis_hex":hex::encode(f.genesis.ledger().genesis_hash())},
        "own_contact_root_hex":own.root,"own_change_root_hex":change.root,
        "engine_genesis":pin(&f.source.join("engine-genesis.json"),32*1024*1024)?,
        "history_helper":role_value("CEC_PNDR_S17_HISTORY_HELPER")?,"history_blocks":f.source.join("blocks"),
        "public_pages":root.join("public-pages"),"contact_history_worker":role_value("CEC_PNDR_S25_CONTACT_WORKER")?,
        "seal_worker":role_value("CEC_PNDR_S17_SEAL_WORKER")?,
        "services":{"endpoint_root":service,"original":pin(&root.join("original"),160)?,
            "enrollment":pin(&service.join("enrollment"),16384)?,"writer_context":pin(&service.join("writer-context"),40)?,
            "recovery_backend":pin(&owner.backend,16384)?,"clock":base.join("clock"),
            "recipient_key_cipher":pin(recipient_key,65536)?,"sender_key_cipher":pin(sender_key,65536)?,
            "discovery_original":pin(&service.join(["sender-original","recipient-original"][index]),16384)?,
            "discovery_key_cipher":pin(&root.join(["change-key.cipher","receive-key.cipher"][index]),65536)?,
            "archive_worker":role_value("CEC_PNDR_S17_ARCHIVE_WORKER")?,"archive_verifier":role_value("CEC_PNDR_S17_ARCHIVE_VERIFIER")?,
            "envelope_worker":role_value("CEC_PNDR_S17_ENVELOPE_WORKER")?,"provider_worker":role_value("CEC_PNDR_S17_PROVIDER_WORKER")?,"required_until":140},
        "release":{"mode":"offline_fixture","path":f.source.join("offline-hop-0-candidate.bin")},
        "requests":{"signer_worker":role_value("CEC_PNDR_S25_REQUEST_WORKER")?,
            "mailbox_worker":role_value("CEC_PNDR_S25_REQUEST_MAILBOX_WORKER")?,"authority_file":pin(authority,32)?,
            "incoming_kit":pin(&request_kit,16384)?,"outgoing_kits":outgoing,
            "incoming_floor":request_floor(&service.join(format!("request-{index}-floor")))?,"timeout_ms":120000},
        "startup_timeout_seconds":180,"proof_timeout_seconds":1800,"seal_timeout_ms":30000,"history_target":3
    }))
}
fn start(value: &Value) -> Check<OwnerRuntimeHandle> {
    let config: OwnerRuntimeConfig = checked(
        serde_json::from_value(value.clone()),
        "S25_PUBLIC_RUNTIME_CONFIGURATION",
    )?;
    checked(
        OwnerRuntimeHandle::start(config),
        "S25_PUBLIC_OWNER_RUNTIME_START",
    )
}
fn request_view(client: &RuntimeClient, id: &str) -> Option<api::RequestView> {
    match client.contact_payment(Command::InspectRequest {
        request_id: id.into(),
    }) {
        Ok(Response::Request { request }) => Some(request),
        _ => None,
    }
}
fn discover_completion(client: &RuntimeClient) -> Check<bool> {
    // The actual owner queues maintained catalog discovery. It receives no
    // test-supplied object list, note ID, transaction ID or decrypted request.
    let response = checked(
        client.discover_contact_payments(api::MAX_ACTIVITY),
        "S25_DISCOVERY_IPC_ADMISSION",
    )?;
    need(
        matches!(
            response.status,
            ResponseStatus::Accepted
                | ResponseStatus::Observed
                | ResponseStatus::Deferred
                | ResponseStatus::Unknown
        ),
        "S25_DISCOVERY_IPC_STATUS",
    )?;
    // A lost bounded reply says nothing about completion; actual authenticated
    // discovery/state observations below remain mandatory.
    Ok(response.status == ResponseStatus::Observed
        && matches!(response.contact_payment, Some(Response::Discovery { .. })))
}
fn discover(client: &RuntimeClient) -> Check {
    discover_completion(client).map(|_| ())
}
fn final_operation(
    client: &RuntimeClient,
    command: &str,
    end: Instant,
) -> Check<api::ActivityItem> {
    need(Instant::now() < end, "S25_AUTHENTICATED_SENT_DEADLINE")?;
    discover(client)?;
    let mut queries = 0u64;
    let result = (|| -> Check<api::ActivityItem> {
        loop {
            need(Instant::now() < end, "S25_AUTHENTICATED_SENT_DEADLINE")?;
            queries += 1;
            // One discovery only. All subsequent calls reconcile this exact ID.
            if let Ok(Response::Operation { operation }) = client.contact_payment(Command::Query {
                command_id: command.into(),
            }) {
                need(Instant::now() < end, "S25_AUTHENTICATED_SENT_DEADLINE")?;
                if operation.display == DisplayState::Sent
                    && operation.financial == FinancialState::VerifiedFinal
                {
                    return Ok(operation);
                }
            }
            std::thread::sleep(
                Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())),
            );
        }
    })();
    println!(
        "S25_FINAL_OBSERVATION querycalls={queries} completed={}",
        result.is_ok()
    );
    result
}

/// Tail-only reconciliation shares the SAME observation end established before
/// Sent. It never repeats Confirm/Discover or resets a deadline after Unknown.
fn tail_original_query_until(
    client: &RuntimeClient,
    retained: &crate::runtime_client::RetainedCommand,
    command: &str,
    end: Instant,
) -> Check<crate::runtime_ipc::RuntimeResponse> {
    let mut queries = 0u64;
    let mut last = None;
    let result = (|| -> Check<crate::runtime_ipc::RuntimeResponse> {
        loop {
            need(Instant::now() < end, "S25_FINAL_ORIGINAL_QUERY_DEADLINE")?;
            queries += 1;
            match client.query_original(retained) {
                Ok(reply) => {
                    let current = (reply.status, reply.error_code);
                    if last != Some(current) {
                        let closed = checked(
                            serde_json::to_string(
                                &json!({"status":reply.status,"code":reply.error_code}),
                            ),
                            "S25_FINAL_ORIGINAL_QUERY_ENCODING",
                        )?;
                        println!("S25_FINAL_ORIGINAL_QUERY {closed}");
                        last = Some(current);
                    }
                    need(Instant::now() < end, "S25_FINAL_ORIGINAL_QUERY_DEADLINE")?;
                    if reply.status == ResponseStatus::Observed {
                        need(
                            matches!(&reply.contact_payment, Some(Response::Operation { operation })
                            if operation.command_id.as_deref() == Some(command) && operation.transaction_id_hex.is_some()),
                            "S25_FINAL_ORIGINAL_QUERY_BINDING",
                        )?;
                        return Ok(reply);
                    }
                    need(
                        !matches!(
                            reply.status,
                            ResponseStatus::Refused | ResponseStatus::Stopped
                        ),
                        "S25_FINAL_ORIGINAL_QUERY_REFUSED",
                    )?;
                }
                Err(crate::runtime_client::ClientError::UnknownQueryOriginal) => (),
                Err(_) => return Err("S25_FINAL_ORIGINAL_QUERY_CONTEXT"),
            }
            std::thread::sleep(
                Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())),
            );
        }
    })();
    println!(
        "S25_FINAL_ORIGINAL_QUERY querycalls={queries} completed={}",
        result.is_ok()
    );
    result
}

fn run() -> Check {
    let continuation = match std::env::var("CEC_PNDR_S25_PRE_COORDINATOR_CONTINUATION") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "1" => true,
        _ => return Err("S25_CONTINUATION_SELECTOR"),
    };
    let f = if continuation {
        Fixture::load_s25_runtime_pre_coordinator()?
    } else {
        Fixture::load_s25_runtime()?
    };
    let base = Path::new(ROOT);
    let service = base.join("p");
    let archive_pin = role("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let archive_hash = hex::decode(&archive_pin.sha256_hex)
        .map_err(|_| "S25_ARCHIVE_ROLE")?
        .try_into()
        .map_err(|_| "S25_ARCHIVE_ROLE")?;
    let archive = checked(
        PinnedArchiveWorker::pin(&archive_pin.path, archive_hash),
        "S25_ARCHIVE_WORKER_PIN",
    )?;
    let alice = s25_alice(&f, &archive, continuation)?;
    let bob = Owner::new(&f, f.fresh("bob", 2, 3)?, &[1, 2], &archive)?;
    for owner in [&alice, &bob] {
        write_private_new(
            &owner.receiver.root.join("receive-key.cipher"),
            owner.key(1)?.ciphertext(),
        )?;
        write_private_new(
            &owner.receiver.root.join("change-key.cipher"),
            owner.key(2)?.ciphertext(),
        )?;
    }
    let mut plan = b"PNDRS25D\x01\x01".to_vec();
    for path in [
        &service,
        &alice.receiver.root.join("original"),
        &bob.receiver.root.join("original"),
        &base.join("clock"),
        &alice.backend,
    ] {
        path_blob(&mut plan, path)?;
    }
    path_blob(&mut plan, &archive_pin.path)?;
    plan.extend(archive_hash);
    write_private_new(&base.join("coordinator.plan"), &plan)?;
    marker(&f, "originals-ready")?;
    phase("setupready");
    wait(&service.join("bootstrap-ready"), 900)?;
    wait(&base.join("gateways-ready"), 180)?;
    let enrollment = read_private(&service.join("enrollment"), 16384)?;
    let (_, recipient_refs, sender_refs) = checked(
        protection::enrollment_context(&enrollment),
        "S25_REAL_SERVICE_ENROLLMENT",
    )?;
    let alice_issuer = checked(ContactIssuer::generate(), "S25_OWNER_ISSUER")?;
    let bob_issuer = checked(ContactIssuer::generate(), "S25_OWNER_ISSUER")?;
    let alice_change_issuer = checked(ContactIssuer::generate(), "S25_CHANGE_ISSUER")?;
    let bob_change_issuer = checked(ContactIssuer::generate(), "S25_CHANGE_ISSUER")?;
    let alice_card = card(
        &f,
        &alice,
        1,
        1,
        sender_refs,
        "alice-contact",
        &alice_issuer,
    )?;
    let bob_card = card(&f, &bob, 2, 1, recipient_refs, "bob-contact", &bob_issuer)?;
    let alice_change = card(
        &f,
        &alice,
        1,
        2,
        sender_refs,
        "alice-change-contact",
        &alice_change_issuer,
    )?;
    let bob_change = card(
        &f,
        &bob,
        2,
        2,
        recipient_refs,
        "bob-change-contact",
        &bob_change_issuer,
    )?;
    let alice_authority = alice.receiver.root.join("request-authority");
    let bob_authority = bob.receiver.root.join("request-authority");
    write_private_new(
        &alice_authority,
        alice_issuer.export_owner_recovery().owner_recovery_bytes(),
    )?;
    write_private_new(
        &bob_authority,
        bob_issuer.export_owner_recovery().owner_recovery_bytes(),
    )?;
    drop((
        alice_issuer,
        bob_issuer,
        alice_change_issuer,
        bob_change_issuer,
    ));
    let a_config = configuration(
        &f,
        &alice,
        0,
        &alice_card,
        &alice_change,
        &bob_card,
        &bob.receiver.root.join("receive-key.cipher"),
        &alice.receiver.root.join("change-key.cipher"),
        &alice_authority,
    )?;
    let b_config = configuration(
        &f,
        &bob,
        1,
        &bob_card,
        &bob_change,
        &alice_card,
        &bob.receiver.root.join("receive-key.cipher"),
        &bob.receiver.root.join("change-key.cipher"),
        &bob_authority,
    )?;
    drop((alice, bob)); // The public factory opens the single enrolled owner writer.
    json_new(&f.cases.join("alice-owner-initial.json"), &a_config)?;
    json_new(&f.cases.join("bob-owner-initial.json"), &b_config)?;
    let a = start(&a_config)?;
    let b = start(&b_config)?;
    phase("actorsopen");
    let a_client_path = base.join("ca");
    let b_client_path = base.join("cb");
    new_dir(&a_client_path)?;
    new_dir(&b_client_path)?;
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &a_client_path),
        "S25_HEADLESS_CLIENT",
    )?;
    let bc = checked(
        RuntimeClient::open(&base.join("b.sock"), &b_client_path),
        "S25_HEADLESS_CLIENT",
    )?;
    for (client, own, change, peer) in [
        (&ac, &alice_card, &alice_change, &bob_card),
        (&bc, &bob_card, &bob_change, &alice_card),
    ] {
        verify(client, own, "owner receiving identity")?;
        verify(client, change, "owner change")?;
        verify(client, peer, "independently verified contact")?;
    }
    phase("contactsverified");
    // No notification sink is configured. Both requests and payments must be
    // found through the real maintained authenticated catalog worker.
    let creation = checked(bc.new_contact_command_id(), "S25_REQUEST_COMMAND_ID")?;
    let retained_request = checked(
        bc.retain_payment_request(
            creation.clone(),
            alice_card.root.clone(),
            AMOUNT,
            MEMO.into(),
            120,
        ),
        "S25_RETAIN_REQUEST_BEFORE_IPC",
    )?;
    let first = checked(
        bc.deliver_once(&retained_request),
        "S25_CREATE_REQUEST_OWNER_IPC",
    )?;
    need(
        matches!(
            first.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "S25_REQUEST_CREATION_ACCEPTED",
    )?;
    let request_id = match checked(
        bc.query_original(&retained_request),
        "S25_QUERY_CREATED_REQUEST",
    )?
    .contact_payment
    {
        Some(Response::Request { request }) => request.request_id,
        _ => return Err("S25_CREATED_REQUEST_VIEW"),
    };
    phase("requestcreated");
    finish_request_flow(RequestFlow {
        f: &f,
        a_config,
        b_config,
        a,
        b,
        ac,
        bc,
        request_id,
        peer_root: bob_card.root,
        completion_marker: "complete",
    })
}

struct RequestFlow<'a> {
    f: &'a Fixture,
    a_config: Value,
    b_config: Value,
    a: OwnerRuntimeHandle,
    b: OwnerRuntimeHandle,
    ac: RuntimeClient,
    bc: RuntimeClient,
    request_id: String,
    peer_root: String,
    completion_marker: &'static str,
}
/// The original and explicitly selected same-state continuation use the same
/// public request discovery, single confirmation, settlement and readback path.
fn finish_request_flow(flow: RequestFlow<'_>) -> Check {
    let RequestFlow {
        f,
        a_config,
        b_config,
        a,
        b,
        ac,
        bc,
        request_id,
        peer_root,
        completion_marker,
    } = flow;
    let base = Path::new(ROOT);
    let a_client_path = base.join("ca");
    let deadline = Instant::now() + Duration::from_secs(600);
    let incoming = loop {
        // Request intake can commit before the same combined discovery pass
        // finishes its payment catalog work. Quote only after the owner reports
        // actual completion, preserving its ordinary in-flight admission guard.
        need(Instant::now() < deadline, "S25_REQUEST_DISCOVERY_DEADLINE")?;
        let complete = discover_completion(&ac)?;
        need(Instant::now() < deadline, "S25_REQUEST_DISCOVERY_DEADLINE")?;
        if complete {
            if let Some(request) = request_view(&ac, &request_id) {
                break request;
            }
        }
        need(Instant::now() < deadline, "S25_REQUEST_DISCOVERY_DEADLINE")?;
        std::thread::sleep(Duration::from_millis(200));
    };
    phase("requestdiscovered");
    need(
        incoming.amount == AMOUNT
            && incoming.memo == MEMO
            && matches!(incoming.state, RequestState::Pending),
        "S25_AUTHENTICATED_REQUEST_NO_APPROVAL",
    )?;
    need(
        checked(ac.status_details(), "S25_PAYER_STATUS")?.pending_commands == 0,
        "S25_REQUEST_DID_NOT_RESERVE_PAYMENT",
    )?;
    let quote = match checked(
        ac.contact_payment(Command::Quote {
            root_hex: peer_root.clone(),
            amount: AMOUNT,
            memo: MEMO.into(),
            request_id: Some(request_id.clone()),
        }),
        "S25_OWNER_QUOTE_IPC",
    )? {
        Response::Quote { quote } => quote,
        _ => return Err("S25_QUOTE_RESPONSE"),
    };
    need(
        quote.amount == 500
            && quote.fee == 1
            && quote.total_debit == 501
            && quote.valid_until == 120,
        "S25_EXACT_MONETARY_CONFIRMATION",
    )?;
    let command = checked(ac.new_contact_command_id(), "S25_PAYMENT_COMMAND_ID")?;
    let retained = checked(
        ac.retain_contact_confirmation(command.clone(), quote.clone()),
        "S25_RETAIN_CONFIRMATION_BEFORE_IPC",
    )?;
    let local = retained.local_request_id().to_owned();
    phase("confirmretained");
    let reply = checked(ac.deliver_once(&retained), "S25_CONFIRM_OWNER_IPC")?;
    need(
        matches!(
            reply.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "S25_CONFIRMATION_ACCEPTED",
    )?;
    drop(reply); // Controlled client discard of an actual reply; no physical failure claim.
    drop(ac);
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &a_client_path),
        "S25_CLIENT_REOPEN",
    )?;
    let reopened = checked(ac.load(&local), "S25_RETAINED_CONFIRMATION_REOPEN")?;
    let same = checked(
        ac.retain_contact_confirmation(command.clone(), quote.clone()),
        "S25_IDENTICAL_TAP_RETAINS_ID",
    )?;
    need(
        same.local_request_id() == local
            && reopened.request_sha256_hex() == same.request_sha256_hex(),
        "S25_ONE_RETAINED_CLIENT_OPERATION",
    )?;
    checked(
        ac.deliver_or_query_contact_payment(&same),
        "S25_IDENTICAL_TAP_QUERIES_ORIGINAL",
    )?;
    finish_confirmed_operation(ConfirmedFlow {
        flow: RequestFlow {
            f,
            a_config,
            b_config,
            a,
            b,
            ac,
            bc,
            request_id,
            peer_root,
            completion_marker,
        },
        command,
        local,
        expected_proof_jobs: 1,
    })
}
struct ConfirmedFlow<'a> {
    flow: RequestFlow<'a>,
    command: String,
    local: String,
    expected_proof_jobs: u64,
}
fn capture_owner_stop(
    owner: OwnerRuntimeHandle,
    name: &'static str,
) -> Check<crate::pndr_owner_runtime::OwnerRuntimeReport> {
    match owner.stop() {
        Ok(report) => {
            let json = checked(serde_json::to_string(&report), "S25_OWNER_REPORT_ENCODING")?;
            println!("S25_OWNER_REPORT owner={name} {json}");
            Ok(report)
        }
        Err(error) => {
            eprintln!("S25_OWNER_REPORT owner={name} error={error}");
            Err("S25_OWNER_STOP_FAILED")
        }
    }
}
fn wait_exact_candidate(
    f: &Fixture,
    alice: &OwnerRuntimeHandle,
    bob: &OwnerRuntimeHandle,
    command: &str,
) -> Check<String> {
    let deadline = Instant::now() + Duration::from_secs(1800);
    let mut last = String::new();
    let mut next_query = Instant::now();
    loop {
        need(
            !alice.is_finished() && !bob.is_finished(),
            "S25_OWNER_TERMINATED_BEFORE_CANDIDATE",
        )?;
        let candidate = f.source.join("offline-hop-0-candidate.bin").exists();
        if candidate || Instant::now() >= next_query {
            let reply = crate::runtime_ipc::call(
                &Path::new(ROOT).join("a.sock"),
                crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                    operation: Command::Query {
                        command_id: command.into(),
                    },
                },
            );
            match reply {
                Ok(reply) => {
                    // Serialize only closed enums. Never emit the owner payload,
                    // command, transaction, request, amount, memo or paths.
                    let projection = json!({"status":reply.status,"code":reply.error_code});
                    let closed = checked(
                        serde_json::to_string(&projection),
                        "S25_OWNER_WAIT_ENCODING",
                    )?;
                    if closed != last {
                        println!("S25_OWNER_WAIT {closed}");
                        last = closed;
                    }
                    need(
                        !matches!(
                            reply.status,
                            ResponseStatus::Refused | ResponseStatus::Stopped
                        ),
                        "S25_OWNER_QUERY_REFUSED_OR_STOPPED",
                    )?;
                    if let Some(Response::Operation { operation }) = reply.contact_payment {
                        need(
                            operation.command_id.as_deref() == Some(command),
                            "S25_CANDIDATE_QUERY_ASSOCIATION",
                        )?;
                        if candidate {
                            need(
                                operation.display == DisplayState::CheckingPayment
                                    && operation.financial == FinancialState::OutcomeUncertain,
                                "S25_NO_FALSE_FINANCIAL_COMPLETION",
                            )?;
                            return operation
                                .transaction_id_hex
                                .ok_or("S25_EXACT_RELEASED_TRANSACTION");
                        }
                        need(
                            !(operation.protection == api::ProtectionState::NeedsAttention
                                && operation.freshness == api::Freshness::Guarded),
                            "S25_OWNER_GUARDED_BEFORE_CANDIDATE",
                        )?;
                    }
                }
                Err(_) => {
                    if last != "ipc_unavailable" {
                        println!("S25_OWNER_WAIT status=ipc_unavailable");
                        last = "ipc_unavailable".into();
                    }
                }
            }
            next_query = Instant::now() + Duration::from_secs(2);
        }
        need(Instant::now() < deadline, "S25_PARENT_HANDOFF_DEADLINE")?;
        std::thread::sleep(Duration::from_millis(50));
    }
}
/// All entry paths settle only the one original retained native command.
fn finish_confirmed_operation(confirmed: ConfirmedFlow<'_>) -> Check {
    let ConfirmedFlow {
        flow,
        command,
        local,
        expected_proof_jobs,
    } = confirmed;
    let RequestFlow {
        f,
        mut a_config,
        mut b_config,
        a,
        b,
        ac,
        bc,
        request_id,
        peer_root: _,
        completion_marker,
    } = flow;
    let candidate = wait_exact_candidate(f, &a, &b, &command);
    if let Err(stage) = &candidate {
        eprintln!("S25_CANDIDATE_WAIT FAIL {stage}");
    }
    // Always capture BOTH actual owner outcomes before any failed assertion.
    let a_report = capture_owner_stop(a, "alice");
    let b_report = capture_owner_stop(b, "bob");
    let a_report = a_report?;
    let b_report = b_report?;
    let tx_hex = candidate?;
    need(
        matches!(
            a_report.outcome,
            crate::pndr_owner_runtime::OwnerOutcome::Stopped
        ) && matches!(
            b_report.outcome,
            crate::pndr_owner_runtime::OwnerOutcome::Stopped
        ),
        "S25_OWNER_TERMINAL_OUTCOME",
    )?;
    phase("candidatereleased");
    need(
        a_report.proof_jobs_started == expected_proof_jobs && b_report.proof_jobs_started == 0,
        if expected_proof_jobs == 0 {
            "S25_SIGNED_RESUME_ADDS_NO_PROOF"
        } else {
            "S25_ONE_NATIVE_PROOF_NO_REQUEST_SPENDING"
        },
    )?;
    if expected_proof_jobs == 0 {
        println!(
            "S25_PROOF_DENOMINATOR retainedsignedoutboxes=1 resumeproofjobs=0 recipientproofjobs=0"
        );
    }
    drop((ac, bc));
    marker(&f, "released-ready")?;
    // The parent now calls the maintained Rust --finalize-next and independent
    // Go block builder for the exact released file, preserving original prefix.
    wait(&f.source.join("offline-hop-0-manifest.json"), 600)?;
    for config in [&mut a_config, &mut b_config] {
        config["history_blocks"] = json!(f.source.join("offline-hop-0-blocks"));
        config["history_target"] = json!(6);
    }
    a_config["open_mode"] = json!("published");
    json_new(&f.cases.join("alice-owner-observe.json"), &a_config)?;
    json_new(&f.cases.join("bob-owner-observe.json"), &b_config)?;
    finish_observed_operation(
        f,
        a_config,
        b_config,
        command,
        local,
        tx_hex,
        request_id,
        completion_marker,
        "final-readback-verifier",
    )
}

/// Shared unchanged financial/receipt/accounting assertions after actual release.
/// This starts observers only; no confirmation is sent before verified Sent.
fn finish_observed_operation(
    f: &Fixture,
    a_config: Value,
    b_config: Value,
    command: String,
    local: String,
    tx_hex: String,
    request_id: String,
    completion_marker: &'static str,
    verifier_name: &str,
) -> Check {
    let base = Path::new(ROOT);
    let a_client_path = base.join("ca");
    let b_client_path = base.join("cb");
    let a = start(&a_config)?;
    let b = match start(&b_config) {
        Ok(b) => b,
        Err(stage) => {
            let _ = capture_owner_stop(a, "alice");
            return Err(stage);
        }
    };
    let observed = (|| -> Check {
        let ac = checked(
            RuntimeClient::open(&base.join("a.sock"), &a_client_path),
            "S25_OWNER_CLIENT_RECONNECT",
        )?;
        let bc = checked(
            RuntimeClient::open(&base.join("b.sock"), &b_client_path),
            "S25_OWNER_CLIENT_RECONNECT",
        )?;
        let observation_end = Instant::now() + Duration::from_secs(600);
        let sent = final_operation(&ac, &command, observation_end)?;
        phase("finalhistoryobserved");
        need(
            sent.transaction_id_hex.as_deref() == Some(tx_hex.as_str())
                && sent.request_id.as_deref() == Some(request_id.as_str()),
            "S25_AUTHENTICATED_SENT_ASSOCIATION",
        )?;
        let duplicate = (|| -> Check {
            let (retained, exact) = retained_contact_action(&ac, "ca")?;
            need(
                retained.local_request_id() == local
                    && exact.command_id() == Some(command.as_str()),
                "S25_FINAL_EXACT_RETAINED_CONFIRMATION",
            )?;
            need(
                Instant::now() < observation_end,
                "S25_FINAL_IDENTICAL_CONFIRM_DEADLINE",
            )?;
            let reply = checked(
                crate::runtime_ipc::call(
                    &base.join("a.sock"),
                    crate::runtime_ipc::TypedRuntimeCommand::ContactPayment { operation: exact },
                ),
                "S25_FINAL_IDENTICAL_CONFIRM",
            )?;
            let closed = checked(
                serde_json::to_string(&json!({"status":reply.status,"code":reply.error_code})),
                "S25_FINAL_IDENTICAL_CONFIRM_ENCODING",
            )?;
            println!("S25_FINAL_IDENTICAL_CONFIRM {closed}");
            need(
                matches!(
                    reply.status,
                    ResponseStatus::Observed | ResponseStatus::Accepted | ResponseStatus::Unknown
                ),
                "S25_FINAL_IDENTICAL_CONFIRM_STATUS",
            )?;
            let reply = tail_original_query_until(&ac, &retained, &command, observation_end)?;
            need(
                matches!(reply.contact_payment,Some(Response::Operation { operation })
            if operation.transaction_id_hex.as_deref()==Some(tx_hex.as_str())
            && operation.request_id.as_deref()==Some(request_id.as_str())
            && operation.display==DisplayState::Sent && operation.financial==FinancialState::VerifiedFinal),
                "S25_FINAL_IDENTICAL_CONFIRM_SAME_SENT",
            )?;
            Ok(())
        })();
        duplicate?;
        let end = Instant::now() + Duration::from_secs(600);
        loop {
            discover(&bc)?;
            if bc
                .received_spendability(&tx_hex)
                .is_ok_and(|v| v.spendable() && v.verified_height >= 5)
            {
                break;
            }
            need(
                Instant::now() < end,
                "S25_NOTIFICATION_FREE_PAYMENT_DISCOVERY_DEADLINE",
            )?;
            std::thread::sleep(Duration::from_millis(200));
        }
        phase("receiveravailable");
        let bob_request =
            request_view(&bc, &request_id).ok_or("S25_REQUEST_ASSOCIATION_AFTER_PAYMENT")?;
        need(
            matches!(bob_request.state, RequestState::Paid { .. }),
            "S25_REQUEST_PAID_FROM_NATIVE_EVIDENCE",
        )?;
        let items = match checked(
            bc.contact_payment(Command::Activity {
                after: None,
                limit: api::MAX_ACTIVITY,
            }),
            "S25_RECIPIENT_ACTIVITY_IPC",
        )? {
            Response::Activity { items, .. } => items,
            _ => return Err("S25_ACTIVITY_RESPONSE"),
        };
        if !items.iter().any(|item| {
            item.transaction_id_hex.as_deref() == Some(tx_hex.as_str())
                && item.request_id.as_deref() == Some(request_id.as_str())
                && item.direction == api::ActivityDirection::Incoming
                && item.command_id.is_none()
                && item.amount == 500
                && item.financial == FinancialState::Available
                && item.display == DisplayState::Available
                && item.sender_identity == api::SenderIdentity::Unverified
        }) {
            return Err("S25_AUTHENTICATED_RECIPIENT_AVAILABLE");
        }
        let same = checked(ac.load(&local), "S25_OPERATION_SURVIVES_RUNTIME_REOPEN")?;
        checked(
            ac.deliver_or_query_contact_payment(&same),
            "S25_REPEATED_APPROVAL_NO_NEW_OPERATION",
        )?;
        Ok(())
    })();
    if let Err(stage) = observed {
        eprintln!("S25_OBSERVATION FAIL {stage}");
    }
    // Preserve both actual owner reports before propagating any tail failure.
    let final_a = capture_owner_stop(a, "alice");
    let final_b = capture_owner_stop(b, "bob");
    let final_a = final_a?;
    let final_b = final_b?;
    observed?;
    need(
        final_a.proof_jobs_started == 0
            && final_b.proof_jobs_started == 0
            && matches!(
                final_a.outcome,
                crate::pndr_owner_runtime::OwnerOutcome::Stopped
            )
            && matches!(
                final_b.outcome,
                crate::pndr_owner_runtime::OwnerOutcome::Stopped
            ),
        "S25_REOPEN_ADDS_NO_PROOF",
    )?;
    final_readback(
        f,
        Some((&command, &tx_hex, &request_id)),
        verifier_name,
        match a_config["services"]["archive_codec"].as_str() {
            Some("j6") => cec_abci::pndr_transport::ArchiveCodec::J6,
            Some("j5") => cec_abci::pndr_transport::ArchiveCodec::J5,
            Some("j4") => cec_abci::pndr_transport::ArchiveCodec::J4,
            _ => cec_abci::pndr_transport::ArchiveCodec::J3,
        },
    )?;
    marker(f, completion_marker)?;
    phase("reopenverified");
    Ok(())
}

/// Read exactly the original client request DATA. RuntimeClient validates its
/// retained digest/context; the encrypted owner row independently authenticates
/// the signed request below. Probe plaintext is never an input here.
fn retained_contact_action(
    client: &RuntimeClient,
    directory: &str,
) -> Check<(crate::runtime_client::RetainedCommand, Command)> {
    let mut found = None;
    let mut entries = 0usize;
    for entry in std::fs::read_dir(Path::new(ROOT).join(directory))
        .map_err(|_| "S25_RETAINED_CLIENT_DIRECTORY")?
    {
        let entry = entry.map_err(|_| "S25_RETAINED_CLIENT_DIRECTORY")?;
        entries += 1;
        need(entries <= 16, "S25_RETAINED_CLIENT_DIRECTORY_BOUND")?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(".request.json"))
        {
            continue;
        }
        need(found.is_none(), "S25_EXACTLY_ONE_RETAINED_CREATION")?;
        let retained = checked(
            client.load_retained_file(&entry.path()),
            "S25_LOAD_ORIGINAL_CREATION",
        )?;
        let data: Value = checked(
            serde_json::from_slice(&read_private(&entry.path(), 128 * 1024)?),
            "S25_RETAINED_CREATION_DATA",
        )?;
        let request = checked(
            serde_json::to_vec(&data["request"]),
            "S25_RETAINED_CREATION_DATA",
        )?;
        let request = checked(
            crate::runtime_ipc::decode_request(&request),
            "S25_RETAINED_CREATION_GRAMMAR",
        )?;
        let crate::runtime_ipc::TypedRuntimeCommand::ContactPayment { operation } = request.command
        else {
            return Err("S25_RETAINED_ACTION_IS_NOT_CREATION");
        };
        need(
            retained.command_id() == operation.command_id(),
            "S25_ORIGINAL_CLIENT_CREATION_ID",
        )?;
        found = Some((retained, operation));
    }
    found.ok_or("S25_ORIGINAL_CLIENT_CREATION_MISSING")
}
fn retained_creation(
    client: &RuntimeClient,
) -> Check<(crate::runtime_client::RetainedCommand, Command)> {
    let action = retained_contact_action(client, "cb")?;
    need(
        matches!(action.1, Command::CreateRequest { .. }),
        "S25_ORIGINAL_CREATION_REQUIRED",
    )?;
    Ok(action)
}

fn audit_pre_payment(
    f: &Fixture,
    a_config: &Value,
    b_config: &Value,
    creation: &Command,
) -> Check<String> {
    let Command::CreateRequest {
        command_id,
        root_hex,
        amount,
        memo,
        valid_until,
    } = creation
    else {
        return Err("S25_ORIGINAL_CREATION_REQUIRED");
    };
    need(
        *amount == AMOUNT
            && memo == MEMO
            && *valid_until == 120
            && a_config["own_contact_root_hex"].as_str() == Some(root_hex.as_str()),
        "S25_ORIGINAL_CREATION_CONTENT",
    )?;
    let command: [u8; 16] = hex::decode(command_id)
        .map_err(|_| "S25_CREATION_ID")?
        .try_into()
        .map_err(|_| "S25_CREATION_ID")?;
    let mut signed = None;
    for (index, name) in ["alice", "bob"].into_iter().enumerate() {
        let root = f.cases.join(name);
        let (mut wallet, mut view) = checked(
            crate::pndr_import_history::reopen(
                &root.join("wallet"),
                &root.join("keyring"),
                &f.genesis,
                &root.join("public-pages"),
            ),
            "S25_PREPAYMENT_DURABLE_REOPEN",
        )?;
        let (status, _, _) = checked(wallet.runtime_status(), "S25_PREPAYMENT_NATIVE_STATUS")?;
        let (notes, locks) = checked(
            wallet.store.inspection_notes_and_locks(),
            "S25_PREPAYMENT_NOTES",
        )?;
        need(
            status.active_ordinary == 0
                && status.active_recovery == 0
                && status.intent_count == 0
                && checked(wallet.store.pndr_send_commands(32), "S25_PREPAYMENT_OUTBOX")?
                    .is_empty()
                && checked(
                    wallet
                        .store
                        .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                    "S25_PREPAYMENT_OPERATIONS",
                )?
                .is_empty()
                && locks.is_empty(),
            "S25_PREPAYMENT_ZERO_MONETARY_WORK",
        )?;
        let original = checked(
            pndr_recovery::joint_enrollment(&mut wallet.store),
            "S25_PREPAYMENT_ORIGINAL",
        )?;
        need(
            read_private(&root.join("original"), 160)?.as_slice() == original.0,
            "S25_PREPAYMENT_ORIGINAL_UNCHANGED",
        )?;
        if index == 0 {
            need(
                notes.len() == 1
                    && notes[0].value == 700
                    && notes[0].nullifier == f.expected_nf(0, 0, 1)?
                    && wallet.pndr_eligible(&mut view, notes[0].nullifier).is_ok(),
                "S25_PREPAYMENT_ORIGINAL_FUNDING",
            )?;
        } else {
            need(notes.is_empty(), "S25_PREPAYMENT_RECIPIENT_EMPTY")?;
            let row = checked(
                wallet.store.pndr_workflow_created_request(&command),
                "S25_ORIGINAL_SIGNED_REQUEST",
            )?
            .ok_or("S25_ORIGINAL_SIGNED_REQUEST")?;
            need(
                row.creation_command == Some(command)
                    && matches!(
                        row.disposition,
                        crate::wallet_store::pndr_workflow_store::RequestDisposition::Pending
                    ),
                "S25_ORIGINAL_REQUEST_UNAPPROVED",
            )?;
            let request = checked(row.parsed(), "S25_ORIGINAL_REQUEST_SIGNATURE")?;
            let body = request.body();
            let context = f.genesis.ledger().context();
            need(
                body.amount == AMOUNT
                    && body.memo == MEMO.as_bytes()
                    && body.issued_at == 100
                    && body.expires_at == 120
                    && hex::encode(body.intended_payer.contact_exchange_bytes()) == *root_hex
                    && b_config["own_contact_root_hex"].as_str()
                        == Some(hex::encode(body.requester.contact_exchange_bytes()).as_str())
                    && body.context.network == context.network
                    && body.context.config == context.config
                    && body.context.profile == context.profile
                    && body.context.genesis == f.genesis.ledger().genesis_hash()
                    && checked(
                        wallet.store.pndr_workflow_request_draft(&command),
                        "S25_ORIGINAL_DRAFT",
                    )?
                    .as_ref()
                        == Some(body),
                "S25_ORIGINAL_REQUEST_EXACT_BINDING",
            )?;
            let frame = checked(
                wallet
                    .store
                    .pndr_workflow_retained_request_envelope(&command),
                "S25_ORIGINAL_REQUEST_ENVELOPE",
            )?
            .ok_or("S25_ORIGINAL_REQUEST_ENVELOPE")?;
            let upload = checked(
                wallet.store.pndr_workflow_upload(&command),
                "S25_ORIGINAL_REQUEST_UPLOAD",
            )?
            .ok_or("S25_ORIGINAL_REQUEST_UPLOAD")?;
            let upload = checked(
                crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(&upload),
                "S25_ORIGINAL_REQUEST_UPLOAD",
            )?;
            need(
                upload.has_ticket()
                    && upload.envelope() == frame
                    && checked(
                        wallet.store.pndr_workflow_receipt(&command),
                        "S25_ORIGINAL_REQUEST_RECEIPT",
                    )?
                    .is_some(),
                "S25_ORIGINAL_REQUEST_ALREADY_STORED",
            )?;
            signed = Some(request);
        }
    }
    let signed = signed.ok_or("S25_ORIGINAL_REQUEST_REQUIRED")?;
    Ok(hex::encode(signed.body().request_id))
}

fn pre_payment_continuation() -> Check {
    let attempt = match std::env::var("CEC_PNDR_S25_PREPAYMENT_CONTINUATION") {
        Err(std::env::VarError::NotPresent) => 1,
        Ok(value) if value == "2" => 2,
        Ok(value) if value == "3" => 3,
        _ => return Err("S25_PREPAYMENT_CONTINUATION_SELECTOR"),
    };
    let (started_marker, completion_marker) = match attempt {
        1 => (
            "prepayment-continuation-started",
            "prepayment-continuation-complete",
        ),
        2 => (
            "prepayment-continuation-started-02",
            "prepayment-continuation-completed-02",
        ),
        3 => (
            "prepayment-continuation-started-03",
            "prepayment-continuation-completed-03",
        ),
        _ => return Err("S25_PREPAYMENT_CONTINUATION_SELECTOR"),
    };
    let f = Fixture::load_s25_pre_payment_continuation(attempt)?;
    let base = Path::new(ROOT);
    let a_config: Value = checked(
        serde_json::from_slice(&read_private(
            &f.cases.join("alice-owner-initial.json"),
            128 * 1024,
        )?),
        "S25_RETAINED_INITIAL_CONFIG",
    )?;
    let b_config: Value = checked(
        serde_json::from_slice(&read_private(
            &f.cases.join("bob-owner-initial.json"),
            128 * 1024,
        )?),
        "S25_RETAINED_INITIAL_CONFIG",
    )?;
    for (config, name, socket) in [(&a_config, "alice", "a.sock"), (&b_config, "bob", "b.sock")] {
        need(
            config["wallet_directory"] == json!(f.cases.join(name).join("wallet"))
                && config["keyring_directory"] == json!(f.cases.join(name).join("keyring"))
                && config["socket"] == json!(base.join(socket))
                && config["open_mode"] == "unpublished"
                && config["history_blocks"] == json!(f.source.join("blocks"))
                && config["history_target"] == 3,
            "S25_RETAINED_INITIAL_CONFIG_SCOPE",
        )?;
    }
    // A retained but not yet delivered confirmation would also consume this
    // continuation's one-operation identity. Require it to be absent rather
    // than manufacture a second client action after a partial prior attempt.
    let mut client_entries = 0usize;
    for entry in std::fs::read_dir(base.join("ca")).map_err(|_| "S25_PAYER_CLIENT_DIRECTORY")? {
        let entry = entry.map_err(|_| "S25_PAYER_CLIENT_DIRECTORY")?;
        client_entries += 1;
        need(client_entries <= 16, "S25_PAYER_CLIENT_DIRECTORY_BOUND")?;
        need(
            !entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".request.json")),
            "S25_PREPAYMENT_NO_RETAINED_CONFIRMATION",
        )?;
    }
    // No original client action is created, copied or retransmitted here.
    let bc = checked(
        RuntimeClient::open(&base.join("b.sock"), &base.join("cb")),
        "S25_RETAINED_CLIENT_REOPEN",
    )?;
    let (retained, creation) = retained_creation(&bc)?;
    let request_id = audit_pre_payment(&f, &a_config, &b_config, &creation)?;
    let peer_root = b_config["own_contact_root_hex"]
        .as_str()
        .ok_or("S25_RETAINED_PAYEE_ROOT")?
        .to_owned();
    marker(&f, started_marker)?;
    phase("prepaymentcontinuation");
    let a = start(&a_config)?;
    let b = start(&b_config)?;
    for name in ["a.sock", "b.sock"] {
        let reply = checked(
            crate::runtime_ipc::call(
                &base.join(name),
                crate::runtime_ipc::TypedRuntimeCommand::Resume,
            ),
            "S25_EXPLICIT_PREPAYMENT_RESUME",
        )?;
        need(
            reply.status == ResponseStatus::Observed,
            "S25_EXPLICIT_PREPAYMENT_RESUME",
        )?;
    }
    let original = checked(bc.query_original(&retained), "S25_QUERY_RETAINED_CREATION")?;
    need(
        matches!(original.contact_payment, Some(Response::Request{request}) if request.request_id == request_id
        && request.amount == AMOUNT && request.memo == MEMO && matches!(request.state,RequestState::Pending)),
        "S25_PUBLIC_ORIGINAL_REQUEST_UNCHANGED",
    )?;
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_RETAINED_CLIENT_REOPEN",
    )?;
    finish_request_flow(RequestFlow {
        f: &f,
        a_config,
        b_config,
        a,
        b,
        ac,
        bc,
        request_id,
        peer_root,
        completion_marker,
    })
}

/// Retained metadata inspection only. Opening the existing authenticated history
/// never submits a proof, signs, releases, resumes or creates a command identity.
struct AuditedConfirmation {
    fixture: Fixture,
    confirmation: Command,
    local: String,
    digest: String,
    payer_root: String,
}
fn retained_financial_audit(require_prepared: bool) -> Check<AuditedConfirmation> {
    use crate::wallet_store::{IntentState, pndr_workflow_store::RequestDisposition};
    let f = if require_prepared {
        Fixture::load_s25_confirmed_continuation()?
    } else {
        Fixture::load_s25_retained_financial_audit()?
    };
    let base = Path::new(ROOT);
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_AUDIT_CLIENT",
    )?;
    let bc = checked(
        RuntimeClient::open(&base.join("b.sock"), &base.join("cb")),
        "S25_AUDIT_CLIENT",
    )?;
    let (retained, confirmation) = retained_contact_action(&ac, "ca")?;
    let original_confirmation = confirmation.clone();
    let local = retained.local_request_id().to_owned();
    let digest = retained.request_sha256_hex().to_owned();
    let (_, creation) = retained_creation(&bc)?;
    let Command::Confirm { command_id, quote } = confirmation else {
        return Err("S25_AUDIT_ORIGINAL_CONFIRMATION");
    };
    let Command::CreateRequest {
        command_id: creation_id,
        root_hex,
        amount,
        memo,
        valid_until,
    } = creation
    else {
        return Err("S25_AUDIT_ORIGINAL_CREATION");
    };
    let command: [u8; 16] = hex::decode(&command_id)
        .map_err(|_| "S25_AUDIT_COMMAND")?
        .try_into()
        .map_err(|_| "S25_AUDIT_COMMAND")?;
    let creation: [u8; 16] = hex::decode(&creation_id)
        .map_err(|_| "S25_AUDIT_CREATION")?
        .try_into()
        .map_err(|_| "S25_AUDIT_CREATION")?;
    let request: [u8; 32] = hex::decode(quote.request_id.as_ref().ok_or("S25_AUDIT_REQUEST_ID")?)
        .map_err(|_| "S25_AUDIT_REQUEST_ID")?
        .try_into()
        .map_err(|_| "S25_AUDIT_REQUEST_ID")?;
    need(
        amount == AMOUNT
            && memo == MEMO
            && valid_until == 120
            && quote.amount == AMOUNT
            && quote.memo == MEMO
            && quote.fee == 1
            && quote.total_debit == 501
            && quote.valid_until == 120,
        "S25_AUDIT_EXACT_ORIGINAL_QUOTE",
    )?;
    let mut payer_signed = None;
    for (index, name) in ["alice", "bob"].into_iter().enumerate() {
        let root = f.cases.join(name);
        let (mut wallet, mut view) = checked(
            crate::pndr_import_history::reopen(
                &root.join("wallet"),
                &root.join("keyring"),
                &f.genesis,
                &root.join("public-pages"),
            ),
            "S25_AUDIT_EXISTING_HISTORY_REOPEN",
        )?;
        let original = checked(
            pndr_recovery::joint_enrollment(&mut wallet.store),
            "S25_AUDIT_ORIGINAL",
        )?;
        need(
            read_private(&root.join("original"), 160)?.as_slice() == original.0,
            "S25_AUDIT_ORIGINAL_UNCHANGED",
        )?;
        let (status, _, _) = checked(wallet.runtime_status(), "S25_AUDIT_STATUS")?;
        let operations = checked(
            wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S25_AUDIT_WORKFLOW",
        )?;
        let sends = checked(wallet.store.pndr_send_commands(32), "S25_AUDIT_SENDS")?;
        let (notes, locks) = checked(wallet.store.inspection_notes_and_locks(), "S25_AUDIT_NOTES")?;
        let row = checked(
            wallet.store.pndr_workflow_request(&request),
            "S25_AUDIT_REQUEST",
        )?
        .ok_or("S25_AUDIT_REQUEST")?;
        let signed = checked(row.parsed(), "S25_AUDIT_REQUEST_SIGNATURE")?;
        need(
            signed.body().request_id == request
                && signed.body().amount == AMOUNT
                && signed.body().memo == MEMO.as_bytes()
                && signed.body().issued_at == 100
                && signed.body().expires_at == 120
                && quote.bundle_id_hex == hex::encode(signed.body().receiving_bundle_id)
                && quote.policy_commitment_hex
                    == hex::encode(signed.body().receiving_policy_commitment)
                && quote.network_hex == hex::encode(signed.body().context.network)
                && quote.config_hex == hex::encode(signed.body().context.config)
                && quote.profile_hex == hex::encode(signed.body().context.profile)
                && quote.genesis_hex == hex::encode(signed.body().context.genesis)
                && hex::encode(signed.body().intended_payer.contact_exchange_bytes()) == root_hex
                && hex::encode(signed.body().requester.contact_exchange_bytes()) == quote.root_hex
                && checked(
                    wallet.store.pndr_workflow_request_payment(&request),
                    "S25_AUDIT_REQUEST_PAYMENT",
                )?
                .is_none(),
            "S25_AUDIT_ORIGINAL_REQUEST_BINDING",
        )?;
        if index == 0 {
            need(
                operations.len() == 1
                    && operations[0].command == command
                    && operations[0].quote == quote
                    && matches!(row.disposition,RequestDisposition::Approved { command: approved } if approved == command)
                    && notes.len() == 1
                    && notes[0].value == 700
                    && notes[0].nullifier == f.expected_nf(0, 0, 1)?
                    && checked(view.spend(&notes[0].nullifier), "S25_AUDIT_NO_SETTLEMENT")?
                        .is_none(),
                "S25_AUDIT_ONE_ORIGINAL_CONFIRMATION",
            )?;
            let native = operations[0].native_command;
            need(
                sends.is_empty() || sends == vec![native],
                "S25_AUDIT_NO_OTHER_SEND",
            )?;
            let send = checked(
                wallet.store.pndr_send_request(&native),
                "S25_AUDIT_SEND_REQUEST",
            )?;
            let intent_state =
                checked(wallet.store.intent_state(&native), "S25_AUDIT_INTENT_STATE")?;
            let outbox = checked(wallet.store.pndr_outbox(&native), "S25_AUDIT_OUTBOX")?;
            need(
                status.intent_count == u64::from(intent_state.is_some())
                    && status.active_recovery == 0
                    && send.is_some() == !sends.is_empty(),
                "S25_AUDIT_NO_OTHER_NATIVE_INTENT",
            )?;
            let mut frames = 0u8;
            for output in 0..2 {
                for purpose in [
                    cec_crypto::pndr_nd1::Purpose::Note,
                    cec_crypto::pndr_nd1::Purpose::LaterReference,
                ] {
                    frames += u8::from(
                        checked(
                            wallet.store.pndr_frame(&native, output, purpose),
                            "S25_AUDIT_FRAMES",
                        )?
                        .is_some(),
                    );
                }
            }
            if let Some(send) = &send {
                need(
                    send.local_command != [0; 16]
                        && checked(
                            wallet.pndr_local_command_id(native),
                            "S25_AUDIT_NATIVE_LOCAL_MAPPING",
                        )? == hex::encode(send.local_command)
                        && send.command == native
                        && send.amount == AMOUNT
                        && send.fee == 1
                        && send.memo
                            == checked(
                                crate::pndr_contact_runtime::payment_memo(&quote),
                                "S25_AUDIT_MEMO",
                            )?,
                    "S25_AUDIT_EXACT_SEND",
                )?;
            }
            if intent_state.is_some() {
                let intent = checked(wallet.store.intent_data(&native), "S25_AUDIT_INTENT")?;
                need(
                    intent.inputs == vec![f.expected_nf(0, 0, 1)?]
                        && intent.amount == AMOUNT
                        && intent.change == 199
                        && intent.original.is_none()
                        && locks.len() == 1
                        && locks[0].0 == notes[0].nullifier
                        && locks[0].1.original == native
                        && locks[0].1.current_child.is_none(),
                    "S25_AUDIT_EXACT_FUNDING_RESERVATION",
                )?;
            } else {
                need(
                    locks.is_empty() && send.is_none() && outbox.is_none(),
                    "S25_AUDIT_UNALLOCATED_CONFIRMATION",
                )?;
            }
            let proof_dispatched = checked(
                wallet.pndr_owner_proof_dispatched(native),
                "S25_CONFIRMED_DISPATCH_GUARD",
            )?;
            if require_prepared {
                need(
                    matches!(&intent_state, Some(IntentState::Prepared))
                        && status.intent_count == 1
                        && status.active_ordinary == 1
                        && status.active_recovery == 0
                        && sends.len() == 1
                        && send.is_some()
                        && outbox.is_none()
                        && frames == 0
                        && locks.len() == 1
                        && !proof_dispatched,
                    "S25_CONFIRMED_CONTINUATION_UNSIGNED_PREPARED_ONLY",
                )?;
            }
            let proved = match &intent_state {
                None | Some(IntentState::Prepared) => false,
                Some(IntentState::Proved { tx }) => {
                    need(
                        outbox.as_ref().is_some_and(|o| o.tx == *tx),
                        "S25_AUDIT_RETAINED_PROOF_OUTCOME",
                    )?;
                    true
                }
            };
            println!(
                "S25_FINANCIAL_AUDIT owner=alice nativeintents={} sendrequests={} outboxes={} frames={} inputlocks={} activeordinary={} activerecovery={} proofoutcomeavailable={} signingoutcomeavailable={} proofdispatch={}",
                status.intent_count,
                sends.len(),
                u8::from(outbox.is_some()),
                frames,
                locks.len(),
                status.active_ordinary,
                status.active_recovery,
                u8::from(proved),
                u8::from(outbox.is_some()),
                u8::from(proof_dispatched)
            );
            payer_signed = Some(signed);
        } else {
            need(
                operations.is_empty()
                    && sends.is_empty()
                    && notes.is_empty()
                    && locks.is_empty()
                    && status.intent_count == 0
                    && status.active_ordinary == 0
                    && status.active_recovery == 0
                    && row.creation_command == Some(creation)
                    && matches!(row.disposition, RequestDisposition::Pending)
                    && signed
                        .check_duplicate(payer_signed.as_ref().ok_or("S25_AUDIT_PAYER_REQUEST")?)
                        .map_err(|_| "S25_AUDIT_EXACT_REQUEST")?,
                "S25_AUDIT_RECIPIENT_UNPAID",
            )?;
            println!(
                "S25_FINANCIAL_AUDIT owner=bob nativeintents=0 sendrequests=0 outboxes=0 frames=0 inputlocks=0 activeordinary=0 activerecovery=0 proofoutcomeavailable=0 signingoutcomeavailable=0 proofdispatch=0"
            );
        }
    }
    Ok(AuditedConfirmation {
        fixture: f,
        confirmation: original_confirmation,
        local,
        digest,
        payer_root: root_hex,
    })
}

/// Explicit transport-only owner launch selection. The separately checked
/// mailbox helper proves every replacement kit's nonroute bytes unchanged.
/// Here the normal factory pins the actual selected kit bytes; no native
/// transport selection, financial policy, identity or command is replaced.
fn confirmed_transport_configs(f: &Fixture) -> Check<(Value, Value)> {
    let base = Path::new(ROOT);
    let service = base.join("p");
    let selected = service.join("transport-reenrollment-01");
    let mut originals = Vec::new();
    for (name, socket) in [("alice", "a.sock"), ("bob", "b.sock")] {
        let original: Value = checked(
            serde_json::from_slice(&read_private(
                &f.cases.join(format!("{name}-owner-initial.json")),
                128 * 1024,
            )?),
            "S25_RETAINED_INITIAL_CONFIG",
        )?;
        need(
            original["wallet_directory"] == json!(f.cases.join(name).join("wallet"))
                && original["keyring_directory"] == json!(f.cases.join(name).join("keyring"))
                && original["socket"] == json!(base.join(socket))
                && original["open_mode"] == "unpublished"
                && original["history_target"] == 3
                && original["history_blocks"] == json!(f.source.join("blocks"))
                && original["release"]
                    == json!({
                        "mode":"offline_fixture",
                        "path":f.source.join("offline-hop-0-candidate.bin"),
                    }),
            "S25_CONFIRMED_ORIGINAL_CONFIG_SCOPE",
        )?;
        originals.push(original);
    }
    let mut configs = Vec::new();
    for (owner, name) in ["alice", "bob"].into_iter().enumerate() {
        let peer = ["bob", "alice"][owner];
        let peer_root = originals[1 - owner]["own_contact_root_hex"]
            .as_str()
            .ok_or("S25_TRANSPORT_ORIGINAL_PEER")?;
        need(api::hex_id(peer_root, 64), "S25_TRANSPORT_ORIGINAL_PEER")?;
        let original = &originals[owner];
        let outgoing = original["requests"]["outgoing_kits"]
            .as_object()
            .ok_or("S25_TRANSPORT_ORIGINAL_KIT_MAP")?;
        need(
            original["requests"]["incoming_kit"]
                == pin(&service.join(format!("{name}-request-kit")), 16384)?
                && outgoing.len() == 1
                && outgoing.get(peer_root)
                    == Some(&pin(&service.join(format!("{peer}-request-kit")), 16384)?),
            "S25_TRANSPORT_ORIGINAL_KIT_PINS",
        )?;
        let mut config = original.clone();
        config["requests"]["incoming_kit"] =
            pin(&selected.join(format!("{name}-request-kit")), 16384)?;
        config["requests"]["outgoing_kits"][peer_root] =
            pin(&selected.join(format!("{peer}-request-kit")), 16384)?;
        let mut unchanged = config.clone();
        unchanged["requests"]["incoming_kit"] = original["requests"]["incoming_kit"].clone();
        unchanged["requests"]["outgoing_kits"] = original["requests"]["outgoing_kits"].clone();
        need(unchanged == *original, "S25_TRANSPORT_ONLY_KIT_PIN_CHANGE")?;
        // Normal public configuration parsing and start() retain their exact
        // PinnedFile hash checks. The mailbox worker authenticates the new kit.
        checked(
            serde_json::from_value::<OwnerRuntimeConfig>(config.clone()),
            "S25_TRANSPORT_OWNER_CONFIGURATION",
        )?;
        json_new(
            &f.cases
                .join(format!("{name}-owner-transport-reenrollment-01.json")),
            &config,
        )?;
        configs.push(config);
    }
    let [alice, bob]: [Value; 2] = configs
        .try_into()
        .map_err(|_| "S25_TRANSPORT_OWNER_COUNT")?;
    Ok((alice, bob))
}

fn confirmed_financial_continuation() -> Check {
    // This strict audit closes both private wallet writers before public actors
    // reopen. It does not infer absence of execution from a missing outbox;
    // the native reconstruction path also requires its retained dispatch guard.
    let audited = retained_financial_audit(true)?;
    let f = audited.fixture;
    let base = Path::new(ROOT);
    let (a_config, b_config) = confirmed_transport_configs(&f)?;
    let Command::Confirm { command_id, quote } = &audited.confirmation else {
        return Err("S25_CONFIRMED_ORIGINAL_COMMAND");
    };
    let command = command_id.clone();
    let request_id = quote.request_id.clone().ok_or("S25_CONFIRMED_REQUEST_ID")?;
    let peer_root = quote.root_hex.clone();
    need(
        b_config["own_contact_root_hex"].as_str() == Some(peer_root.as_str())
            && a_config["own_contact_root_hex"].as_str() == Some(audited.payer_root.as_str()),
        "S25_CONFIRMED_PAYEE_CONFIGURATION",
    )?;
    marker(&f, "financial-continuation-started-01")?;
    phase("confirmedfinancialcontinuation");
    let a = start(&a_config)?;
    let b = start(&b_config)?;
    for name in ["a.sock", "b.sock"] {
        let response = checked(
            crate::runtime_ipc::call(
                &base.join(name),
                crate::runtime_ipc::TypedRuntimeCommand::Resume,
            ),
            "S25_CONFIRMED_EXPLICIT_RESUME",
        )?;
        need(
            response.status == ResponseStatus::Observed,
            "S25_CONFIRMED_EXPLICIT_RESUME",
        )?;
    }
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_CONFIRMED_ORIGINAL_CLIENT",
    )?;
    let bc = checked(
        RuntimeClient::open(&base.join("b.sock"), &base.join("cb")),
        "S25_CONFIRMED_ORIGINAL_CLIENT",
    )?;
    let original = checked(ac.load(&audited.local), "S25_CONFIRMED_ORIGINAL_RETAINED")?;
    need(
        original.command_id() == Some(command.as_str())
            && original.request_sha256_hex() == audited.digest,
        "S25_CONFIRMED_ORIGINAL_BYTES",
    )?;
    let observed = checked(ac.query_original(&original), "S25_CONFIRMED_QUERY_ORIGINAL")?;
    need(
        matches!(&observed.contact_payment,Some(Response::Operation { operation }) if operation.command_id.as_deref() == Some(command.as_str())
        && operation.request_id.as_deref() == Some(request_id.as_str())),
        "S25_CONFIRMED_QUERY_EXACT_OPERATION",
    )?;
    // Controlled discard of the actual original query reply. The historical
    // confirmation remains already delivered; its client ledger is unchanged.
    drop(observed);
    drop(ac);
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_CONFIRMED_CLIENT_REOPEN",
    )?;
    let reopened = checked(ac.load(&audited.local), "S25_CONFIRMED_RETAINED_REOPEN")?;
    need(
        reopened.command_id() == Some(command.as_str())
            && reopened.request_sha256_hex() == audited.digest,
        "S25_CONFIRMED_REOPEN_SAME_BYTES",
    )?;
    // Explicit owner re-entry uses the exact authenticated original Confirm.
    // No fresh ID, retain row, reservation or automatic startup permission.
    let response = checked(
        crate::runtime_ipc::call(
            &base.join("a.sock"),
            crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: audited.confirmation,
            },
        ),
        "S25_CONFIRMED_EXPLICIT_ORIGINAL_REENTRY",
    )?;
    need(
        matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "S25_CONFIRMED_REENTRY_ADMITTED",
    )?;
    checked(
        ac.deliver_or_query_contact_payment(&reopened),
        "S25_CONFIRMED_IDENTICAL_TAP_QUERY",
    )?;
    finish_confirmed_operation(ConfirmedFlow {
        flow: RequestFlow {
            f: &f,
            a_config,
            b_config,
            a,
            b,
            ac,
            bc,
            request_id,
            peer_root,
            completion_marker: "financial-continuation-completed-01",
        },
        command,
        local: audited.local,
        expected_proof_jobs: 1,
    })
}

/// Exact before/after DATA comparison, never a source of publication authority.
/// Includes retained and temporary prepared records; neither is replayed here.
fn stopped_keyring_snapshot(keyring: &Path) -> Check<Vec<(String, Zeroizing<Vec<u8>>)>> {
    let mut rows = Vec::new();
    let mut entries = 0usize;
    let mut bytes = 0usize;
    for entry in std::fs::read_dir(keyring).map_err(|_| "S25_STOPPED_KEYRING_DIRECTORY")? {
        entries += 1;
        need(entries <= 256, "S25_STOPPED_KEYRING_BOUND")?;
        let entry = entry.map_err(|_| "S25_STOPPED_KEYRING_DIRECTORY")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "S25_STOPPED_KEYRING_NAME")?;
        if name != "current-head"
            && name != "pndr-publication-v1"
            && !name.contains("prepared-private")
            && !name.contains("prepared-history")
        {
            continue;
        }
        let raw = read_private(&entry.path(), 64 * 1024 * 1024 + 32768)?;
        bytes = bytes
            .checked_add(raw.len())
            .ok_or("S25_STOPPED_WAL_BOUND")?;
        need(bytes <= 64 * 1024 * 1024, "S25_STOPPED_WAL_BOUND")?;
        rows.push((name, raw));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    need(
        rows.iter().any(|(name, _)| name == "current-head"),
        "S25_STOPPED_HEAD_REQUIRED",
    )?;
    Ok(rows)
}

fn stopped_post_proof_audit() -> Check {
    post_proof_local_audit(true, false, "financial-services-01", false, false)
}
fn post_proof_local_audit(
    require_services_stopped: bool,
    require_signed_preprovenance: bool,
    service_stage: &'static str,
    require_completed_publication: bool,
    require_carrier_03: bool,
) -> Check {
    use crate::{
        wallet_store::{IntentState, WalletStore},
        wallet_v2::WalletV2,
    };
    use cec_abci::{
        incremental::VerifiedIncremental,
        joint_head::{Context, OpenedJointHead},
    };
    let f = Fixture::load_s25_retained_financial_audit()?;
    let base = Path::new(ROOT);
    need(
        read_private(&f.cases.join("financial-continuation-started-01"), 64)?.as_slice()
            == b"S25_PRIVATE_PHASE_READY\n",
        "S25_STOPPED_POST_PROOF_ATTEMPT",
    )?;
    // Explicitly enforce stopped services. No authority connection or actor is
    // opened, and the existing unsigned continuation selector is never called.
    if require_services_stopped {
        for socket in std::iter::once(base.join("p/c.sock"))
            .chain(
                ["sa", "ra", "sb", "rb", "qa", "qb"].map(|n| base.join("p").join(n).join("m.sock")),
            )
            .chain((0..6).map(|n| base.join(format!("p/g{n}/m.sock"))))
        {
            need(
                matches!(std::fs::symlink_metadata(socket), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                "S25_STOPPED_POST_PROOF_SERVICES",
            )?;
        }
    } else {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let metadata = std::fs::symlink_metadata(base.join("p/c.sock"))
            .map_err(|_| "S25_SIGNED_ROLE7_READY")?;
        need(
            metadata.file_type().is_socket()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600,
            "S25_SIGNED_ROLE7_READY",
        )?;
        // Local readiness DATA only; Published startup separately authenticates
        // actual current publication, native1 and original retained epoch.
        need(
            matches!(
                service_stage,
                "financial-services-01"
                    | "financial-services-03"
                    | "financial-services-04"
                    | "financial-services-05"
            ),
            "S25_SIGNED_SERVICE_STAGE",
        )?;
        if matches!(
            service_stage,
            "financial-services-03" | "financial-services-04" | "financial-services-05"
        ) {
            need(
                read_private(
                    &base.join(if require_carrier_03 {
                        "p/isolated-local-carrier-03/ready"
                    } else if service_stage == "financial-services-04" {
                        "p/isolated-local-carrier-02/ready"
                    } else {
                        "p/isolated-local-carrier-01/ready"
                    }),
                    256,
                )?
                .as_slice()
                    == b"S25_ISOLATED_LOCAL_CARRIER_READY\n",
                "S25_SIGNED_LOCAL_CARRIER_READY",
            )?;
            // The local coordinator publishes c.sock only after authenticating
            // the retained head/catalogs. It emits no gateways-ready sidecar;
            // Published opening independently authenticates the actual head.
            println!("S25_TRANSPORT carrier=isolated_local historicalroutebinding=retained");
        } else {
            read_private(
                &base.join("p").join(service_stage).join("gateways-ready"),
                256,
            )?;
        }
    }
    let client = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_STOPPED_CLIENT",
    )?;
    let (_, confirmation) = retained_contact_action(&client, "ca")?;
    let Command::Confirm { command_id, quote } = confirmation else {
        return Err("S25_STOPPED_ORIGINAL_CONFIRMATION");
    };
    let command: [u8; 16] = hex::decode(&command_id)
        .map_err(|_| "S25_STOPPED_COMMAND")?
        .try_into()
        .map_err(|_| "S25_STOPPED_COMMAND")?;
    let request_id: [u8; 32] = hex::decode(quote.request_id.as_ref().ok_or("S25_STOPPED_REQUEST")?)
        .map_err(|_| "S25_STOPPED_REQUEST")?
        .try_into()
        .map_err(|_| "S25_STOPPED_REQUEST")?;
    need(
        quote.amount == AMOUNT
            && quote.memo == MEMO
            && quote.fee == 1
            && quote.total_debit == 501
            && quote.valid_until == 120,
        "S25_STOPPED_ORIGINAL_QUOTE",
    )?;
    let mut payer_signed = None;
    for (owner, name) in ["alice", "bob"].into_iter().enumerate() {
        let root = f.cases.join(name);
        let keyring = root.join("keyring");
        let before = stopped_keyring_snapshot(&keyring)?;
        let audit = (|| -> Check {
            let guarded = before.iter().any(|(name, _)| name == "pndr-publication-v1");
            let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
            let identity = identity
                .as_slice()
                .try_into()
                .map_err(|_| "S25_STOPPED_WALLET_ID")?;
            let c = f.genesis.ledger().context();
            let context = Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            };
            let indexed = root.join("wallet/indexed-objects-v2");
            let opened = if guarded {
                // This validates the EXISTING marker. It does not initialize or
                // alter a guard, activate a writer, or finish any prepared WAL.
                OpenedJointHead::open_guarded(&keyring, &indexed.join("objects"), context, identity)
            } else {
                OpenedJointHead::open(&keyring, &indexed.join("objects"), context, identity)
            };
            let head = checked(opened, "S25_STOPPED_SELECTED_DATA_OPEN")?;
            let original_head = before
                .iter()
                .find(|(n, _)| n == "current-head")
                .ok_or("S25_STOPPED_HEAD_REQUIRED")?;
            need(
                checked(head.selected_head_bytes(), "S25_STOPPED_SELECTED_HEAD")?.as_slice()
                    == original_head.1.as_slice(),
                "S25_STOPPED_SELECTED_HEAD_UNCHANGED",
            )?;
            let mut store = checked(
                WalletStore::open_joint(&indexed, head),
                "S25_STOPPED_INDEX_OPEN",
            )?;
            if guarded {
                need(
                    store.check_native_writable().is_err(),
                    "S25_STOPPED_GUARDED_NOT_WRITABLE",
                )?;
            }
            let mut view = checked(
                VerifiedIncremental::restore(
                    &f.genesis,
                    checked(store.joint_head(), "S25_STOPPED_JOINT_HEAD")?,
                    &root.join("public-pages"),
                ),
                "S25_STOPPED_SELECTED_HISTORY",
            )?;
            let mut wallet = WalletV2::from_store(store);
            let original = checked(
                pndr_recovery::joint_enrollment(&mut wallet.store),
                "S25_STOPPED_ORIGINAL",
            )?;
            need(
                read_private(&root.join("original"), 160)?.as_slice() == original.0,
                "S25_STOPPED_ORIGINAL_BINDING",
            )?;
            let operations = checked(
                wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S25_STOPPED_WORKFLOW",
            )?;
            let sends = checked(wallet.store.pndr_send_commands(32), "S25_STOPPED_SENDS")?;
            let (notes, locks) = checked(
                wallet.store.inspection_notes_and_locks(),
                "S25_STOPPED_NOTES",
            )?;
            let (status, _, _) = checked(wallet.runtime_status(), "S25_STOPPED_STATUS")?;
            let request = checked(
                wallet.store.pndr_workflow_request(&request_id),
                "S25_STOPPED_REQUEST",
            )?
            .ok_or("S25_STOPPED_REQUEST")?;
            let signed = checked(request.parsed(), "S25_STOPPED_REQUEST_SIGNATURE")?;
            need(
                signed.body().amount == AMOUNT
                    && signed.body().memo == MEMO.as_bytes()
                    && signed.body().request_id == request_id
                    && quote.bundle_id_hex == hex::encode(signed.body().receiving_bundle_id)
                    && quote.policy_commitment_hex
                        == hex::encode(signed.body().receiving_policy_commitment)
                    && quote.root_hex
                        == hex::encode(signed.body().requester.contact_exchange_bytes()),
                "S25_STOPPED_REQUEST_BINDING",
            )?;
            let wal_records = before
                .iter()
                .filter(|(n, _)| n.starts_with("pndr-prepared-"))
                .count();
            let selected_wal =
                selected_pending_wal(&before, Sha256::digest(original_head.1.as_slice()).into());
            if owner == 0 {
                need(
                    operations.len() == 1
                        && operations[0].command == command
                        && operations[0].quote == quote
                        && notes.len() == 1
                        && notes[0].nullifier == f.expected_nf(0, 0, 1)?
                        && notes[0].value == 700,
                    "S25_STOPPED_ONE_ORIGINAL_OPERATION",
                )?;
                let native = operations[0].native_command;
                need(
                    sends == vec![native]
                        && status.intent_count == 1
                        && status.active_recovery == 0,
                    "S25_STOPPED_ONE_ORIGINAL_INTENT",
                )?;
                let intent = checked(wallet.store.intent_data(&native), "S25_STOPPED_INTENT")?;
                let send = checked(
                    wallet.store.pndr_send_request(&native),
                    "S25_STOPPED_SEND_REQUEST",
                )?
                .ok_or("S25_STOPPED_SEND_REQUEST")?;
                need(
                    intent.original.is_none()
                        && intent.inputs == vec![notes[0].nullifier]
                        && intent.amount == AMOUNT
                        && intent.change == 199
                        && send.command == native
                        && send.amount == AMOUNT
                        && send.fee == 1
                        && send.memo
                            == checked(
                                crate::pndr_contact_runtime::payment_memo(&quote),
                                "S25_STOPPED_MEMO",
                            )?
                        && intent.receiver.as_slice() == signed.body().destination,
                    "S25_STOPPED_EXACT_RESERVED_REQUEST",
                )?;
                let state = checked(
                    wallet.store.intent_state(&native),
                    "S25_STOPPED_INTENT_STATE",
                )?;
                let outbox = checked(wallet.store.pndr_outbox(&native), "S25_STOPPED_OUTBOX")?;
                let stage = match state {
                    Some(IntentState::Prepared) if outbox.is_none() => "prepared",
                    Some(IntentState::Proved { tx })
                        if outbox.as_ref().is_some_and(|o| o.tx == tx) =>
                    {
                        "proved"
                    }
                    _ => return Err("S25_STOPPED_INTENT_OUTBOX_BINDING"),
                };
                let locked_by = outbox.as_ref().map(|o| o.tx).unwrap_or(native);
                need(
                    locks.len() == 1
                        && locks[0].0 == notes[0].nullifier
                        && locks[0].1.original == locked_by
                        && locks[0].1.current_child.is_none(),
                    "S25_STOPPED_ORIGINAL_LOCK_PRESERVED",
                )?;
                let mut frames = 0usize;
                for output in 0..2 {
                    for purpose in [
                        cec_crypto::pndr_nd1::Purpose::Note,
                        cec_crypto::pndr_nd1::Purpose::LaterReference,
                    ] {
                        frames += usize::from(
                            checked(
                                wallet.store.pndr_frame(&native, output, purpose),
                                "S25_STOPPED_FRAME",
                            )?
                            .is_some(),
                        );
                    }
                }
                let dispatch = checked(
                    wallet.pndr_owner_proof_dispatched(native),
                    "S25_STOPPED_DISPATCH",
                )?;
                let protected = checked(
                    wallet.store.pndr_workflow_initial_protection(&native),
                    "S25_STOPPED_INITIAL_PROTECTION",
                )?;
                if matches!(
                    service_stage,
                    "financial-services-04" | "financial-services-05"
                ) {
                    need(
                        stage == "proved"
                            && frames == 4
                            && dispatch
                            && guarded
                            && wal_records == 1
                            && selected_wal != require_completed_publication
                            && protected == require_completed_publication
                            && checked(
                                view.spend(&notes[0].nullifier),
                                "S25_PENDING_NO_SETTLEMENT",
                            )?
                            .is_none(),
                        "S25_PENDING_EXACT_PUBLICATION_STATE",
                    )?;
                }
                if require_signed_preprovenance {
                    need(
                        stage == "proved"
                            && frames == 4
                            && dispatch
                            && guarded
                            && wal_records == 0
                            && !before.iter().any(|(name, _)| {
                                name.contains("prepared-private")
                                    || name.contains("prepared-history")
                            })
                            && !protected
                            && checked(
                                view.spend(&notes[0].nullifier),
                                "S25_SIGNED_NO_SETTLEMENT",
                            )?
                            .is_none(),
                        "S25_SIGNED_EXACT_PREPROVENANCE_STATE",
                    )?;
                }
                if let Some(outbox) = &outbox {
                    need(
                        dispatch
                            && checked(
                                view.accepted_root(&intent.anchor),
                                "S25_STOPPED_ACCEPTED_ROOT",
                            )?,
                        "S25_STOPPED_PROOF_BINDING",
                    )?;
                    let context = cec_crypto::PaymentContext {
                        network_id: c.network,
                        config_hash: c.config,
                        profile_id: c.profile,
                        fee: f.genesis.ledger().descriptor().fee(),
                    };
                    let verified = checked(
                        f.genesis.crypto().verify_checked_payment(
                            &outbox.bytes,
                            &context,
                            &view.genesis_hash(),
                            &[intent.anchor],
                            f.genesis.ledger().descriptor().payment_profile(),
                        ),
                        "S25_STOPPED_NATIVE_PROOF_VERIFY",
                    )?;
                    need(
                        *verified.tx_id() == outbox.tx,
                        "S25_STOPPED_EXACT_SIGNED_CANDIDATE",
                    )?;
                }
                // The scoped loader requires the original candidate file absent.
                // This is not evidence that a shared ESCAPE never occurred.
                println!(
                    "S25_POST_PROOF_AUDIT owner=alice stage={stage} nativeintents={} outboxes={} frames={frames} inputlocks={} proofdispatch={} publicationmarker={} walrecords={wal_records} walforselected={} initialprotection={} candidatefile=0 sharedescape=unknown currentprotection=unknown",
                    status.intent_count,
                    u8::from(outbox.is_some()),
                    locks.len(),
                    u8::from(dispatch),
                    u8::from(guarded),
                    u8::from(selected_wal),
                    u8::from(protected)
                );
                payer_signed = Some(signed);
            } else {
                if require_signed_preprovenance
                    || matches!(
                        service_stage,
                        "financial-services-04" | "financial-services-05"
                    )
                {
                    need(
                        !guarded
                            && wal_records == 0
                            && !before.iter().any(|(name, _)| {
                                name.contains("prepared-private")
                                    || name.contains("prepared-history")
                            }),
                        "S25_SIGNED_RECIPIENT_UNPUBLISHED",
                    )?;
                }
                need(
                    operations.is_empty()
                        && sends.is_empty()
                        && notes.is_empty()
                        && locks.is_empty()
                        && status.intent_count == 0
                        && signed
                            .check_duplicate(
                                payer_signed.as_ref().ok_or("S25_STOPPED_PAYER_REQUEST")?,
                            )
                            .map_err(|_| "S25_STOPPED_SHARED_REQUEST")?,
                    "S25_STOPPED_RECIPIENT_UNCHANGED",
                )?;
                println!(
                    "S25_POST_PROOF_AUDIT owner=bob nativeintents=0 outboxes=0 frames=0 inputlocks=0 publicationmarker={} walrecords={wal_records} candidatefile=0 sharedescape=unknown currentprotection=unknown",
                    u8::from(guarded)
                );
            }
            Ok(())
        })();
        // Preserve the precise closed error before any preservation assertion.
        if let Err(stage) = &audit {
            eprintln!("S25_POST_PROOF_AUDIT FAIL {stage}");
        }
        let after = stopped_keyring_snapshot(&keyring);
        if let Err(stage) = &after {
            eprintln!("S25_POST_PROOF_AUDIT FAIL {stage}");
        }
        let after = after?;
        need(
            before.len() == after.len()
                && before
                    .iter()
                    .zip(&after)
                    .all(|(a, b)| a.0 == b.0 && a.1.as_slice() == b.1.as_slice()),
            "S25_STOPPED_HEAD_MARKER_WAL_PRESERVED",
        )?;
        println!("S25_POST_PROOF_AUDIT preservation=exact");
        audit?;
    }
    Ok(())
}

fn signed_continuation_configs(f: &Fixture, attempt: u8) -> Check<(Value, Value)> {
    let base = Path::new(ROOT);
    let service = base.join("p");
    let mut initial = Vec::new();
    for name in ["alice", "bob"] {
        initial.push(checked(
            serde_json::from_slice::<Value>(&read_private(
                &f.cases.join(format!("{name}-owner-initial.json")),
                128 * 1024,
            )?),
            "S25_SIGNED_INITIAL_CONFIG",
        )?);
    }
    let mut configs = Vec::new();
    for (owner, name) in ["alice", "bob"].into_iter().enumerate() {
        let peer = ["bob", "alice"][owner];
        let peer_root = initial[1 - owner]["own_contact_root_hex"]
            .as_str()
            .ok_or("S25_SIGNED_PEER_ROOT")?;
        let prior: Value = checked(
            serde_json::from_slice(&read_private(
                &f.cases
                    .join(format!("{name}-owner-transport-reenrollment-01.json")),
                128 * 1024,
            )?),
            "S25_SIGNED_PRIOR_CONFIG",
        )?;
        let old = &initial[owner];
        let outgoing = old["requests"]["outgoing_kits"]
            .as_object()
            .ok_or("S25_SIGNED_ORIGINAL_KIT_MAP")?;
        need(
            api::hex_id(peer_root, 64)
                && outgoing.len() == 1
                && old["requests"]["incoming_kit"]
                    == pin(&service.join(format!("{name}-request-kit")), 16384)?
                && outgoing.get(peer_root)
                    == Some(&pin(&service.join(format!("{peer}-request-kit")), 16384)?),
            "S25_SIGNED_ORIGINAL_KIT_PINS",
        )?;
        need(
            old["wallet_directory"] == json!(f.cases.join(name).join("wallet"))
                && old["keyring_directory"] == json!(f.cases.join(name).join("keyring"))
                && old["socket"] == json!(base.join(["a.sock", "b.sock"][owner]))
                && old["history_target"] == 3
                && old["history_blocks"] == json!(f.source.join("blocks"))
                && old["open_mode"] == "unpublished"
                && old["release"]
                    == json!({"mode":"offline_fixture","path":f.source.join("offline-hop-0-candidate.bin")}),
            "S25_SIGNED_CONFIG_SCOPE",
        )?;
        let mut expected_prior = old.clone();
        expected_prior["requests"]["incoming_kit"] = pin(
            &service.join(format!("transport-reenrollment-01/{name}-request-kit")),
            16384,
        )?;
        expected_prior["requests"]["outgoing_kits"][peer_root] = pin(
            &service.join(format!("transport-reenrollment-01/{peer}-request-kit")),
            16384,
        )?;
        need(prior == expected_prior, "S25_SIGNED_PRIOR_CONFIG_EXACT")?;
        let mut next = prior.clone();
        next["open_mode"] = json!(if owner == 0 {
            "published"
        } else {
            "unpublished"
        });
        next["requests"]["incoming_kit"] = pin(
            &service.join(format!("transport-renewal-01/{name}-request-kit")),
            16384,
        )?;
        next["requests"]["outgoing_kits"][peer_root] = pin(
            &service.join(format!("transport-renewal-01/{peer}-request-kit")),
            16384,
        )?;
        let mut reverted = next.clone();
        reverted["open_mode"] = prior["open_mode"].clone();
        reverted["requests"]["incoming_kit"] = prior["requests"]["incoming_kit"].clone();
        reverted["requests"]["outgoing_kits"] = prior["requests"]["outgoing_kits"].clone();
        need(reverted == prior, "S25_SIGNED_ONLY_MODE_AND_KIT_PINS")?;
        if attempt == 2 {
            let first: Value = checked(
                serde_json::from_slice(&read_private(
                    &f.cases
                        .join(format!("{name}-owner-signed-continuation-01.json")),
                    128 * 1024,
                )?),
                "S25_SIGNED_FIRST_CONFIG",
            )?;
            need(first == next, "S25_SIGNED_SECOND_CONFIG_IDENTICAL")?;
            // The explicitly amended local carrier retains the entire first
            // owner configuration and historical renewal01 kits unchanged.
            next = first;
        }
        if matches!(attempt, 3 | 4 | 5) {
            let second: Value = checked(
                serde_json::from_slice(&read_private(
                    &f.cases
                        .join(format!("{name}-owner-signed-continuation-02.json")),
                    128 * 1024,
                )?),
                "S25_PENDING_SECOND_CONFIG",
            )?;
            need(second == next, "S25_PENDING_SECOND_CONFIG_EXACT")?;
            next = second.clone();
            next["services"]["archive_codec"] = json!("j4");
            let mut reverted = next.clone();
            reverted["services"]
                .as_object_mut()
                .ok_or("S25_PENDING_SERVICE_CONFIG")?
                .remove("archive_codec");
            need(reverted == second, "S25_PENDING_ONLY_CODEC_CHANGED")?;
            if matches!(attempt, 4 | 5) {
                let third: Value = checked(
                    serde_json::from_slice(&read_private(
                        &f.cases
                            .join(format!("{name}-owner-signed-continuation-03.json")),
                        128 * 1024,
                    )?),
                    "S25_COMMITTED_THIRD_CONFIG",
                )?;
                need(third == next, "S25_COMMITTED_CONFIG_IDENTICAL")?;
                next = third;
                if attempt == 5 {
                    let fourth: Value = checked(
                        serde_json::from_slice(&read_private(
                            &f.cases
                                .join(format!("{name}-owner-signed-continuation-04.json")),
                            128 * 1024,
                        )?),
                        "S25_READER_FOURTH_CONFIG",
                    )?;
                    need(fourth == next, "S25_READER_FOURTH_CONFIG_EXACT")?;
                    next = fourth.clone();
                    next["services"]["archive_worker"] =
                        role_value("CEC_PNDR_S25_J4_ARCHIVE_WORKER")?;
                    let mut reverted = next.clone();
                    reverted["services"]["archive_worker"] =
                        fourth["services"]["archive_worker"].clone();
                    need(reverted == fourth, "S25_READER_ONLY_WORKER_PIN_CHANGED")?;
                }
            }
        }
        checked(
            serde_json::from_value::<OwnerRuntimeConfig>(next.clone()),
            "S25_SIGNED_TYPED_CONFIG",
        )?;
        json_new(
            &f.cases.join(format!(
                "{name}-owner-signed-continuation-{attempt:02}.json"
            )),
            &next,
        )?;
        configs.push(next);
    }
    let [alice, bob]: [Value; 2] = configs.try_into().map_err(|_| "S25_SIGNED_OWNER_COUNT")?;
    Ok((alice, bob))
}

fn ensure_signed_owner_unpaused(
    socket: &Path,
    owner: &OwnerRuntimeHandle,
    name: &'static str,
) -> Check {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut resume_sent = false;
    let mut probes = 0;
    loop {
        need(probes < 3, "S25_SIGNED_PAUSE_STATUS_UNRESOLVED")?;
        probes += 1;
        need(!owner.is_finished(), "S25_SIGNED_OWNER_ALREADY_STOPPED")?;
        match crate::runtime_ipc::call(socket, crate::runtime_ipc::TypedRuntimeCommand::Status) {
            Ok(reply) => {
                let paused = reply.payload.as_ref().map(|status| status.paused);
                let closed = checked(
                    serde_json::to_string(
                        &json!({"status":reply.status,"code":reply.error_code,"paused":paused}),
                    ),
                    "S25_SIGNED_PAUSE_STATUS_ENCODING",
                )?;
                println!("S25_SIGNED_PAUSE_STATUS owner={name} {closed}");
                if reply.status == ResponseStatus::Observed {
                    let paused = paused.ok_or("S25_SIGNED_PAUSE_STATUS_PAYLOAD")?;
                    if !paused {
                        return Ok(());
                    }
                    if !resume_sent {
                        // Send at most once, only after actual paused status.
                        // Unknown is reconciled by Status, never another Resume.
                        resume_sent = true;
                        match crate::runtime_ipc::call(
                            socket,
                            crate::runtime_ipc::TypedRuntimeCommand::Resume,
                        ) {
                            Ok(resumed) => {
                                let closed = checked(
                                    serde_json::to_string(
                                        &json!({"status":resumed.status,"code":resumed.error_code}),
                                    ),
                                    "S25_SIGNED_RESUME_ENCODING",
                                )?;
                                println!("S25_SIGNED_RESUME_REPLY owner={name} {closed}");
                                need(
                                    !matches!(
                                        resumed.status,
                                        ResponseStatus::Refused | ResponseStatus::Stopped
                                    ),
                                    "S25_SIGNED_RESUME_REFUSED",
                                )?;
                            }
                            Err(error) => {
                                eprintln!("S25_SIGNED_RESUME_REPLY owner={name} error={error}")
                            }
                        }
                    }
                } else {
                    need(
                        !matches!(
                            reply.status,
                            ResponseStatus::Refused | ResponseStatus::Stopped
                        ),
                        "S25_SIGNED_PAUSE_STATUS_REFUSED",
                    )?;
                }
            }
            Err(error) => eprintln!("S25_SIGNED_PAUSE_STATUS owner={name} error={error}"),
        }
        need(
            Instant::now() < deadline,
            "S25_SIGNED_PAUSE_STATUS_DEADLINE",
        )?;
        std::thread::sleep(Duration::from_secs(10));
    }
}

fn signed_existing_query(
    client: &RuntimeClient,
    retained: &crate::runtime_client::RetainedCommand,
    command: &str,
) -> Check<crate::runtime_ipc::RuntimeResponse> {
    let deadline = Instant::now() + Duration::from_secs(30);
    for probe in 0..3 {
        match client.query_original(retained) {
            Ok(reply) => {
                let closed = checked(
                    serde_json::to_string(&json!({"status":reply.status,"code":reply.error_code})),
                    "S25_SIGNED_QUERY_ENCODING",
                )?;
                println!("S25_SIGNED_ORIGINAL_QUERY {closed}");
                if reply.status == ResponseStatus::Observed {
                    need(
                        matches!(&reply.contact_payment,Some(Response::Operation { operation }) if operation.command_id.as_deref()==Some(command) && operation.transaction_id_hex.is_some()),
                        "S25_SIGNED_EXISTING_OUTBOX_QUERY",
                    )?;
                    return Ok(reply);
                }
                need(
                    !matches!(
                        reply.status,
                        ResponseStatus::Refused | ResponseStatus::Stopped
                    ),
                    "S25_SIGNED_ORIGINAL_QUERY_REFUSED",
                )?;
            }
            Err(crate::runtime_client::ClientError::UnknownQueryOriginal) => {
                println!("S25_SIGNED_ORIGINAL_QUERY status=unknown_transport")
            }
            Err(error) => {
                eprintln!("S25_SIGNED_ORIGINAL_QUERY error={error}");
                return Err("S25_SIGNED_ORIGINAL_QUERY_FAILED");
            }
        }
        need(
            Instant::now() < deadline,
            "S25_SIGNED_ORIGINAL_QUERY_DEADLINE",
        )?;
        if probe < 2 {
            std::thread::sleep(Duration::from_secs(10));
        }
    }
    Err("S25_SIGNED_ORIGINAL_QUERY_UNRESOLVED")
}

fn signed_financial_continuation(attempt: u8) -> Check {
    // The parent already performed the stopped audit. Repeat only local DATA
    // readback with owners stopped while role7 is live, then use the normal
    // Published opener for actual authority. No audit flag authorizes a writer.
    let f = Fixture::load_s25_retained_financial_audit()?;
    let (started_marker, completion_marker) = match attempt {
        1 => (
            "signed-continuation-started-01",
            "signed-continuation-completed-01",
        ),
        2 => (
            "signed-continuation-started-02",
            "signed-continuation-completed-02",
        ),
        3 => (
            "signed-continuation-started-03",
            "signed-continuation-completed-03",
        ),
        4 => (
            "signed-continuation-started-04",
            "signed-continuation-completed-04",
        ),
        5 => (
            "signed-continuation-started-05",
            "signed-continuation-completed-05",
        ),
        _ => return Err("S25_SIGNED_CONTINUATION_SELECTOR"),
    };
    if attempt == 2 {
        need(
            read_private(&f.cases.join("signed-continuation-started-01"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_SIGNED_FIRST_ATTEMPT_RETAINED",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("signed-continuation-completed-01")),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "S25_SIGNED_FIRST_ATTEMPT_INCOMPLETE",
        )?;
    }
    if attempt == 3 {
        need(
            read_private(&f.cases.join("signed-continuation-started-02"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_PENDING_PREDECESSOR_RETAINED",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("signed-continuation-completed-02")), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "S25_PENDING_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if attempt == 4 {
        need(
            read_private(&f.cases.join("signed-continuation-started-03"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_COMMITTED_PREDECESSOR_RETAINED",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("signed-continuation-completed-03")), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "S25_COMMITTED_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if attempt == 5 {
        need(
            read_private(&f.cases.join("signed-continuation-started-04"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_READER_PREDECESSOR_RETAINED",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("signed-continuation-completed-04")), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "S25_READER_PREDECESSOR_INCOMPLETE",
        )?;
    }
    for name in [started_marker, completion_marker] {
        need(
            matches!(std::fs::symlink_metadata(f.cases.join(name)),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "S25_SIGNED_CONTINUATION_ALREADY_SELECTED",
        )?;
    }
    post_proof_local_audit(
        false,
        !matches!(attempt, 3 | 4 | 5),
        if attempt == 5 {
            "financial-services-05"
        } else if matches!(attempt, 3 | 4) {
            "financial-services-04"
        } else if attempt == 2 {
            "financial-services-03"
        } else {
            "financial-services-01"
        },
        matches!(attempt, 4 | 5),
        attempt == 5,
    )?;
    let (a_config, b_config) = signed_continuation_configs(&f, attempt)?;
    let base = Path::new(ROOT);
    let ac = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_SIGNED_CLIENT",
    )?;
    let (retained, confirmation) = retained_contact_action(&ac, "ca")?;
    let local = retained.local_request_id().to_owned();
    let digest = retained.request_sha256_hex().to_owned();
    let Command::Confirm { command_id, quote } = &confirmation else {
        return Err("S25_SIGNED_ORIGINAL_CONFIRMATION");
    };
    let command = command_id.clone();
    let request_id = quote.request_id.clone().ok_or("S25_SIGNED_REQUEST")?;
    let peer_root = quote.root_hex.clone();
    drop(ac);
    marker(&f, started_marker)?;
    if matches!(attempt, 3 | 4 | 5) {
        complete_pending_initial_publication(&f, &command, attempt)?;
    }
    let a = start(&a_config)?;
    let b = match start(&b_config) {
        Ok(b) => b,
        Err(stage) => {
            eprintln!("S25_SIGNED_ADMISSION FAIL {stage}");
            let _ = capture_owner_stop(a, "alice");
            return Err(stage);
        }
    };
    let admission = (|| -> Check<(RuntimeClient, RuntimeClient)> {
        ensure_signed_owner_unpaused(&base.join("a.sock"), &a, "alice")?;
        ensure_signed_owner_unpaused(&base.join("b.sock"), &b, "bob")?;
        let ac = checked(
            RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
            "S25_SIGNED_CLIENT_REOPEN",
        )?;
        let before = signed_existing_query(
            &ac,
            &checked(ac.load(&local), "S25_SIGNED_RETAINED_CLIENT")?,
            &command,
        )?;
        drop(before);
        drop(ac);
        let ac = checked(
            RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
            "S25_SIGNED_CLIENT_REOPEN",
        )?;
        let reopened = checked(ac.load(&local), "S25_SIGNED_RETAINED_CLIENT")?;
        need(
            reopened.command_id() == Some(command.as_str())
                && reopened.request_sha256_hex() == digest,
            "S25_SIGNED_SAME_RETAINED_CONFIRMATION",
        )?;
        let reply = checked(
            crate::runtime_ipc::call(
                &base.join("a.sock"),
                crate::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                    operation: confirmation,
                },
            ),
            "S25_SIGNED_EXACT_REENTRY",
        )?;
        let closed = checked(
            serde_json::to_string(&json!({"status":reply.status,"code":reply.error_code})),
            "S25_SIGNED_ADMISSION_ENCODING",
        )?;
        println!("S25_SIGNED_ADMISSION {closed}");
        need(
            matches!(
                reply.status,
                ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown
            ),
            "S25_SIGNED_REENTRY_ADMITTED",
        )?;
        // Unknown admission is uncertainty. Never resend Confirm: all later
        // reconciliation is the exact original-ID query and candidate evidence.
        match ac.query_original(&reopened) {
            Ok(reply) => {
                let closed = checked(
                    serde_json::to_string(&json!({"status":reply.status,"code":reply.error_code})),
                    "S25_SIGNED_QUERY_ENCODING",
                )?;
                println!("S25_SIGNED_POST_CONFIRM_QUERY {closed}");
                need(
                    !matches!(
                        reply.status,
                        ResponseStatus::Refused | ResponseStatus::Stopped
                    ),
                    "S25_SIGNED_POST_CONFIRM_QUERY_REFUSED",
                )?;
            }
            Err(crate::runtime_client::ClientError::UnknownQueryOriginal) => {
                println!("S25_SIGNED_POST_CONFIRM_QUERY status=unknown_transport")
            }
            Err(error) => {
                eprintln!("S25_SIGNED_POST_CONFIRM_QUERY error={error}");
                return Err("S25_SIGNED_IDENTICAL_TAP_QUERY");
            }
        }
        let bc = checked(
            RuntimeClient::open(&base.join("b.sock"), &base.join("cb")),
            "S25_SIGNED_CLIENT_REOPEN",
        )?;
        Ok((ac, bc))
    })();
    let (ac, bc) = match admission {
        Ok(clients) => clients,
        Err(stage) => {
            eprintln!("S25_SIGNED_ADMISSION FAIL {stage}");
            let _ = capture_owner_stop(a, "alice");
            let _ = capture_owner_stop(b, "bob");
            return Err(stage);
        }
    };
    finish_confirmed_operation(ConfirmedFlow {
        flow: RequestFlow {
            f: &f,
            a_config,
            b_config,
            a,
            b,
            ac,
            bc,
            request_id,
            peer_root,
            completion_marker,
        },
        command,
        local,
        expected_proof_jobs: 0,
    })
}

struct ReadbackIdentity {
    command: String,
    transaction: String,
    request: String,
}
fn final_readback(
    f: &Fixture,
    expected: Option<(&str, &str, &str)>,
    verifier_name: &str,
    archive_codec: cec_abci::pndr_transport::ArchiveCodec,
) -> Check<ReadbackIdentity> {
    let service = Path::new(ROOT).join("p");
    let alice_root = f.cases.join("alice");
    let bob_root = f.cases.join("bob");
    let original = crate::wallet_store::pndr_recovery::Original(
        read_private(&alice_root.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S25_READBACK_ORIGINAL")?,
    );
    let published = crate::pndr_s18_capacity::connect_authority_with_archive_codec(
        &original,
        &service,
        &f.cases.join(verifier_name),
        archive_codec,
    )?;
    let mut alice = f.open_with_authority(alice_root, published.authority.clone())?;
    let (wallet, view) = checked(
        crate::pndr_import_history::reopen(
            &bob_root.join("wallet"),
            &bob_root.join("keyring"),
            &f.genesis,
            &bob_root.join("public-pages"),
        ),
        "S25_RECIPIENT_DURABLE_REOPEN",
    )?;
    let mut bob = Receiver {
        wallet,
        view,
        root: bob_root,
    };
    let operations = checked(
        alice
            .wallet
            .store
            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
        "S25_ONE_DURABLE_OPERATION",
    )?;
    need(operations.len() == 1, "S25_ONE_DURABLE_OPERATION")?;
    let operation = &operations[0];
    let command = hex::encode(operation.command);
    let request_id = operation
        .quote
        .request_id
        .as_deref()
        .ok_or("S25_RETAINED_REQUEST_ID")?;
    let outbox = checked(
        alice
            .wallet
            .store
            .pndr_outbox(&operations[0].native_command),
        "S25_FINAL_OUTBOX",
    )?
    .ok_or("S25_FINAL_OUTBOX")?;
    need(
        checked(
            alice.wallet.store.state_data(&outbox.tx),
            "S25_FINANCIAL_STATE",
        )?
        .is_some_and(|v| v.state == CurrentState::Checkpointed),
        "S25_DURABLE_FINANCIAL_COMPLETION",
    )?;
    let tx_hex = hex::encode(outbox.tx);
    if let Some((expected_command, expected_tx, expected_request)) = expected {
        need(
            command == expected_command && tx_hex == expected_tx && request_id == expected_request,
            "S25_RETAINED_EXACT_OPERATION",
        )?;
    }
    need(
        outbox.bytes.as_slice()
            == read_private(&f.source.join("offline-hop-0-candidate.bin"), 32768)?.as_slice(),
        "S25_RELEASED_BYTES_EQUAL_RETAINED_OUTBOX",
    )?;
    need(
        checked(
            alice.wallet.store.pndr_send_commands(32),
            "S25_SINGLE_RETAINED_OUTBOX",
        )? == vec![operation.native_command],
        "S25_SINGLE_RETAINED_OUTBOX",
    )?;
    let request_bytes: [u8; 32] = hex::decode(request_id)
        .map_err(|_| "S25_REQUEST_ID")?
        .try_into()
        .map_err(|_| "S25_REQUEST_ID")?;
    let association = checked(
        bob.wallet
            .store
            .pndr_workflow_request_payment(&request_bytes),
        "S25_DURABLE_REQUEST_ASSOCIATION",
    )?
    .ok_or("S25_DURABLE_REQUEST_ASSOCIATION")?;
    need(
        association.transaction == outbox.tx,
        "S25_NATIVE_REQUEST_PAYMENT_MATCH",
    )?;
    let payer_request = checked(
        alice.wallet.store.pndr_workflow_request(&request_bytes),
        "S25_RETAINED_PAYER_REQUEST",
    )?
    .ok_or("S25_RETAINED_PAYER_REQUEST")?;
    let payee_request = checked(
        bob.wallet.store.pndr_workflow_request(&request_bytes),
        "S25_RETAINED_PAYEE_REQUEST",
    )?
    .ok_or("S25_RETAINED_PAYEE_REQUEST")?;
    let payer_signed = checked(payer_request.parsed(), "S25_RETAINED_REQUEST_SIGNATURE")?;
    let payee_signed = checked(payee_request.parsed(), "S25_RETAINED_REQUEST_SIGNATURE")?;
    need(
        payer_signed
            .check_duplicate(&payee_signed)
            .map_err(|_| "S25_RETAINED_REQUEST_CONTENT")?
            && payer_signed.body().amount == AMOUNT
            && payer_signed.body().memo == MEMO.as_bytes()
            && hex::encode(payer_signed.body().requester.contact_exchange_bytes())
                == operation.quote.root_hex
            && matches!(payer_request.disposition,crate::wallet_store::pndr_workflow_store::RequestDisposition::Approved{command} if command==operation.command)
            && payee_request.creation_command.is_some(),
        "S25_DURABLE_ONE_REQUEST_APPROVAL",
    )?;
    let intent = checked(
        alice.wallet.store.intent_data(&operation.native_command),
        "S25_EXACT_RETAINED_INTENT",
    )?;
    need(
        intent.inputs == vec![f.expected_nf(0, 0, 1)?]
            && intent.amount == 500
            && intent.change == 199,
        "S25_EXACT_CONSUMED_FUNDING_INPUT",
    )?;
    for input in &intent.inputs {
        need(
            checked(alice.view.spend(input), "S25_VERIFIED_INPUT_CONSUMPTION")? == Some(outbox.tx)
                && checked(
                    alice.wallet.store.lock_data(input),
                    "S25_CONSUMED_INPUT_LOCK",
                )?
                .is_none(),
            "S25_CONSUMED_INPUT_HAS_NO_PENDING_LOCK",
        )?;
    }
    let (status, _, _) = checked(
        alice.wallet.runtime_status(),
        "S25_RETIRED_FINANCIAL_STATUS",
    )?;
    need(
        status.active_ordinary == 0 && status.active_recovery == 0,
        "S25_NO_ACTIVE_MONETARY_OPERATION",
    )?;
    let mut totals = [0u64; 2];
    for (index, receiver) in [&mut alice, &mut bob].into_iter().enumerate() {
        let (notes, locks) = checked(
            receiver.wallet.store.inspection_notes_and_locks(),
            "S25_ACCOUNTING_NOTES",
        )?;
        need(locks.is_empty(), "S25_FINAL_OWNED_NOTES_HAVE_NO_LOCKS")?;
        for note in notes {
            if note.origin == outbox.tx
                && receiver
                    .wallet
                    .pndr_eligible(&mut receiver.view, note.nullifier)
                    .is_ok()
            {
                need(note.internal == (index == 0), "S25_OWNED_NOTE_ROLE")?;
                totals[index] = totals[index]
                    .checked_add(note.value)
                    .ok_or("S25_ACCOUNTING_OVERFLOW")?;
            }
        }
    }
    let replay = checked(
        cec_abci::observer::VerifiedReplay::replay_until(
            &f.genesis,
            &f.helper,
            &f.source.join("engine-genesis.json"),
            &f.source.join("offline-hop-0-blocks"),
            6,
            Instant::now() + Duration::from_secs(120),
        ),
        "S25_INDEPENDENT_NATIVE_HISTORY_REPLAY",
    )?;
    let prior_change = checked(
        Package::decode(&f.raw("package-0-1.bin")?),
        "S25_BASELINE_CHANGE",
    )?
    .opening
    .value;
    need(
        totals == [199, 500]
            && replay.ledger().collected_fees() == 2
            && totals.iter().map(|v| u128::from(*v)).sum::<u128>()
                + u128::from(prior_change)
                + replay.ledger().collected_fees()
                == 1000,
        "S25_NATIVE_ACCOUNTING_CONSERVATION",
    )?;
    need(
        checked(
            alice
                .wallet
                .store
                .pndr_workflow_operations(None, api::MAX_ACTIVITY),
            "S25_FINAL_OPERATION_COUNT",
        )?
        .len()
            == 1,
        "S25_NO_DUPLICATE_PAYMENT",
    )?;
    Ok(ReadbackIdentity {
        command,
        transaction: tx_hex,
        request: request_id.into(),
    })
}

fn resume_observers() -> Check {
    let base = Path::new(ROOT);
    // No wallet is opened and no new command ID is generated. These exact
    // existing actors receive only the normal explicit local Resume command.
    for required in [
        base.join("source/offline-hop-0-manifest.json"),
        base.join("cases/runtime-api/alice-owner-observe.json"),
        base.join("cases/runtime-api/bob-owner-observe.json"),
    ] {
        read_private(&required, 128 * 1024)?;
    }
    for name in ["a.sock", "b.sock"] {
        let response = checked(
            crate::runtime_ipc::call(
                &base.join(name),
                crate::runtime_ipc::TypedRuntimeCommand::Resume,
            ),
            "S25_EXPLICIT_OBSERVER_RESUME",
        )?;
        need(
            response.status == ResponseStatus::Observed,
            "S25_OBSERVER_RESUME_OBSERVED",
        )?;
    }
    phase("observerresume");
    Ok(())
}

fn fixed_stop_reopen(f: &Fixture, retained: &ReadbackIdentity) -> Check {
    let a_file = f.cases.join("alice-owner-observe.json");
    let b_file = f.cases.join("bob-owner-observe.json");
    let a = checked(
        OwnerRuntimeHandle::start_file(&a_file),
        "S25_FIXED_FACTORY_OPEN",
    )?;
    let b = checked(
        OwnerRuntimeHandle::start_file(&b_file),
        "S25_FIXED_FACTORY_OPEN",
    )?;
    resume_observers()?; // Explicitly repair the old pinned stop's persisted pause.
    for (socket, state) in [("a.sock", "ca"), ("b.sock", "cb")] {
        let client = checked(
            RuntimeClient::open(&Path::new(ROOT).join(socket), &Path::new(ROOT).join(state)),
            "S25_FIXED_FACTORY_CLIENT",
        )?;
        need(
            !checked(client.status_details(), "S25_FIXED_FACTORY_RESUMED_STATUS")?.paused,
            "S25_EXPLICIT_RESUME_CONFIGURED",
        )?;
    }
    let a_report = checked(a.stop(), "S25_FIXED_FACTORY_STOP")?;
    let b_report = checked(b.stop(), "S25_FIXED_FACTORY_STOP")?;
    need(
        a_report.proof_jobs_started == 0 && b_report.proof_jobs_started == 0,
        "S25_FIXED_STOP_NO_NEW_PROOF",
    )?;
    let a = checked(
        OwnerRuntimeHandle::start_file(&a_file),
        "S25_FIXED_FACTORY_REOPEN",
    )?;
    let b = checked(
        OwnerRuntimeHandle::start_file(&b_file),
        "S25_FIXED_FACTORY_REOPEN",
    )?;
    let ac = checked(
        RuntimeClient::open(&Path::new(ROOT).join("a.sock"), &Path::new(ROOT).join("ca")),
        "S25_FIXED_FACTORY_CLIENT",
    )?;
    let bc = checked(
        RuntimeClient::open(&Path::new(ROOT).join("b.sock"), &Path::new(ROOT).join("cb")),
        "S25_FIXED_FACTORY_CLIENT",
    )?;
    need(
        !checked(ac.status_details(), "S25_FIXED_REOPEN_STATUS")?.paused
            && !checked(bc.status_details(), "S25_FIXED_REOPEN_STATUS")?.paused,
        "S25_ORDERLY_STOP_PRESERVES_CONFIGURED_RESUME",
    )?;
    let operation = checked(
        ac.contact_payment(Command::Query {
            command_id: retained.command.clone(),
        }),
        "S25_FIXED_REOPEN_ORIGINAL_QUERY",
    )?;
    need(
        matches!(operation,Response::Operation{operation} if operation.transaction_id_hex.as_deref()==Some(retained.transaction.as_str()) && operation.display==DisplayState::Sent),
        "S25_FIXED_REOPEN_SAME_FINAL_OPERATION",
    )?;
    need(
        checked(
            bc.received_spendability(&retained.transaction),
            "S25_FIXED_REOPEN_SPENDABILITY",
        )?
        .spendable(),
        "S25_FIXED_REOPEN_AVAILABLE",
    )?;
    need(
        matches!(
            request_view(&bc, &retained.request).map(|r| r.state),
            Some(RequestState::Paid { .. })
        ),
        "S25_FIXED_REOPEN_SAME_PAID_REQUEST",
    )?;
    let ar = checked(a.stop(), "S25_FIXED_FACTORY_REOPEN_STOP")?;
    let br = checked(b.stop(), "S25_FIXED_FACTORY_REOPEN_STOP")?;
    need(
        ar.proof_jobs_started == 0 && br.proof_jobs_started == 0,
        "S25_FIXED_REOPEN_NO_NEW_PROOF",
    )?;
    phase("fixedstopreopenverified");
    Ok(())
}

#[test]
#[ignore = "explicit same S25 attempt existing observer actors only; operator Resume contribution"]
fn resume_retained_observers() {
    std::panic::set_hook(Box::new(|_| eprintln!("S25_OBSERVER_RESUME FAIL PANIC")));
    let result = resume_observers();
    if let Err(stage) = result {
        eprintln!("S25_OBSERVER_RESUME FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_OBSERVER_RESUME_FAILED");
}

/// Supplemental readback of the exact prior attempt. It does not reclassify a
/// failed original command, start providers, prove or release another payment.
#[test]
#[ignore = "explicit same S25 completed attempt readback; owners must already be stopped"]
fn retained_completed_attempt_readback_only() {
    std::panic::set_hook(Box::new(|_| eprintln!("S25_READBACK FAIL PANIC")));
    let result = (|| -> Check {
        let f = Fixture::load_s25_completed_readback()?;
        let retained = final_readback(
            &f,
            None,
            "supplemental-final-readback-verifier",
            cec_abci::pndr_transport::ArchiveCodec::J3,
        )?;
        phase("supplementalaccountingverified");
        fixed_stop_reopen(&f, &retained)?;
        marker(&f, "readback-complete")?;
        Ok(())
    })();
    if let Err(stage) = result {
        eprintln!("S25_READBACK FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_READBACK_FAILED");
}

/// Explicit operator continuation after the original request-discovery FAIL.
/// Reuses its identities, services, request, admission, wallets and client DATA.
#[test]
#[ignore = "explicit same S25 prepayment continuation; failed owners must already be stopped"]
fn retained_pre_payment_continuation() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("S25_PREPAYMENT_CONTINUATION FAIL PANIC")
    }));
    let result = pre_payment_continuation();
    if let Err(stage) = result {
        eprintln!("S25_PREPAYMENT_CONTINUATION FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_PREPAYMENT_CONTINUATION_FAILED");
}

#[test]
#[ignore = "explicit stopped same S25 confirmed state metadata audit only; no proof or resume"]
fn retained_financial_state_audit_only() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_FINANCIAL_AUDIT FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_FINANCIAL_AUDIT FAIL PANIC");
        }
    }));
    let result = retained_financial_audit(false);
    if let Err(stage) = result {
        eprintln!("S25_FINANCIAL_AUDIT FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_FINANCIAL_AUDIT_METADATA_FAILED");
}

#[test]
#[ignore = "explicit stopped original S25 post-proof local DATA audit; no service authority or WAL completion"]
fn retained_post_proof_state_audit_only() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_POST_PROOF_AUDIT FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_POST_PROOF_AUDIT FAIL PANIC");
        }
    }));
    let result = stopped_post_proof_audit();
    if let Err(stage) = result {
        eprintln!("S25_POST_PROOF_AUDIT FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_POST_PROOF_AUDIT_FAILED");
}

#[test]
#[ignore = "explicit stopped exact S25 unsigned Prepared continuation; one original confirmed payment only"]
fn retained_confirmed_financial_continuation() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_CONFIRMED_CONTINUATION FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_CONFIRMED_CONTINUATION FAIL PANIC");
        }
    }));
    let result = confirmed_financial_continuation();
    if let Err(stage) = result {
        eprintln!("S25_CONFIRMED_CONTINUATION FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_CONFIRMED_CONTINUATION_FAILED");
}

#[test]
#[ignore = "explicit exact S25 preprovenance signed continuation; role7 authenticated services live and owners stopped"]
fn retained_signed_financial_continuation() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_SIGNED_CONTINUATION FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_SIGNED_CONTINUATION FAIL PANIC");
        }
    }));
    let result = signed_financial_continuation(1);
    if let Err(stage) = result {
        eprintln!("S25_SIGNED_CONTINUATION FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_SIGNED_CONTINUATION_FAILED");
}

#[test]
#[ignore = "explicit fresh S25 signed offline history and private services required"]
fn headless_request_payment_owner_flow() {
    std::panic::set_hook(Box::new(|_| eprintln!("S25_INTEGRATION FAIL PANIC")));
    let result = run();
    if let Err(stage) = result {
        eprintln!("S25_INTEGRATION FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_INTEGRATION_FAILED");
}

#[test]
#[ignore = "explicit exact S25 signed continuation02 after pause-admission failure; owners stopped and original role7 live"]
fn retained_signed_financial_continuation_02() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_SIGNED_CONTINUATION_02 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_SIGNED_CONTINUATION_02 FAIL PANIC");
        }
    }));
    let result = signed_financial_continuation(2);
    if let Err(stage) = result {
        eprintln!("S25_SIGNED_CONTINUATION_02 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_SIGNED_CONTINUATION_02_FAILED");
}

// Normal publication-aware opening finishes ONLY the retained exact WAL using
// the live authenticated authority. No new native selection is requested here.
fn complete_pending_initial_publication(f: &Fixture, command: &str, attempt: u8) -> Check {
    let root = f.cases.join("alice");
    let retained_before = stopped_keyring_snapshot(&root.join("keyring"))?;
    let original = pndr_recovery::Original(
        read_private(&root.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S25_PENDING_ORIGINAL")?,
    );
    let authority = crate::pndr_s18_capacity::connect_authority_with_archive_codec(
        &original,
        &Path::new(ROOT).join("p"),
        &f.cases
            .join(format!("pending-publication-{attempt:02}-verifier")),
        cec_abci::pndr_transport::ArchiveCodec::J4,
    )?;
    let mut owner = f.open_with_authority(root.clone(), authority.authority.clone())?;
    let id: [u8; 16] = hex::decode(command)
        .map_err(|_| "S25_PENDING_COMMAND")?
        .try_into()
        .map_err(|_| "S25_PENDING_COMMAND")?;
    let operation = checked(
        owner.wallet.store.pndr_workflow_operation(&id),
        "S25_PENDING_OPERATION",
    )?
    .ok_or("S25_PENDING_OPERATION")?;
    need(
        checked(
            owner
                .wallet
                .store
                .pndr_workflow_initial_protection(&operation.native_command),
            "S25_PENDING_INITIAL_PROTECTION",
        )?,
        "S25_PENDING_INITIAL_PUBLICATION_COMPLETED",
    )?;
    checked(
        owner.wallet.store.check_native_writable(),
        "S25_PENDING_WRITABLE",
    )?;
    let outbox = checked(
        owner.wallet.store.pndr_outbox(&operation.native_command),
        "S25_PENDING_OUTBOX",
    )?
    .ok_or("S25_PENDING_OUTBOX")?;
    need(
        checked(owner.view.applied(&outbox.tx), "S25_PENDING_APPLIED")?.is_none(),
        "S25_PENDING_NOT_APPLIED",
    )?;
    let selection = checked(
        checked(owner.wallet.store.joint_head(), "S25_PENDING_HEAD")?.selection_hash(),
        "S25_PENDING_SELECTION",
    )?;
    let snapshot = stopped_keyring_snapshot(&root.join("keyring"))?;
    need(
        retained_before
            .iter()
            .filter(|(name, _)| {
                name.contains("prepared-private") || name.contains("prepared-history")
            })
            .all(|(name, bytes)| {
                snapshot.iter().any(|(after_name, after_bytes)| {
                    after_name == name && after_bytes.as_slice() == bytes.as_slice()
                })
            }),
        "S25_COMMITTED_HISTORICAL_WAL_PRESERVED",
    )?;
    need(
        !selected_pending_wal(&snapshot, selection),
        "S25_PENDING_WAL_COMPLETED",
    )?;
    let retained_wal_records = snapshot
        .iter()
        .filter(|(n, _)| n.contains("prepared-private") || n.contains("prepared-history"))
        .count();
    // Genuine current publication authentication; the retained historical WAL
    // is never treated as a new pending selection or deleted by this readback.
    use cec_abci::pndr_publication::Transport;
    let raw = checked(
        authority.transport.current_publication(),
        "S25_COMMITTED_PUBLICATION",
    )?;
    let statement = checked(
        cec_core::pndr_publication::Statement::parse_for_capacity(
            &raw.statement,
            authority.pair.capacity,
        ),
        "S25_COMMITTED_STATEMENT",
    )?;
    let committed = checked(
        cec_core::pndr_publication::Committed::verify(
            &authority.pair,
            statement,
            raw.records.each_ref().map(|record| record.as_slice()),
        ),
        "S25_COMMITTED_CERTIFICATE",
    )?;
    let statement = committed.statement();
    need(
        statement.kind == cec_core::pndr_publication::PUBLISH
            && statement.native.command_kind == 1
            && statement.native.head == selection
            && statement.native.parent != [0; 32]
            && statement.generation == authority.authority.generation()
            && statement.session == authority.authority.session()
            && checked(
                authority.authority.escape_context(selection),
                "S25_COMMITTED_CURRENT_CONTEXT",
            )?
            .0 == checked(statement.identity(), "S25_COMMITTED_IDENTITY")?,
        "S25_COMMITTED_EXACT_CURRENT_PUBLICATION",
    )?;
    println!(
        "S25_PENDING_PUBLICATION completed=1 initialprotection=1 retainedwalrecords={retained_wal_records} selectedpending=0 financialapplied=0 currentprotection=unknown newproof=0"
    );
    drop(owner);
    Ok(())
}

#[test]
#[ignore = "explicit original pending-publication J4 continuation03; authenticated services04 and isolated local carrier02 live"]
fn retained_pending_publication_continuation_03() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_PENDING_CONTINUATION_03 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_PENDING_CONTINUATION_03 FAIL PANIC");
        }
    }));
    let result = signed_financial_continuation(3);
    if let Err(stage) = result {
        eprintln!("S25_PENDING_CONTINUATION_03 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_PENDING_CONTINUATION_03_FAILED");
}

fn selected_pending_wal(snapshot: &[(String, Zeroizing<Vec<u8>>)], selection: [u8; 32]) -> bool {
    ["private", "history"].into_iter().any(|kind| {
        let expected = format!("pndr-prepared-{kind}-{}", hex::encode(selection));
        snapshot.iter().any(|(name, _)| name == &expected)
    })
}

#[test]
fn completed_historical_wal_is_not_current_pending_selection() {
    let rows = vec![(
        format!("pndr-prepared-private-{}", hex::encode([1; 32])),
        Zeroizing::new(vec![1]),
    )];
    assert!(selected_pending_wal(&rows, [1; 32]));
    assert!(!selected_pending_wal(&rows, [2; 32]));
    let history = vec![(
        format!("pndr-prepared-history-{}", hex::encode([2; 32])),
        Zeroizing::new(vec![1]),
    )];
    assert!(selected_pending_wal(&history, [2; 32]));
    assert_eq!(rows.len(), 1);
}

#[test]
#[ignore = "explicit original committed-native2 J4 continuation04; same authenticated services04 and isolated local carrier02 live"]
fn retained_committed_publication_continuation_04() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_COMMITTED_CONTINUATION_04 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_COMMITTED_CONTINUATION_04 FAIL PANIC");
        }
    }));
    let result = signed_financial_continuation(4);
    if let Err(stage) = result {
        eprintln!("S25_COMMITTED_CONTINUATION_04 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_COMMITTED_CONTINUATION_04_FAILED");
}

#[test]
#[ignore = "explicit original committed-native2 J4 reader continuation05; authenticated committed-native2 services05 and isolated local carrier03 live"]
fn retained_j4_reader_continuation_05() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_READER_CONTINUATION_05 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_READER_CONTINUATION_05 FAIL PANIC");
        }
    }));
    let result = signed_financial_continuation(5);
    if let Err(stage) = result {
        eprintln!("S25_READER_CONTINUATION_05 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_READER_CONTINUATION_05_FAILED");
}

/// Observation-only continuation of the already released exact original proof.
/// Its only Confirm is the shared duplicate-tap assertion AFTER verified Sent.
fn released_observation_continuation(attempt: u8) -> Check {
    let (started_marker, completion_marker, carrier, archive_codec) = match attempt {
        6 => (
            "observation-continuation-started-06",
            "observation-continuation-completed-06",
            "p/isolated-local-carrier-04/ready",
            cec_abci::pndr_transport::ArchiveCodec::J4,
        ),
        7 => (
            "observation-continuation-started-07",
            "observation-continuation-completed-07",
            "p/isolated-local-carrier-05/ready",
            cec_abci::pndr_transport::ArchiveCodec::J5,
        ),
        8 => (
            "observation-continuation-started-08",
            "observation-continuation-completed-08",
            "p/isolated-local-carrier-06/ready",
            cec_abci::pndr_transport::ArchiveCodec::J5,
        ),
        9 => (
            "observation-continuation-started-09",
            "observation-continuation-completed-09",
            "p/isolated-local-carrier-07/ready",
            cec_abci::pndr_transport::ArchiveCodec::J6,
        ),
        10 => (
            "observation-continuation-started-10",
            "observation-continuation-completed-10",
            "p/isolated-local-carrier-08/ready",
            cec_abci::pndr_transport::ArchiveCodec::J6,
        ),
        11 => (
            "observation-continuation-started-11",
            "observation-continuation-completed-11",
            "p/isolated-local-carrier-09/ready",
            cec_abci::pndr_transport::ArchiveCodec::J6,
        ),
        12 => (
            "observation-continuation-started-12",
            "observation-continuation-completed-12",
            "p/isolated-local-carrier-10/ready",
            cec_abci::pndr_transport::ArchiveCodec::J6,
        ),
        13 => (
            "observation-continuation-started-13",
            "observation-continuation-completed-13",
            "p/isolated-local-carrier-11/ready",
            cec_abci::pndr_transport::ArchiveCodec::J6,
        ),
        14 => (
            "observation-continuation-started-14",
            "observation-continuation-completed-14",
            "p/isolated-local-carrier-12/ready",
            cec_abci::pndr_transport::ArchiveCodec::J6,
        ),
        _ => return Err("S25_OBSERVE_CONTINUATION_SELECTOR"),
    };
    let f = Fixture::load_s25_completed_readback()?;
    let base = Path::new(ROOT);
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let socket = std::fs::symlink_metadata(base.join("p/c.sock"))
        .map_err(|_| "S25_OBSERVE_SERVICE_READY")?;
    need(
        socket.file_type().is_socket()
            && socket.uid() == unsafe { libc::geteuid() }
            && socket.mode() & 0o7777 == 0o600,
        "S25_OBSERVE_SERVICE_READY",
    )?;
    need(
        read_private(&base.join(carrier), 64)?.as_slice() == b"S25_ISOLATED_LOCAL_CARRIER_READY\n",
        "S25_OBSERVE_LOCAL_CARRIER_READY",
    )?;
    need(
        read_private(&f.cases.join("released-ready"), 64)?.as_slice()
            == b"S25_PRIVATE_PHASE_READY\n"
            && read_private(&f.cases.join("signed-continuation-started-05"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
        "S25_OBSERVE_RELEASED_PREDECESSOR",
    )?;
    for name in [
        "signed-continuation-completed-05",
        started_marker,
        completion_marker,
    ] {
        need(
            matches!(std::fs::symlink_metadata(f.cases.join(name)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_CONTINUATION_SCOPE",
        )?;
    }
    if matches!(attempt, 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14) {
        need(
            read_private(&f.cases.join("observation-continuation-started-06"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_HISTORY_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-06")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_HISTORY_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if attempt == 8 {
        need(
            read_private(&f.cases.join("observation-continuation-started-07"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_RETAINED_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-07")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_RETAINED_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if matches!(attempt, 9 | 10 | 11 | 12 | 13 | 14) {
        need(
            read_private(&f.cases.join("observation-continuation-started-08"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_J6_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-08")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_J6_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if matches!(attempt, 10 | 11 | 12 | 13 | 14) {
        need(
            read_private(&f.cases.join("observation-continuation-started-09"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_COMPLETED_IMPORT_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-09")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_COMPLETED_IMPORT_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if matches!(attempt, 11 | 12 | 13 | 14) {
        need(
            read_private(&f.cases.join("observation-continuation-started-10"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_BOUND_IMPORT_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-10")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_BOUND_IMPORT_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if attempt == 12 {
        need(
            read_private(&f.cases.join("observation-continuation-started-11"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_PARALLEL_DISCOVERY_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-11")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_PARALLEL_DISCOVERY_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if attempt == 13 {
        need(
            read_private(&f.cases.join("observation-continuation-started-12"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_VERIFIED_READ_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-12")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_VERIFIED_READ_PREDECESSOR_INCOMPLETE",
        )?;
    }
    if attempt == 14 {
        need(
            read_private(&f.cases.join("observation-continuation-started-13"), 64)?.as_slice()
                == b"S25_PRIVATE_PHASE_READY\n",
            "S25_OBSERVE_SHARED_DEADLINE_PREDECESSOR",
        )?;
        need(
            matches!(std::fs::symlink_metadata(f.cases.join("observation-continuation-completed-13")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_OBSERVE_SHARED_DEADLINE_PREDECESSOR_INCOMPLETE",
        )?;
    }
    let mut configs = Vec::new();
    for (owner, name) in ["alice", "bob"].into_iter().enumerate() {
        let prior: Value = checked(
            serde_json::from_slice(&read_private(
                &f.cases
                    .join(format!("{name}-owner-signed-continuation-05.json")),
                128 * 1024,
            )?),
            "S25_OBSERVE_PRIOR_CONFIG",
        )?;
        let observed: Value = checked(
            serde_json::from_slice(&read_private(
                &f.cases.join(format!("{name}-owner-observe.json")),
                128 * 1024,
            )?),
            "S25_OBSERVE_CONFIG",
        )?;
        let mut expected = prior;
        expected["history_blocks"] = json!(f.source.join("offline-hop-0-blocks"));
        expected["history_target"] = json!(6);
        if owner == 0 {
            expected["open_mode"] = json!("published");
        }
        need(
            observed == expected && observed["services"]["archive_codec"] == "j4",
            "S25_OBSERVE_EXACT_RETAINED_CONFIG",
        )?;
        let next = if attempt == 7 {
            let mut next = observed.clone();
            next["services"]["archive_codec"] = json!("j5");
            next["services"]["archive_worker"] = role_value("CEC_PNDR_S25_J5_ARCHIVE_WORKER")?;
            let mut reverted = next.clone();
            reverted["services"]["archive_codec"] = observed["services"]["archive_codec"].clone();
            reverted["services"]["archive_worker"] = observed["services"]["archive_worker"].clone();
            need(
                reverted == observed,
                "S25_OBSERVE_ONLY_J5_CODEC_WORKER_CHANGED",
            )?;
            json_new(
                &f.cases.join(format!("{name}-owner-observe-07.json")),
                &next,
            )?;
            next
        } else if attempt == 8 {
            let retained: Value = checked(
                serde_json::from_slice(&read_private(
                    &f.cases.join(format!("{name}-owner-observe-07.json")),
                    128 * 1024,
                )?),
                "S25_OBSERVE_RETAINED_J5_CONFIG",
            )?;
            let mut expected = observed.clone();
            expected["services"]["archive_codec"] = json!("j5");
            expected["services"]["archive_worker"] = role_value("CEC_PNDR_S25_J5_ARCHIVE_WORKER")?;
            need(retained == expected, "S25_OBSERVE_RETAINED_J5_CONFIG_EXACT")?;
            json_new(
                &f.cases.join(format!("{name}-owner-observe-08.json")),
                &retained,
            )?;
            retained
        } else if matches!(attempt, 9 | 10 | 11 | 12 | 13 | 14) {
            let previous: Value = checked(
                serde_json::from_slice(&read_private(
                    &f.cases.join(format!("{name}-owner-observe-08.json")),
                    128 * 1024,
                )?),
                "S25_OBSERVE_J6_PREVIOUS_CONFIG",
            )?;
            let seventh: Value = checked(
                serde_json::from_slice(&read_private(
                    &f.cases.join(format!("{name}-owner-observe-07.json")),
                    128 * 1024,
                )?),
                "S25_OBSERVE_J6_PREVIOUS_BINDING",
            )?;
            let mut reverted = previous.clone();
            reverted["services"]["archive_codec"] = observed["services"]["archive_codec"].clone();
            reverted["services"]["archive_worker"] = observed["services"]["archive_worker"].clone();
            need(
                previous == seventh
                    && previous["services"]["archive_codec"] == "j5"
                    && reverted == observed,
                "S25_OBSERVE_J6_ORIGINAL_BINDING",
            )?;
            let mut next = previous.clone();
            next["services"]["archive_codec"] = json!("j6");
            next["services"]["archive_worker"] = role_value("CEC_PNDR_S25_J6_ARCHIVE_WORKER")?;
            let mut reverted = next.clone();
            reverted["services"]["archive_codec"] = previous["services"]["archive_codec"].clone();
            reverted["services"]["archive_worker"] = previous["services"]["archive_worker"].clone();
            need(
                reverted == previous,
                "S25_OBSERVE_ONLY_J6_CODEC_WORKER_CHANGED",
            )?;
            if matches!(attempt, 10 | 11 | 12 | 13 | 14) {
                let previous_attempt = if attempt == 14 {
                    13
                } else if attempt == 13 {
                    12
                } else if attempt == 12 {
                    11
                } else if attempt == 11 {
                    10
                } else {
                    9
                };
                let raw = read_private(
                    &f.cases
                        .join(format!("{name}-owner-observe-{previous_attempt:02}.json")),
                    128 * 1024,
                )?;
                if matches!(attempt, 11 | 12) {
                    need(
                        raw.as_slice()
                            == read_private(
                                &f.cases.join(format!("{name}-owner-observe-09.json")),
                                128 * 1024,
                            )?
                            .as_slice(),
                        "S25_OBSERVE_BOUND_IMPORT_PREVIOUS_BYTES",
                    )?;
                }
                let ninth: Value = checked(
                    serde_json::from_slice(&raw),
                    "S25_OBSERVE_COMPLETED_IMPORT_CONFIG",
                )?;
                if matches!(attempt, 13 | 14) {
                    let mut reverted = ninth.clone();
                    reverted["services"]["provider_worker"] =
                        next["services"]["provider_worker"].clone();
                    need(
                        reverted == next,
                        "S25_OBSERVE_PREVIOUS_DISCOVERY_ONLY_DELTA",
                    )?;
                } else {
                    need(ninth == next, "S25_OBSERVE_COMPLETED_IMPORT_CONFIG_EXACT")?;
                }
                let path = f
                    .cases
                    .join(format!("{name}-owner-observe-{attempt:02}.json"));
                if matches!(attempt, 12 | 13 | 14) {
                    next = ninth.clone();
                    next["services"]["provider_worker"] =
                        role_value("CEC_PNDR_S25_DISCOVERY_WORKER")?;
                    let mut reverted = next.clone();
                    reverted["services"]["provider_worker"] =
                        ninth["services"]["provider_worker"].clone();
                    need(
                        reverted == ninth,
                        "S25_OBSERVE_ONLY_DISCOVERY_WORKER_CHANGED",
                    )?;
                    json_new(&path, &next)?;
                    need(
                        checked(
                            serde_json::from_slice::<Value>(&read_private(&path, 128 * 1024)?),
                            "S25_OBSERVE_PARALLEL_DISCOVERY_CONFIG",
                        )? == next,
                        "S25_OBSERVE_PARALLEL_DISCOVERY_CONFIG_PERSISTED",
                    )?;
                } else {
                    write_private_new(&path, &raw)?;
                    need(
                        read_private(&path, 128 * 1024)?.as_slice() == raw.as_slice(),
                        "S25_OBSERVE_COMPLETED_IMPORT_CONFIG_BYTES",
                    )?;
                    next = ninth;
                }
            } else {
                json_new(
                    &f.cases.join(format!("{name}-owner-observe-09.json")),
                    &next,
                )?;
            }
            next
        } else {
            observed
        };
        checked(
            serde_json::from_value::<OwnerRuntimeConfig>(next.clone()),
            "S25_OBSERVE_TYPED_CONFIG",
        )?;
        configs.push(next);
    }
    let [alice, bob]: [Value; 2] = configs.try_into().map_err(|_| "S25_OBSERVE_OWNER_COUNT")?;
    let client = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_OBSERVE_RETAINED_CLIENT",
    )?;
    let (retained, confirmation) = retained_contact_action(&client, "ca")?;
    let Command::Confirm { command_id, quote } = confirmation else {
        return Err("S25_OBSERVE_RETAINED_CONFIRMATION");
    };
    let local = retained.local_request_id().to_owned();
    drop(client);
    let request_id = quote.request_id.clone().ok_or("S25_OBSERVE_REQUEST")?;
    let candidate = read_private(&f.source.join("offline-hop-0-candidate.bin"), 32768)?;
    marker(&f, started_marker)?;
    // This is a read-only original-operation check under the genuine Published
    // authority. A current pending WAL is refused before opening, never adopted.
    let root = f.cases.join("alice");
    let snapshot = stopped_keyring_snapshot(&root.join("keyring"))?;
    let selected = snapshot
        .iter()
        .find(|(name, _)| name == "current-head")
        .ok_or("S25_OBSERVE_HEAD")?;
    let selection: [u8; 32] = Sha256::digest(selected.1.as_slice()).into();
    need(
        !selected_pending_wal(&snapshot, selection),
        "S25_OBSERVE_NO_PENDING_PUBLICATION",
    )?;
    let original = pndr_recovery::Original(
        read_private(&root.join("original"), 160)?
            .as_slice()
            .try_into()
            .map_err(|_| "S25_OBSERVE_ORIGINAL")?,
    );
    let authority = crate::pndr_s18_capacity::connect_authority_with_archive_codec(
        &original,
        &base.join("p"),
        &f.cases
            .join(format!("observation-{attempt:02}-preflight-verifier")),
        archive_codec,
    )?;
    let mut payer = f.open_with_authority(root, authority.authority)?;
    let id: [u8; 16] = hex::decode(&command_id)
        .map_err(|_| "S25_OBSERVE_COMMAND")?
        .try_into()
        .map_err(|_| "S25_OBSERVE_COMMAND")?;
    let operations = checked(
        payer
            .wallet
            .store
            .pndr_workflow_operations(None, api::MAX_ACTIVITY),
        "S25_OBSERVE_OPERATIONS",
    )?;
    need(
        operations.len() == 1 && operations[0].command == id && operations[0].quote == quote,
        "S25_OBSERVE_ONE_EXACT_OPERATION",
    )?;
    let native = operations[0].native_command;
    need(
        checked(
            payer.wallet.pndr_owner_proof_dispatched(native),
            "S25_OBSERVE_DISPATCH",
        )? && checked(
            payer.wallet.store.pndr_workflow_initial_protection(&native),
            "S25_OBSERVE_PROTECTION",
        )?,
        "S25_OBSERVE_PROTECTED_ORIGINAL",
    )?;
    let outbox = checked(
        payer.wallet.store.pndr_outbox(&native),
        "S25_OBSERVE_OUTBOX",
    )?
    .ok_or("S25_OBSERVE_OUTBOX")?;
    need(
        outbox.bytes.as_slice() == candidate.as_slice(),
        "S25_OBSERVE_EXACT_RELEASED_CANDIDATE",
    )?;
    let frames = checked(
        payer.wallet.store.pndr_frames(&native),
        "S25_OBSERVE_FRAMES",
    )?
    .ok_or("S25_OBSERVE_FRAMES")?;
    need(frames.len() == 2, "S25_OBSERVE_RETAINED_FRAMES")?;
    for frame in &frames {
        for (purpose, bytes) in [
            (cec_crypto::pndr_nd1::Purpose::Note, frame.note.as_slice()),
            (
                cec_crypto::pndr_nd1::Purpose::LaterReference,
                frame.reference.as_slice(),
            ),
        ] {
            need(
                checked(
                    cec_crypto::pndr_nd1::parse_frame(bytes, purpose),
                    "S25_OBSERVE_PADDED_FRAME",
                )?
                .policy
                    == cec_crypto::pndr_nd1::EnvelopePolicy::PaddedV2,
                "S25_OBSERVE_PADDED_FRAME",
            )?;
        }
    }
    checked(
        payer.wallet.store.audit_pndr_send(),
        "S25_OBSERVE_NATIVE_LOCK_BINDING",
    )?;
    if matches!(attempt, 8 | 9 | 10 | 11 | 12 | 13 | 14) {
        need(
            payer.view.height() == 6
                && checked(
                    payer.view.applied(&outbox.tx),
                    "S25_OBSERVE_APPLIED_HISTORY",
                )?
                .is_some()
                && checked(
                    payer.wallet.store.state_data(&outbox.tx),
                    "S25_OBSERVE_FINANCIAL_STATE",
                )?
                .is_some_and(|state| state.state == CurrentState::Checkpointed),
            "S25_OBSERVE_AUTHENTICATED_COMPLETED_HISTORY",
        )?;
        let included = checked(
            payer
                .wallet
                .pndr_inspect_inclusion(&mut payer.view, &f.genesis.crypto(), native),
            "S25_OBSERVE_EXACT_INCLUSION",
        )?;
        drop(included); // Observation only; the original retirement is already committed.
        let (_, locks) = checked(
            payer.wallet.store.inspection_notes_and_locks(),
            "S25_OBSERVE_RETIRED_LOCKS",
        )?;
        need(locks.is_empty(), "S25_OBSERVE_RETIRED_INPUT_LOCKS")?;
        println!(
            "S25_OBSERVATION_COMPLETED_HISTORY verifiedheight=6 checkpointed=1 inputlocks=0 newhistoryreplay=0"
        );
    }
    if attempt == 10 {
        let progress = checked(
            payer.wallet.store.pndr_progress(),
            "S25_OBSERVE_COMPLETED_IMPORT_PROGRESS",
        )?;
        need(
            progress.delivered == 1 && progress.reconciled == 1 && progress.completed == 1,
            "S25_OBSERVE_COMPLETED_IMPORT_COUNTS",
        )?;
        let delivery = checked(
            payer.wallet.store.pndr_delivery(1),
            "S25_OBSERVE_COMPLETED_IMPORT_DELIVERY",
        )?;
        let state = checked(
            payer.wallet.store.pndr_delivery_state(1),
            "S25_OBSERVE_COMPLETED_IMPORT_STATE",
        )?;
        let nf = state.nullifier.ok_or("S25_OBSERVE_COMPLETED_IMPORT_NOTE")?;
        let note = checked(
            payer.wallet.store.note_data(&nf),
            "S25_OBSERVE_COMPLETED_IMPORT_NOTE",
        )?
        .ok_or("S25_OBSERVE_COMPLETED_IMPORT_NOTE")?;
        let association = checked(
            payer.wallet.store.pndr_association(&nf),
            "S25_OBSERVE_COMPLETED_IMPORT_ASSOCIATION",
        )?
        .ok_or("S25_OBSERVE_COMPLETED_IMPORT_ASSOCIATION")?;
        need(
            state.disposition == crate::wallet_store::pndr_import::ImportDisposition::Imported
                && delivery.frame == frames[1].note
                && delivery.reference.as_deref() == Some(frames[1].reference.as_slice())
                && note.internal
                && note.value == 199
                && note.origin == outbox.tx
                && association.tid == outbox.tx
                && association.nullifier == nf
                && association.commitment == note.commitment
                && association.action == note.action,
            "S25_OBSERVE_COMPLETED_SENDER_IMPORT_BINDING",
        )?;
        let (retained_outbox, expected_change) = checked(
            payer.wallet.store.pndr_outbox_with_change(&native),
            "S25_OBSERVE_COMPLETED_IMPORT_EXPECTED_CHANGE",
        )?;
        need(
            retained_outbox.tx == outbox.tx && retained_outbox.bytes == outbox.bytes,
            "S25_OBSERVE_COMPLETED_IMPORT_SAME_OUTBOX",
        )?;
        checked(
            expected_change.check(outbox.tx, &note, &association),
            "S25_OBSERVE_COMPLETED_IMPORT_EXACT_CHANGE",
        )?;
        let eligibility = checked(
            payer.wallet.pndr_eligible(&mut payer.view, nf),
            "S25_OBSERVE_COMPLETED_IMPORT_ELIGIBILITY",
        )?;
        drop(eligibility); // Read-only verification; no reservation or proof dispatch.
        println!(
            "S25_OBSERVATION_COMPLETED_IMPORT delivered=1 reconciled=1 completed=1 ownedchange=199 eligible=1 newprivatepublications=0"
        );
    }
    if matches!(attempt, 11 | 12 | 13 | 14) {
        let intent = checked(
            payer.wallet.store.intent_data(&native),
            "S25_OBSERVE_BOUND_IMPORT_INTENT",
        )?;
        need(
            intent.inputs.len() == 1
                && intent.amount == 500
                && intent.change == 199
                && intent.original.is_none(),
            "S25_OBSERVE_BOUND_IMPORT_ORIGINAL_SCOPE",
        )?;
        let progress = checked(
            payer.wallet.store.pndr_progress(),
            "S25_OBSERVE_BOUND_IMPORT_PROGRESS",
        )?;
        need(
            progress.delivered == 2 && progress.reconciled == 2 && progress.completed == 2,
            "S25_OBSERVE_BOUND_IMPORT_COUNTS",
        )?;
        let (_, expected_change) = checked(
            payer.wallet.store.pndr_outbox_with_change(&native),
            "S25_OBSERVE_BOUND_IMPORT_CHANGE",
        )?;
        let mut sender_matches = 0usize;
        let mut prior_inputs = std::collections::BTreeSet::new();
        let mut prior_value = 0u64;
        for sequence in 1..=progress.delivered {
            let delivery = checked(
                payer.wallet.store.pndr_delivery(sequence),
                "S25_OBSERVE_BOUND_IMPORT_DELIVERY",
            )?;
            let state = checked(
                payer.wallet.store.pndr_delivery_state(sequence),
                "S25_OBSERVE_BOUND_IMPORT_STATE",
            )?;
            need(
                state.disposition == crate::wallet_store::pndr_import::ImportDisposition::Imported,
                "S25_OBSERVE_BOUND_IMPORT_DISPOSITION",
            )?;
            let nf = state
                .nullifier
                .ok_or("S25_OBSERVE_BOUND_IMPORT_NULLIFIER")?;
            let note = checked(
                payer.wallet.store.note_data(&nf),
                "S25_OBSERVE_BOUND_IMPORT_NOTE",
            )?
            .ok_or("S25_OBSERVE_BOUND_IMPORT_NOTE")?;
            let association = checked(
                payer.wallet.store.pndr_association(&nf),
                "S25_OBSERVE_BOUND_IMPORT_ASSOCIATION",
            )?
            .ok_or("S25_OBSERVE_BOUND_IMPORT_ASSOCIATION")?;
            need(
                association.nullifier == nf
                    && association.tid == note.origin
                    && association.commitment == note.commitment
                    && association.action == note.action
                    && note.position == Some(association.position)
                    && checked(
                        payer.view.applied(&association.tid),
                        "S25_OBSERVE_BOUND_IMPORT_APPLIED",
                    )?
                    .is_some()
                    && checked(
                        payer.view.commitment(association.position),
                        "S25_OBSERVE_BOUND_IMPORT_COMMITMENT",
                    )? == note.commitment,
                "S25_OBSERVE_BOUND_IMPORT_NATIVE_BINDING",
            )?;
            if delivery.frame == frames[1].note
                && delivery.reference.as_deref() == Some(frames[1].reference.as_slice())
            {
                sender_matches += 1;
                need(
                    note.internal && note.origin == outbox.tx && note.value == 199,
                    "S25_OBSERVE_BOUND_IMPORT_SENDER_CHANGE",
                )?;
                checked(
                    expected_change.check(outbox.tx, &note, &association),
                    "S25_OBSERVE_BOUND_IMPORT_EXACT_CHANGE",
                )?;
                let eligible = checked(
                    payer.wallet.pndr_eligible(&mut payer.view, nf),
                    "S25_OBSERVE_BOUND_IMPORT_ELIGIBILITY",
                )?;
                drop(eligible);
            } else {
                need(
                    intent.inputs.contains(&nf)
                        && prior_inputs.insert(nf)
                        && checked(
                            payer.view.spend(&nf),
                            "S25_OBSERVE_BOUND_IMPORT_CONSUMPTION",
                        )? == Some(outbox.tx),
                    "S25_OBSERVE_BOUND_IMPORT_PRIOR_INPUT",
                )?;
                prior_value = prior_value
                    .checked_add(note.value)
                    .ok_or("S25_OBSERVE_BOUND_IMPORT_VALUE")?;
            }
        }
        need(
            sender_matches == 1
                && prior_inputs.len() == intent.inputs.len()
                && intent.inputs.iter().all(|nf| prior_inputs.contains(nf))
                && prior_value
                    == quote
                        .total_debit
                        .checked_add(intent.change)
                        .ok_or("S25_OBSERVE_BOUND_IMPORT_VALUE")?,
            "S25_OBSERVE_BOUND_IMPORT_COMPLETE_ORIGINAL_SCOPE",
        )?;
        println!(
            "S25_OBSERVATION_BOUND_IMPORT delivered=2 reconciled=2 completed=2 senderdeliveryunique=1 priorconsumedinputs=1 ownedchange=199 eligible=1 newprivatepublications=0"
        );
    }
    let actual_selection = checked(
        checked(payer.wallet.store.joint_head(), "S25_OBSERVE_HEAD")?.selection_hash(),
        "S25_OBSERVE_SELECTION",
    )?;
    need(actual_selection == selection, "S25_OBSERVE_HEAD_UNCHANGED")?;
    let tx_hex = hex::encode(outbox.tx);
    drop(payer);
    println!(
        "S25_OBSERVATION_CONTINUATION releasedcandidate=1 originaloperation=1 initialprotection=1 newproof=0 newrelease=0 carrier=isolated_local"
    );
    finish_observed_operation(
        &f,
        alice,
        bob,
        command_id,
        local,
        tx_hex,
        request_id,
        completion_marker,
        &format!("observation-{attempt:02}-final-readback-verifier"),
    )
}

#[test]
#[ignore = "explicit observation-only retained released S25 continuation06; authenticated services06 and local carrier04 live"]
fn retained_released_observation_continuation_06() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_OBSERVATION_CONTINUATION_06 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_OBSERVATION_CONTINUATION_06 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(6);
    if let Err(stage) = result {
        eprintln!("S25_OBSERVATION_CONTINUATION_06 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_OBSERVATION_CONTINUATION_06_FAILED");
}

#[test]
#[ignore = "explicit observation-only retained released S25 J5 continuation07; authenticated services07 and local carrier05 live"]
fn retained_j5_history_observation_continuation_07() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_J5_OBSERVATION_CONTINUATION_07 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_J5_OBSERVATION_CONTINUATION_07 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(7);
    if let Err(stage) = result {
        eprintln!("S25_J5_OBSERVATION_CONTINUATION_07 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_J5_OBSERVATION_CONTINUATION_07_FAILED");
}

#[test]
#[ignore = "explicit observation-only retained checkpointed S25 continuation08; authenticated services08 and local carrier06 live"]
fn retained_checkpointed_observation_continuation_08() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_CHECKPOINTED_OBSERVATION_08 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_CHECKPOINTED_OBSERVATION_08 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(8);
    if let Err(stage) = result {
        eprintln!("S25_CHECKPOINTED_OBSERVATION_08 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_CHECKPOINTED_OBSERVATION_08_FAILED");
}

#[test]
#[ignore = "explicit observation-only retained checkpointed S25 J6 continuation09; authenticated services09 and local carrier07 live"]
fn retained_j6_checkpointed_observation_continuation_09() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_J6_OBSERVATION_09 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_J6_OBSERVATION_09 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(9);
    if let Err(stage) = result {
        eprintln!("S25_J6_OBSERVATION_09 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_J6_OBSERVATION_09_FAILED");
}

#[test]
#[ignore = "explicit observation-only all-six committed S25 continuation10; authenticated services10 and local carrier08 live, native7 forbidden"]
fn retained_completed_import_observation_continuation_10() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_COMPLETED_IMPORT_OBSERVATION_10 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_COMPLETED_IMPORT_OBSERVATION_10 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(10);
    if let Err(stage) = result {
        eprintln!("S25_COMPLETED_IMPORT_OBSERVATION_10 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_COMPLETED_IMPORT_OBSERVATION_10_FAILED");
}

/// Stopped DATA inspection only: no authority connection, actor, signing,
/// publication completion or spendability permit is constructed here.
fn stopped_import_state_audit() -> Check {
    use crate::wallet_store::WalletStore;
    use crate::wallet_v2::WalletV2;
    use cec_abci::{
        incremental::VerifiedIncremental,
        joint_head::{Context, OpenedJointHead},
    };
    use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
    let f = Fixture::load_s25_completed_readback()?;
    let base = Path::new(ROOT);
    for socket in [
        base.join("a.sock"),
        base.join("b.sock"),
        base.join("p/c.sock"),
    ]
    .into_iter()
    .chain(
        ["sa", "ra", "sb", "rb", "qa", "qb"].map(|name| base.join("p").join(name).join("m.sock")),
    )
    .chain((0..6).map(|slot| base.join(format!("p/g{slot}/m.sock"))))
    {
        need(
            matches!(std::fs::symlink_metadata(socket), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "S25_IMPORT_AUDIT_REQUIRES_STOPPED_SERVICES",
        )?;
    }
    let client = checked(
        RuntimeClient::open(&base.join("a.sock"), &base.join("ca")),
        "S25_IMPORT_AUDIT_RETAINED_CLIENT",
    )?;
    let (_, confirmation) = retained_contact_action(&client, "ca")?;
    let Command::Confirm { command_id, quote } = confirmation else {
        return Err("S25_IMPORT_AUDIT_RETAINED_CONFIRMATION");
    };
    drop(client);
    let command: [u8; 16] = hex::decode(command_id)
        .map_err(|_| "S25_IMPORT_AUDIT_COMMAND")?
        .try_into()
        .map_err(|_| "S25_IMPORT_AUDIT_COMMAND")?;
    for name in ["alice", "bob"] {
        let root = f.cases.join(name);
        let keyring = root.join("keyring");
        let before = stopped_keyring_snapshot(&keyring)?;
        let audit = (|| -> Check<Value> {
            let original_head = before
                .iter()
                .find(|(name, _)| name == "current-head")
                .ok_or("S25_IMPORT_AUDIT_HEAD")?;
            let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
            let c = f.genesis.ledger().context();
            let context = Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            };
            let indexed = root.join("wallet/indexed-objects-v2");
            let guarded = before.iter().any(|(name, _)| name == "pndr-publication-v1");
            let identity = identity
                .as_slice()
                .try_into()
                .map_err(|_| "S25_IMPORT_AUDIT_IDENTITY")?;
            let head = checked(
                if guarded {
                    OpenedJointHead::open_guarded(
                        &keyring,
                        &indexed.join("objects"),
                        context,
                        identity,
                    )
                } else {
                    OpenedJointHead::open(&keyring, &indexed.join("objects"), context, identity)
                },
                "S25_IMPORT_AUDIT_DATA_OPEN",
            )?;
            need(
                checked(head.selected_head_bytes(), "S25_IMPORT_AUDIT_SELECTED_HEAD")?.as_slice()
                    == original_head.1.as_slice(),
                "S25_IMPORT_AUDIT_SELECTED_HEAD_UNCHANGED",
            )?;
            let store = checked(
                WalletStore::open_joint(&indexed, head),
                "S25_IMPORT_AUDIT_STORE",
            )?;
            let mut view = checked(
                VerifiedIncremental::restore(
                    &f.genesis,
                    checked(store.joint_head(), "S25_IMPORT_AUDIT_HEAD")?,
                    &root.join("public-pages"),
                ),
                "S25_IMPORT_AUDIT_HISTORY",
            )?;
            let mut wallet = WalletV2::from_store(store);
            if guarded {
                need(
                    wallet.store.check_native_writable().is_err(),
                    "S25_IMPORT_AUDIT_GUARDED",
                )?;
            }
            let progress = checked(wallet.store.pndr_progress(), "S25_IMPORT_AUDIT_PROGRESS")?;
            need(progress.delivered <= 32, "S25_IMPORT_AUDIT_DELIVERY_BOUND")?;
            let ring = checked(wallet.store.pndr_ring(), "S25_IMPORT_AUDIT_RING")?;
            let mut note_grants = 0usize;
            let mut reference_grants = 0usize;
            let mut recipient_grants = 0usize;
            let mut change_grants = 0usize;
            for grant in &ring {
                let context = checked(
                    DeliveryContext::decode(&grant.context),
                    "S25_IMPORT_AUDIT_GRANT_CONTEXT",
                )?;
                match context.purpose() {
                    Purpose::Note => note_grants += 1,
                    Purpose::LaterReference => reference_grants += 1,
                }
                match context.role() {
                    1 => recipient_grants += 1,
                    2 => change_grants += 1,
                    _ => return Err("S25_IMPORT_AUDIT_GRANT_ROLE"),
                }
            }
            let mut waiting_key = 0usize;
            let mut pending = 0usize;
            let mut imported = 0usize;
            let mut refused = 0usize;
            for sequence in 1..=progress.delivered {
                match checked(
                    wallet.store.pndr_delivery_state(sequence),
                    "S25_IMPORT_AUDIT_DELIVERY_STATE",
                )?
                .disposition
                {
                    crate::wallet_store::pndr_import::ImportDisposition::WaitingKey => {
                        waiting_key += 1
                    }
                    crate::wallet_store::pndr_import::ImportDisposition::Pending => pending += 1,
                    crate::wallet_store::pndr_import::ImportDisposition::Imported => imported += 1,
                    crate::wallet_store::pndr_import::ImportDisposition::Refused => refused += 1,
                }
            }
            let operations = checked(
                wallet
                    .store
                    .pndr_workflow_operations(None, api::MAX_ACTIVITY),
                "S25_IMPORT_AUDIT_OPERATIONS",
            )?;
            let (notes, locks) = checked(
                wallet.store.inspection_notes_and_locks(),
                "S25_IMPORT_AUDIT_NOTES",
            )?;
            let mut outbox_count = 0usize;
            let mut frame_count = 0usize;
            let mut initial_protection = false;
            let mut change_present = false;
            let mut change_bound = false;
            let mut change_applied = false;
            if name == "alice" {
                need(
                    operations.len() == 1
                        && operations[0].command == command
                        && operations[0].quote == quote,
                    "S25_IMPORT_AUDIT_ORIGINAL_OPERATION",
                )?;
                let native = operations[0].native_command;
                let (outbox, expected) = checked(
                    wallet.store.pndr_outbox_with_change(&native),
                    "S25_IMPORT_AUDIT_OUTBOX",
                )?;
                need(
                    outbox.bytes.as_slice()
                        == read_private(&f.source.join("offline-hop-0-candidate.bin"), 32768)?
                            .as_slice(),
                    "S25_IMPORT_AUDIT_EXACT_CANDIDATE",
                )?;
                outbox_count = 1;
                frame_count =
                    checked(wallet.store.pndr_frames(&native), "S25_IMPORT_AUDIT_FRAMES")?
                        .map_or(0, |frames| frames.len() * 2);
                initial_protection = checked(
                    wallet.store.pndr_workflow_initial_protection(&native),
                    "S25_IMPORT_AUDIT_PROTECTION",
                )?;
                for note in &notes {
                    if note.internal && note.origin == outbox.tx {
                        change_present = true;
                        if let Some(association) = checked(
                            wallet.store.pndr_association(&note.nullifier),
                            "S25_IMPORT_AUDIT_ASSOCIATION",
                        )? {
                            change_bound |= expected.check(outbox.tx, note, &association).is_ok();
                            change_applied |= checked(
                                view.applied(&association.tid),
                                "S25_IMPORT_AUDIT_APPLIED",
                            )?
                            .is_some();
                        }
                    }
                }
            } else {
                need(
                    operations.is_empty(),
                    "S25_IMPORT_AUDIT_RECIPIENT_HAS_NO_SPENDING_COMMAND",
                )?;
            }
            Ok(
                json!({"owner":name,"verified_height":view.height(),"guarded":guarded,
                "delivered":progress.delivered,"reconciled":progress.reconciled,"completed":progress.completed,
                "ring_count":ring.len(),"note_grants":note_grants,"reference_grants":reference_grants,
                "recipient_grants":recipient_grants,"change_grants":change_grants,
                "waiting_key":waiting_key,"pending":pending,"imported":imported,"refused":refused,
                "outboxes":outbox_count,"frames":frame_count,"initial_protection":initial_protection,
                "input_locks":locks.len(),"sender_change_note_present":change_present,
                "sender_change_association_bound":change_bound,"sender_change_historical_applied":change_applied,
                "current_eligibility":Option::<bool>::None,"eligibility_verified":false,
                "current_protection":"unknown","new_proofs":0,"new_publications":0}),
            )
        })();
        if let Err(stage) = &audit {
            eprintln!("S25_STOPPED_IMPORT_AUDIT FAIL {stage}");
        }
        let after = stopped_keyring_snapshot(&keyring)?;
        need(
            before.len() == after.len()
                && before
                    .iter()
                    .zip(&after)
                    .all(|((a, av), (b, bv))| a == b && av.as_slice() == bv.as_slice()),
            "S25_IMPORT_AUDIT_EXACT_HEAD_MARKER_WAL_PRESERVATION",
        )?;
        let result = audit?;
        println!(
            "S25_STOPPED_IMPORT_AUDIT {}",
            checked(serde_json::to_string(&result), "S25_IMPORT_AUDIT_REPORT")?
        );
        println!("S25_STOPPED_IMPORT_AUDIT owner={name} exactheadmarkerwalpreserved=true");
    }
    Ok(())
}

#[test]
#[ignore = "stopped original S25 import DATA audit only; no services, actors, proof, publication or eligibility authority"]
fn retained_stopped_import_state_audit_only() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_STOPPED_IMPORT_AUDIT FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_STOPPED_IMPORT_AUDIT FAIL PANIC");
        }
    }));
    let result = stopped_import_state_audit();
    if let Err(stage) = result {
        eprintln!("S25_STOPPED_IMPORT_AUDIT FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_STOPPED_IMPORT_AUDIT_FAILED");
}

#[test]
#[ignore = "explicit observation-only all-six committed S25 continuation11; authenticated services11 and local carrier09 live, native7 forbidden"]
fn retained_bound_import_observation_continuation_11() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_BOUND_IMPORT_OBSERVATION_11 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_BOUND_IMPORT_OBSERVATION_11 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(11);
    if let Err(stage) = result {
        eprintln!("S25_BOUND_IMPORT_OBSERVATION_11 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_BOUND_IMPORT_OBSERVATION_11_FAILED");
}

#[test]
#[ignore = "explicit observation-only all-six committed S25 continuation12; authenticated services12 and local carrier10 live, parallel discovery pin, native7 forbidden"]
fn retained_parallel_discovery_observation_continuation_12() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_PARALLEL_DISCOVERY_OBSERVATION_12 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_PARALLEL_DISCOVERY_OBSERVATION_12 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(12);
    if let Err(stage) = result {
        eprintln!("S25_PARALLEL_DISCOVERY_OBSERVATION_12 FAIL {stage}");
    }
    assert!(
        result.is_ok(),
        "S25_PARALLEL_DISCOVERY_OBSERVATION_12_FAILED"
    );
}

#[test]
#[ignore = "explicit observation-only all-six committed S25 continuation13; authenticated services13 and local carrier11 live, scoped parallel discovery pin, native7 forbidden"]
fn retained_verified_read_observation_continuation_13() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_VERIFIED_READ_OBSERVATION_13 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_VERIFIED_READ_OBSERVATION_13 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(13);
    if let Err(stage) = result {
        eprintln!("S25_VERIFIED_READ_OBSERVATION_13 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_VERIFIED_READ_OBSERVATION_13_FAILED");
}

#[test]
#[ignore = "explicit observation-only all-six committed S25 continuation14; authenticated services14 and local carrier12 live, shared observation deadline, native7 forbidden"]
fn retained_shared_deadline_observation_continuation_14() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "S25_SHARED_DEADLINE_OBSERVATION_14 FAIL PANIC source={} line={}",
                location.file(),
                location.line()
            );
        } else {
            eprintln!("S25_SHARED_DEADLINE_OBSERVATION_14 FAIL PANIC");
        }
    }));
    let result = released_observation_continuation(14);
    if let Err(stage) = result {
        eprintln!("S25_SHARED_DEADLINE_OBSERVATION_14 FAIL {stage}");
    }
    assert!(result.is_ok(), "S25_SHARED_DEADLINE_OBSERVATION_14_FAILED");
}
