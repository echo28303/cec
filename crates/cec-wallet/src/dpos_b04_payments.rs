//! Finite normal-runtime payment substages. Recovery never reads the original
//! wallet. Recipient-owned note readback is explicitly separate from the normal
//! linked SystemClock receive/audit and actual onward proof/submission.
use super::*;
use crate::{
    pndr_api as api,
    runtime_ipc::{RuntimeResponse, TypedRuntimeCommand},
};
use cec_nam::{
    note::NATIVE,
    operation::{Candidate, Kind},
};

const PAYMENT_FEE: u64 = 7;

// Command identity survives every finite invocation and collector interruption.
// Other fresh_seed callers still create genuinely fresh identities exactly once.
fn command_material(purpose: &str) -> [u8; 32] {
    use std::os::unix::fs::MetadataExt;
    let path = root().join("retained").join(purpose);
    if !path.exists() {
        fresh_seed(&root().join("retained"), purpose);
    }
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .unwrap();
    let metadata = input.metadata().unwrap();
    assert!(metadata.is_file() && metadata.len() == 32 && metadata.mode() & 0o077 == 0);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    let mut bytes = [0; 32];
    input.read_exact(&mut bytes).unwrap();
    bytes
}

fn contact(command: api::Command) -> TypedRuntimeCommand {
    TypedRuntimeCommand::ContactPayment { operation: command }
}
fn observed(response: &RuntimeResponse) {
    assert!(response.status == crate::runtime_ipc::ResponseStatus::Observed);
    assert!(response.error_code.is_none());
}
fn contacts() -> Value {
    serde_json::from_slice(&fs::read(root().join("retained/payment-contacts.json")).unwrap())
        .unwrap()
}
fn contact_root(value: &Value, name: &str) -> Id {
    serde_json::from_value(value[name].clone()).unwrap()
}
fn verify_recovered_contact(fixture: &NativeFixture, name: &str, root_id: Id, deadline: Instant) {
    let bytes = fs::read(root().join("retained").join(format!("{name}-bundle"))).unwrap();
    let command = api::Command::VerifyContact {
        root_hex: hex::encode(root_id),
        label: format!("B04 independently retained {name}"),
        history_b64: vec![cec_api::encode(&bytes)],
    };
    let result = recovery_tail::phase(
        fixture,
        "execute",
        Some(contact(command.clone())),
        json!({"kind":"observed"}),
        &format!("recipient-verify-{name}"),
        deadline,
    );
    observed(&result);
    assert!(result.contact_payment.as_ref().unwrap().valid_for(&command));
}
fn verify_bob_contact(
    fixture: &NativeFixture,
    bob: &OriginalOwner,
    name: &str,
    root_id: Id,
    deadline: Instant,
) {
    let bytes = fs::read(root().join("retained").join(format!("{name}-bundle"))).unwrap();
    let command = api::Command::VerifyContact {
        root_hex: hex::encode(root_id),
        label: format!("B04 independently retained {name}"),
        history_b64: vec![cec_api::encode(&bytes)],
    };
    let result = normal_phase(
        fixture,
        bob,
        contact(command.clone()),
        json!({"kind":"observed"}),
        &format!("onward-verify-{name}"),
        deadline,
    );
    observed(&result);
    assert!(result.contact_payment.as_ref().unwrap().valid_for(&command));
}
fn operation(response: &RuntimeResponse, command_id: &str) -> api::ActivityItem {
    observed(response);
    let api::Response::Operation { operation } = response.contact_payment.as_ref().unwrap() else {
        panic!("normal owning operation observation required");
    };
    assert!(operation.valid());
    assert_eq!(operation.command_id.as_deref(), Some(command_id));
    assert!(operation.initial_protection == api::InitialProtection::Established);
    assert!(operation.transaction_id_hex.is_some());
    operation.clone()
}
fn wait_receipt(label: &str, deadline: Instant) -> Value {
    let path = root().join(format!("native/{label}-submit-1-durable-receipt"));
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "retain original contact operation; no replacement send"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn receipt_candidate(ledger: &cec_ledger::Ledger, receipt: &Value) -> Candidate {
    let bytes = cec_api::decode(
        receipt["receipt_b64"].as_str().unwrap(),
        cec_nam::operation::MAX_CANDIDATE + 65536,
    )
    .unwrap();
    // A retained receipt keeps its original authenticated authority tag after
    // later epoch transitions. Use the same historical resolver as inclusion.
    let checked = retained_receipt(ledger, &bytes);
    let candidate = Candidate::decode(checked.payment).unwrap();
    assert_eq!(
        receipt["tx_id_hex"],
        hex::encode(candidate.identity().unwrap())
    );
    candidate
}
fn exact_single_input(candidate: &Candidate, nullifier: Id, fee: u64) {
    assert!(matches!(candidate.body.kind, Kind::Transfer));
    assert_eq!(
        candidate
            .body
            .nullifiers
            .iter()
            .map(|nf| nf.bytes())
            .collect::<Vec<_>>(),
        vec![nullifier]
    );
    assert_eq!(
        candidate.body.outputs.len(),
        1,
        "full debit has one recipient output and no change"
    );
    assert_eq!(candidate.body.fee, fee);
}
fn confirmation(value: &Value, plan: &str) -> Value {
    if value["plan"] == plan
        && value["payout_atoms"].as_u64().is_some_and(|n| n > 0)
        && value["payout_nullifier"].is_string()
    {
        return value.clone();
    }
    let values: Vec<&Value> = if let Some(rows) = value.as_array() {
        rows.iter().collect()
    } else if let Some(rows) = value.as_object() {
        rows.values().collect()
    } else {
        vec![]
    };
    let found = values
        .into_iter()
        .filter_map(|child| {
            if child["plan"] == plan
                && child["payout_atoms"].as_u64().is_some_and(|n| n > 0)
                && child["payout_nullifier"].is_string()
            {
                Some(child.clone())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "one normal confirmed payout observation");
    found[0].clone()
}

/// Same S06 export boundary: after normal receive, open ONLY Bob's own selected
/// published wallet, complete its existing authenticated audit, and read back
/// the exact accepted incoming row. This neither imports a note nor proves
/// receipt on its own. The preceding normal ReceivedSpendability owns that fact.
// Same transport-only readiness probe as SavedCoordinator::start. No data,
// writer, publication or financial capability is returned by operation25.
fn bob_note_coordinator_ready(socket: &Path, deadline: Instant) -> bool {
    match fs::symlink_metadata(socket) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => panic!("Bob note coordinator endpoint unavailable: {error}"),
        Ok(_) => (),
    }
    let mut stream = match cec_abci::pndr_transport::connect_owner_nonblocking(socket) {
        Ok(stream) => stream,
        Err(cec_abci::pndr_publication::Error::Unavailable) => return false,
        Err(error) => panic!("Bob note coordinator transport refused: {error:?}"),
    };
    let probe = deadline.min(Instant::now() + Duration::from_secs(5));
    let mut request = b"PNDR-NATIVE-COORD-v1\n".to_vec();
    request.push(25);
    request.extend(0u64.to_be_bytes());
    http_write(&mut stream, &request, probe).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut expected = b"PNDR-NATIVE-COORD-RESULT-v1\n".to_vec();
    expected.push(6);
    expected.extend(0u64.to_be_bytes());
    let mut response = vec![0; expected.len()];
    let mut filled = 0;
    while filled < response.len() {
        stream
            .set_read_timeout(Some(http_wait(probe).unwrap()))
            .unwrap();
        let count = stream.read(&mut response[filled..]).unwrap();
        assert!(count > 0, "incomplete Bob note coordinator probe");
        http_wait(probe).unwrap();
        filled += count;
    }
    stream
        .set_read_timeout(Some(http_wait(probe).unwrap()))
        .unwrap();
    let mut extra = [0];
    assert!(response == expected && stream.read(&mut extra).unwrap() == 0);
    http_wait(probe).unwrap();
    true
}

fn bob_owned_note(
    fixture: &NativeFixture,
    bob: &OriginalOwner,
    transaction: Id,
    commitment: Id,
    deadline: Instant,
) -> crate::wallet_store::NamNoteData {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    assert!(Instant::now() < deadline);
    let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
    assert_eq!(bob.selected.directory(), Path::new(binding::RECIPIENT_ROOT));
    let genesis = wallet_genesis(fixture, deadline);
    let expected = bob.selected.expected_kit_account().unwrap();
    let archive = fixture.roles["archive"].archive();
    // Authenticate the same protected original kit; retained imports must stay
    // byte-identical. Keep its owning guard until this coordinator has stopped.
    let inputs = bob
        .selected
        .materialize_b04_original_services(&genesis, &expected, &archive)
        .unwrap();
    assert_eq!(inputs.directory(), root().join("imports/q/originals"));
    assert!(Instant::now() < deadline);
    let socket = root().join("q/c.sock");
    match fs::symlink_metadata(&socket) {
        Ok(before) => {
            assert!(before.file_type().is_socket());
            assert_eq!(before.uid(), unsafe { libc::geteuid() });
            assert_eq!(before.mode() & 0o7777, 0o600);
            let pinned = cec_core::local_socket::PinnedSocketPath::new(&socket).unwrap();
            let error = std::os::unix::net::UnixStream::connect(pinned.kernel_path())
                .expect_err("live q coordinator has a different cleanup owner");
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
            pinned.check_current().unwrap();
            let after = fs::symlink_metadata(&socket).unwrap();
            assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
            fs::remove_file(&socket).unwrap();
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => panic!("Bob note coordinator socket unavailable: {error}"),
    }
    let plan_path = root().join("native/imported-services-q.plan");
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(3);
    for path in [root().to_owned(), root().join("clock"), archive.path] {
        common::path_blob(&mut plan, &path);
    }
    plan.extend(archive.sha256);
    plan.extend([1, 1]);
    assert_eq!(
        crate::secret_store::read_private(&plan_path, 16384).unwrap(),
        plan,
        "the exact retained q mode3 plan is required"
    );
    let role = fixture
        .roles
        .get("recipient_coordinator")
        .expect("checked B04 q coordinator selection required");
    let mut coordinator = B04Service::start(
        role,
        &[
            std::ffi::OsStr::new("--local-current"),
            plan_path.as_os_str(),
        ],
        &stage_label("recipient-note-coordinator"),
        deadline,
    );
    loop {
        assert!(
            Instant::now() < deadline,
            "Bob note coordinator exceeded original action cutoff"
        );
        assert!(
            coordinator.0.try_wait().unwrap().is_none(),
            "Bob note coordinator stopped before readback"
        );
        if bob_note_coordinator_ready(&socket, deadline) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut current = bob
        .selected
        .open_current(
            &bob.request,
            &wallet_environment(fixture, deadline),
            &service_settings(fixture, &bob.selected),
            deadline,
        )
        .unwrap();
    let mut after = None;
    let mut found = Vec::new();
    loop {
        assert!(
            Instant::now() < deadline,
            "Bob own note audit exceeded original action cutoff"
        );
        let notes = current.wallet.store.nam_notes(after, 128).unwrap();
        for note in &notes {
            if note.origin == transaction && note.output_index == 0 && note.commitment == commitment
            {
                let opening = note.opening().unwrap();
                assert_eq!(opening.asset, NATIVE);
                assert!(opening.owner == current.wallet.nam_owner().unwrap());
                found.push(note.clone());
            }
        }
        if notes.len() < 128 {
            break;
        }
        after = notes.last().map(|note| note.nullifier);
    }
    assert_eq!(found.len(), 1, "exact independently received Bob output");
    assert!(Instant::now() < deadline);
    let note = found.remove(0);
    drop(current);
    coordinator.close(deadline);
    drop(inputs);
    note
}

/// One diagnostic invocation. The normal source-denied caller observes the
/// original command; only the current three writers' owning DATA getters follow.
pub(super) fn recipient_readback(tail: &SignedTail<'_>, deadline: Instant) {
    assert_eq!(selected_cut(), 44);
    assert_eq!(tail.current.ledger().height(), 43);
    for name in [
        "retained/recipient-send-command",
        "recovered/request-recipient-send-confirm.json",
        "recovered/request-recipient-send-quote.json",
        "recovered/account/saved/recipient-send-confirm-intent.cec",
        "native/recovery-pair-quote-recipient-send-confirm.json",
    ] {
        assert!(
            root().join(name).is_file(),
            "exact original Confirm and quote required"
        );
    }
    let material: [u8; 32] =
        crate::secret_store::read_private(&root().join("retained/recipient-send-command"), 32)
            .expect("original command material required; readback cannot create it")
            .try_into()
            .unwrap();
    let command_id = hex::encode(&material[..16]);
    let quote_path = root().join("native/recovery-pair-quote-recipient-send-confirm.json");
    let original: Value = serde_json::from_slice(&fs::read(&quote_path).unwrap()).unwrap();
    assert_eq!(original["schema"], "cec-dpos-b04-original-pair-quote-v1");
    let quote_alias: Value = serde_json::from_slice(
        &fs::read(root().join("recovered/request-recipient-send-quote.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(original["local_request_id"], quote_alias);
    let protected: PathBuf =
        serde_json::from_value(original["protected_observation"]["path"].clone()).unwrap();
    assert_eq!(
        protected,
        root().join("recovered/account/saved/recipient-send-quote-observation.cec")
    );
    let expected: Id =
        serde_json::from_value(original["protected_observation"]["sha256"].clone()).unwrap();
    assert!(sha(&fs::read(&protected).unwrap()) == expected);
    let quoted: RuntimeResponse =
        serde_json::from_slice(&serde_json::to_vec(&original["response"]).unwrap()).unwrap();
    observed(&quoted);
    let Some(api::Response::Quote { quote }) = quoted.contact_payment.as_ref() else {
        panic!("retained actual original quote required");
    };
    assert!(quote.valid());
    let context = tail.current.ledger().context();
    assert_eq!(quote.network_hex, hex::encode(context.network));
    assert_eq!(quote.config_hex, hex::encode(context.config));
    assert_eq!(quote.profile_hex, hex::encode(context.profile));
    assert_eq!(
        quote.genesis_hex,
        hex::encode(tail.current.ledger().genesis_hash())
    );
    let query = api::Command::Query {
        command_id: command_id.clone(),
    };
    let label = "recipient-send-readback-h44";
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "recipient-readback");
    let response = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(contact(query.clone())),
        json!({"kind":"observed"}),
        label,
        deadline,
    );
    observed(&response);
    let wallet_path = root().join("native/recipient-readback-wallet.json");
    save(
        &wallet_path,
        &json!({"schema":"cec-dpos-b04-recipient-wallet-readback-v1",
        "command_id":command_id,"response":response,"quote":pin_file(&quote_path),
        "original_confirm":pin_file(&root().join("recovered/request-recipient-send-confirm.json")),
        "original_confirm_intent":pin_file(&root().join("recovered/account/saved/recipient-send-confirm-intent.cec")),
        "healthy_close":pin_file(&root().join(format!("native/recovery-child-complete-{label}.json")))}),
    );
    assert!(response.contact_payment.as_ref().unwrap().valid_for(&query));
    let api::Response::Operation { operation } = response.contact_payment.as_ref().unwrap() else {
        panic!("actual same-command operation observation required");
    };
    assert!(operation.valid());
    assert_eq!(operation.command_id.as_deref(), Some(command_id.as_str()));
    assert!(operation.legs == quote.payments());
    assert_eq!(operation.fee, Some(quote.fee));
    assert_eq!(operation.request_id, quote.request_id);
    let transaction = match operation.transaction_id_hex.as_deref() {
        Some(transaction) => transaction,
        None => {
            save(
                &root().join("native/recipient-readback-missing-prerequisite.json"),
                &json!({
                "schema":"cec-dpos-b04-readback-missing-prerequisite-v1","command_id":command_id,
                "missing":"owning Query transaction ID","wallet":pin_file(&wallet_path),
                "node_and_writer_readback":"NOT_RUN","no_effect_absence_inferred":true}),
            );
            panic!("owning Query has no transaction ID; exact response and healthy close retained");
        }
    };
    let tx = cec_api::id(transaction).unwrap();
    let node = actual_node_status(transaction, deadline);
    save(
        &root().join("native/recipient-readback-node.json"),
        &serde_json::to_value(&node).unwrap(),
    );
    let node = node
        .into_result()
        .expect("actual Node error response retained; no absence inferred");
    assert_eq!(node["tx_id_hex"], transaction);
    drop(proxy);
    drop(nodes);
    drop(history);

    let ledger = tail.current.ledger();
    let permit: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let roster = ledger.cec_roster_at(44).unwrap();
    let slots = permit["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter_map(|(slot, node)| {
            roster
                .keys()
                .enumerate()
                .any(|(index, key)| {
                    key == id(&node["cec_public_key_hex"]) && roster.power(index as u32) > 0
                })
                .then_some(slot)
        })
        .collect::<Vec<_>>();
    assert_eq!(slots.len(), 3);
    assert!(
        !slots.contains(&exit_origin_slot()),
        "departed original writer must remain unavailable"
    );
    let journals = slots
        .iter()
        .map(|slot| {
            root().join(format!(
                "native/cec-certificates/identity-{slot}/cec-continuity.bin"
            ))
        })
        .collect::<Vec<_>>();
    let before = journals
        .iter()
        .map(|path| sha(&fs::read(path).unwrap()))
        .collect::<Vec<_>>();
    // Owning RocksDB reopening may rotate housekeeping/WAL files. No signing,
    // continuation, reservation or other mutating writer method is called.
    let writers = open_surviving_writers(tail.fixture, ledger);
    assert_eq!(writers.len(), slots.len());
    let mut observations = Vec::new();
    for (writer, slot) in writers.iter().zip(&slots) {
        assert!(Instant::now() < deadline);
        let snapshot = writer.snapshot().unwrap();
        assert_eq!(snapshot.height(), ledger.height());
        assert_eq!(snapshot.state_hash(), ledger.state_hash());
        let status = writer.status().unwrap();
        let duties = writer.historical_payment_duties(tx).unwrap();
        let candidate = writer.financial_candidate_status(tx).unwrap();
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            status.durable_sequence
        );
        observations.push(json!({"slot":slot,"height":snapshot.height(),"durable_sequence":status.durable_sequence,
            "reserve_count":status.reserve_count,"reserve_budget":status.reserve_budget,"signing_halted":status.signing_halted,
            "payment_known":candidate.payment_known,"fact_known":candidate.fact_known,"restriction_count":candidate.restriction_count,
            "has_any_original_duty":duties.has_duty(),"ordinary_intents":duties.ordinary_intents,
            "ordinary_unsigned_intents":duties.ordinary_unsigned_intents,"ordinary_votes":duties.ordinary_votes,
            "financial_continuations":duties.financial_continuations,"financial_unsigned_continuations":duties.financial_unsigned_continuations,
            "financial_votes":duties.financial_votes,"outbox_rows":duties.outbox_rows,"pending_outbox_rows":duties.pending_outbox_rows,
            "reservation_history_rows":duties.reservation_history_rows,"authority_reservation_history_rows":duties.authority_reservation_history_rows,
            "active_reservation_rows":duties.active_reservation_rows,"local_reservation":duties.local_reservation,"financial_dependency":duties.financial_dependency}));
    }
    drop(writers);
    let mut unchanged = Vec::new();
    for (path, expected) in journals.iter().zip(before) {
        assert!(
            sha(&fs::read(path).unwrap()) == expected,
            "readback changed original protocol journal"
        );
        unchanged.push(pin_file(path));
    }
    save(
        &root().join("native/recipient-readback-writers.json"),
        &json!({
        "schema":"cec-dpos-b04-recipient-writer-readback-v1","command_id":command_id,"transaction":transaction,
        "height":ledger.height(),"signed_successor":44,"wallet":pin_file(&wallet_path),
        "node":pin_file(&root().join("native/recipient-readback-node.json")),"writers":observations,
        "unchanged_protocol_journals":unchanged,"departed_writer_opened":false,"financial_continuation_authorized":false}),
    );
}

/// One monetary proof: spend the complete actual Redeem note to independent Bob.
/// The ordinary selector has no explicit input override. Debiting the payout's
/// full amount makes it the smallest sufficient single note; the ACTUAL signed
/// candidate below must still establish the singleton payout nullifier.
pub(super) fn payout_to_recipient(
    tail: &mut SignedTail<'_>,
    exit: &economics::ExitStage,
    payout_plan: &str,
    deadline: Instant,
    phase: &str,
) {
    assert!(matches!(selected_cut(), 44 | 45 | 46));
    if phase != "recipient-send" && phase != "recipient" {
        assert_eq!(selected_cut(), 44);
    }
    if phase == "recipient" {
        assert_eq!(selected_cut(), 46);
    }
    if phase != "recipient-contact-a" {
        let required = if phase == "recipient-contact-b" { 1 } else { 2 };
        for name in ["alice-receive", "alice-change"].into_iter().take(required) {
            assert!(
                root()
                    .join(format!(
                        "native/recovery-child-complete-recipient-verify-{name}.json"
                    ))
                    .is_file(),
                "retained healthy contact close required"
            );
            assert!(
                root()
                    .join(format!(
                        "native/recovery-output-recipient-verify-{name}.json"
                    ))
                    .is_file(),
                "retained contact required"
            );
        }
    }
    if matches!(phase, "recipient-send" | "recipient") {
        assert!(
            root()
                .join("native/recovery-output-recipient-verify-bob-receive.json")
                .is_file(),
            "retained recipient contact required"
        );
    }
    if selected_cut() > 44 {
        assert!(
            root()
                .join("native/recovery-pair-complete-recipient-send-confirm.json")
                .is_file(),
            "completed original payment pair required"
        );
        assert!(
            root()
                .join("native/recipient-send-submit-1-durable-receipt")
                .is_file(),
            "original payment receipt required"
        );
        assert!(
            root().join("retained/recipient-send-command").is_file(),
            "original command identity required"
        );
    }
    assert!(Instant::now() < deadline);
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    let bob = original_owner(tail.fixture, "bob", &password, deadline);
    let retained: Value =
        serde_json::from_slice(&fs::read(root().join("native/payout-stage.json")).unwrap())
            .unwrap();
    assert_eq!(retained["prepared"]["plan"], payout_plan);
    let payout = confirmation(&retained["confirmed"], payout_plan);
    let payout_atoms = payout["payout_atoms"].as_u64().unwrap();
    let payout_nullifier = id(&payout["payout_nullifier"]);
    let amount = payout_atoms
        .checked_sub(PAYMENT_FEE)
        .filter(|n| *n > PAYMENT_FEE)
        .unwrap();
    let original = receipt_candidate(tail.current.ledger(), &retained["receipt"]);
    let Kind::DposClaim { statement } = &original.body.kind else {
        panic!("accepted genuine Redeem");
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert!(statement.action == cec_nam::dpos::Action::Redeem);
    assert_eq!(statement.inputs[0].move_lineage, exit.movement.move_result);
    assert_eq!(statement.inputs[0].target_lineage, exit.request);
    assert_eq!(statement.inputs[0].maturity_seconds, exit.maturity_seconds);
    assert_eq!(statement.payout_atoms, payout_atoms);
    assert!(statement.payout_commitment == Some(original.body.outputs[0]));
    assert_eq!(
        tail.current
            .ledger()
            .applied()
            .get(&original.identity().unwrap()),
        Some(&(43, 0))
    );
    let roots = contacts();
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "recipient-send");
    for (index, (name, key)) in [
        ("alice-receive", "alice_receive"),
        ("alice-change", "alice_change"),
        ("bob-receive", "bob_receive"),
    ]
    .into_iter()
    .enumerate()
    {
        verify_recovered_contact(tail.fixture, name, contact_root(&roots, key), deadline);
        if (phase == "recipient-contact-a" && index == 0)
            || (phase == "recipient-contact-b" && index == 1)
        {
            return;
        }
    }
    if phase == "recipient-contacts" {
        return;
    }
    let quote_command = api::Command::Quote {
        legs: vec![api::PaymentLeg {
            root_hex: hex::encode(contact_root(&roots, "bob_receive")),
            asset_hex: hex::encode(NATIVE),
            amount,
        }],
        memo: "B04 exact recovered payout to independent recipient".into(),
        request_id: None,
        fee: PAYMENT_FEE,
    };
    let material = command_material("recipient-send-command");
    let command_id = hex::encode(&material[..16]);
    let (quoted, submitted, command) = recovery_tail::quote_confirm(
        tail.fixture,
        contact(quote_command.clone()),
        material,
        "recipient-send-quote",
        "recipient-send-confirm",
        &root().join("native/recipient-send-submit-1-durable-receipt"),
        deadline,
    );
    observed(&quoted);
    assert!(
        quoted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(&quote_command)
    );
    let TypedRuntimeCommand::ContactPayment { operation: command } = command else {
        panic!("exact original contact confirmation");
    };
    let submitted_operation = operation(&submitted, &command_id);
    let receipt = wait_receipt("recipient-send", deadline);
    assert_eq!(
        receipt["tx_id_hex"],
        submitted_operation.transaction_id_hex.as_deref().unwrap()
    );
    let candidate = receipt_candidate(tail.current.ledger(), &receipt);
    exact_single_input(&candidate, payout_nullifier, PAYMENT_FEE);
    drop(proxy);
    drop(nodes);
    drop(history);
    let accepted = tail.include_receipt(&receipt, 45);
    let transaction = candidate.identity().unwrap();
    assert_eq!(
        tail.current.ledger().spends().get(&payout_nullifier),
        Some(&transaction)
    );
    tail.readiness_once("recipient-send-included", &accepted);
    if phase == "recipient-send" {
        return;
    }
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "recipient-receive");
    let finalized = recovery_tail::phase(
        tail.fixture,
        "query",
        Some(contact(command)),
        json!({"kind":"contact_final"}),
        "recipient-send-confirm",
        deadline,
    );
    assert!(operation(&finalized, &command_id).financial == api::FinancialState::VerifiedFinal);
    let discovered = normal_phase(
        tail.fixture,
        &bob,
        contact(api::Command::Discover { limit: 32 }),
        json!({"kind":"discovery_payment","transaction":hex::encode(transaction),"root":hex::encode(contact_root(&roots,"bob_receive")),"amount":amount,"limit":32}),
        "recipient-discover",
        deadline,
    );
    observed(&discovered);
    normal_phase(
        tail.fixture,
        &bob,
        TypedRuntimeCommand::Sync,
        json!({"kind":"observed"}),
        "recipient-sync",
        deadline,
    );
    let received = normal_phase(
        tail.fixture,
        &bob,
        TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: hex::encode(transaction),
        },
        json!({"kind":"observed"}),
        "recipient-spendability",
        deadline,
    );
    observed(&received);
    let spendability = received.received_spendability.as_ref().unwrap();
    assert!(spendability.spendable());
    assert_eq!(spendability.owned_output_count, 1);
    let note = bob_owned_note(
        tail.fixture,
        &bob,
        transaction,
        candidate.body.outputs[0].bytes(),
        deadline,
    );
    assert_eq!(note.opening().unwrap().amount, amount);
    let result = json!({"schema":"cec-dpos-b04-independent-recipient-v1","payout_plan":payout_plan,
        "payout_transaction":retained["accepted"]["transaction"],"payout_nullifier":hex::encode(payout_nullifier),
        "payout_atoms":payout_atoms,"recipient_amount":amount,"fee_atoms":PAYMENT_FEE,
        "ordinary_command":command_id,"receipt":receipt,"accepted":accepted,
        "recipient_nullifier":hex::encode(note.nullifier),"recipient_commitment":hex::encode(note.commitment),
        "recipient_position":note.position,"spendability":spendability,
        "recipient_note_readback":"Bob own selected published DATA after normal linked receive/audit; no source getter"});
    save(&root().join("native/recipient-stage.json"), &result);
    drop(proxy);
    drop(nodes);
    drop(history);
}

/// A separate finite invocation spends ONLY Bob's actual received output back
/// to the recovered owner's independently retained receiving root.
pub(super) fn recipient_onward(tail: &mut SignedTail<'_>, deadline: Instant, phase: &str) {
    assert!(matches!(selected_cut(), 46 | 47 | 48));
    if phase != "onward-send" {
        assert_eq!(selected_cut(), 48);
    }
    if selected_cut() > 46 {
        for label in [
            "onward-verify-bob-change",
            "onward-verify-alice-receive",
            "onward-quote",
            "onward-confirm",
        ] {
            assert!(
                root()
                    .join(format!("native/normal-child-complete-bob-{label}.json"))
                    .is_file(),
                "completed original sender call required"
            );
        }
        assert!(
            root()
                .join("native/onward-submit-1-durable-receipt")
                .is_file(),
            "original onward receipt required"
        );
        assert!(
            root().join("retained/onward-command").is_file(),
            "original onward command identity required"
        );
    }
    if matches!(phase, "onward-receive" | "onward-spendability" | "onward") {
        assert!(
            root()
                .join("native/normal-child-complete-bob-onward-final.json")
                .is_file(),
            "original final observation required"
        );
        let required = if phase == "onward-receive" { 1 } else { 2 };
        for label in ["onward-recovered-discover", "onward-recovered-sync"]
            .into_iter()
            .take(required)
        {
            assert!(
                root()
                    .join(format!("native/recovery-child-complete-{label}.json"))
                    .is_file(),
                "retained healthy receiver close required"
            );
            assert!(
                root()
                    .join(format!("native/recovery-output-{label}.json"))
                    .is_file(),
                "retained receiver progress required"
            );
        }
    }
    if phase == "onward" {
        for path in [
            "native/recovery-output-onward-recovered-spendability.json",
            "native/recovery-child-complete-onward-recovered-spendability.json",
        ] {
            assert!(
                root().join(path).is_file(),
                "retained healthy spendability required"
            );
        }
    }
    let incoming: Value =
        serde_json::from_slice(&fs::read(root().join("native/recipient-stage.json")).unwrap())
            .unwrap();
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    let bob = original_owner(tail.fixture, "bob", &password, deadline);
    if selected_cut() > 46 {
        for label in [
            "onward-verify-bob-change",
            "onward-verify-alice-receive",
            "onward-quote",
            "onward-confirm",
        ] {
            assert!(
                bob.selected
                    .directory()
                    .join("saved")
                    .join(format!("{label}-observation.cec"))
                    .is_file(),
                "original sender output required"
            );
        }
    }
    if matches!(phase, "onward-receive" | "onward-spendability" | "onward") {
        assert!(
            bob.selected
                .directory()
                .join("saved/onward-final-observation.cec")
                .is_file(),
            "original final sender output required"
        );
    }
    let roots = contacts();
    let amount = incoming["recipient_amount"]
        .as_u64()
        .unwrap()
        .checked_sub(PAYMENT_FEE)
        .filter(|n| *n > 0)
        .unwrap();
    let required = id(&incoming["recipient_nullifier"]);
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "onward");
    for (name, key) in [
        ("bob-change", "bob_change"),
        ("alice-receive", "alice_receive"),
    ] {
        verify_bob_contact(
            tail.fixture,
            &bob,
            name,
            contact_root(&roots, key),
            deadline,
        );
    }
    let quote_command = api::Command::Quote {
        legs: vec![api::PaymentLeg {
            root_hex: hex::encode(contact_root(&roots, "alice_receive")),
            asset_hex: hex::encode(NATIVE),
            amount,
        }],
        memo: "B04 independent recipient onward payout spend".into(),
        request_id: None,
        fee: PAYMENT_FEE,
    };
    let quoted = normal_phase(
        tail.fixture,
        &bob,
        contact(quote_command.clone()),
        json!({"kind":"observed"}),
        "onward-quote",
        deadline,
    );
    observed(&quoted);
    assert!(
        quoted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(&quote_command)
    );
    let api::Response::Quote { quote } = quoted.contact_payment.as_ref().unwrap() else {
        panic!("actual quote");
    };
    let command_id = hex::encode(&command_material("onward-command")[..16]);
    let submitted = normal_phase(
        tail.fixture,
        &bob,
        contact(api::Command::Confirm {
            command_id: command_id.clone(),
            quote: quote.clone(),
        }),
        json!({"kind":"contact_submitted","receipt_path":root().join("native/onward-submit-1-durable-receipt")}),
        "onward-confirm",
        deadline,
    );
    let submitted_operation = operation(&submitted, &command_id);
    let receipt = wait_receipt("onward", deadline);
    assert_eq!(
        receipt["tx_id_hex"],
        submitted_operation.transaction_id_hex.as_deref().unwrap()
    );
    let candidate = receipt_candidate(tail.current.ledger(), &receipt);
    exact_single_input(&candidate, required, PAYMENT_FEE);
    drop(proxy);
    drop(nodes);
    drop(history);
    let accepted = tail.include_receipt(&receipt, 47);
    let transaction = candidate.identity().unwrap();
    assert_eq!(
        tail.current.ledger().spends().get(&required),
        Some(&transaction)
    );
    tail.readiness_once("onward-included", &accepted);
    if phase == "onward-send" {
        return;
    }
    let history = history_service(tail.fixture, deadline);
    let nodes = node_services(tail.fixture, deadline);
    let proxy = LostReplyProxy::forward(deadline, "onward-observation");
    let finalized = normal_phase(
        tail.fixture,
        &bob,
        contact(api::Command::Query {
            command_id: command_id.clone(),
        }),
        json!({"kind":"contact_final"}),
        "onward-final",
        deadline,
    );
    assert!(operation(&finalized, &command_id).financial == api::FinancialState::VerifiedFinal);
    recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(contact(api::Command::Discover { limit: 32 })),
        json!({"kind":"discovery_payment","transaction":hex::encode(transaction),"root":hex::encode(contact_root(&roots,"alice_receive")),"amount":amount,"limit":32}),
        "onward-recovered-discover",
        deadline,
    );
    if phase == "onward-discover" {
        return;
    }
    recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(TypedRuntimeCommand::Sync),
        json!({"kind":"observed"}),
        "onward-recovered-sync",
        deadline,
    );
    if phase == "onward-receive" {
        return;
    }
    let received = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: hex::encode(transaction),
        }),
        json!({"kind":"observed"}),
        "onward-recovered-spendability",
        deadline,
    );
    observed(&received);
    assert!(received.received_spendability.as_ref().unwrap().spendable());
    if phase == "onward-spendability" {
        return;
    }
    let preview = recovery_tail::disclosure_preview(
        tail.fixture,
        crate::pndr_disclosure::DisclosureSelector::Incoming {
            transaction_id: transaction,
            output_index: 0,
            include_change: false,
        },
        "onward-recovered-output",
        deadline,
    );
    assert_eq!(preview["transaction_id"], json!(transaction));
    assert_eq!(
        preview["commitment"],
        json!(candidate.body.outputs[0].bytes())
    );
    assert_eq!(preview["asset_id"], json!(NATIVE));
    assert_eq!(preview["atomic_amount"], amount.to_string());
    let recovered_commitment: Id = serde_json::from_value(preview["commitment"].clone()).unwrap();
    assert_eq!(
        incoming["payout_atoms"].as_u64().unwrap(),
        amount + 2 * PAYMENT_FEE
    );
    save(
        &root().join("native/onward-stage.json"),
        &json!({"schema":"cec-dpos-b04-recipient-onward-v1",
        "recipient_transaction":incoming["accepted"]["transaction"],"required_received_nullifier":hex::encode(required),
        "ordinary_command":command_id,"receipt":receipt,"accepted":accepted,"onward_atoms":amount,
        "fee_atoms":PAYMENT_FEE,"owner_change_atoms":0,"recipient_change_atoms":0,
        "total_payout_atoms":incoming["payout_atoms"],"total_ordinary_fees":2*PAYMENT_FEE,
        "recovered_receive":received.received_spendability,"source_getters_used":false,
        "recovered_output_commitment":hex::encode(recovered_commitment),
        "scope":"normal linked SystemClock recipient receive and onward spend over genuine signed offline native history"}),
    );
    drop(proxy);
    drop(nodes);
    drop(history);
}
