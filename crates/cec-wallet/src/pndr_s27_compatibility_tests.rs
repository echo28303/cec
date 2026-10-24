//! Four finite local state families. No sockets, dispatch or native consensus.
//! Reuses the genuine signed-wrapper fixture and an immutable public S15 input;
//! all newly created keys, exact bytes and failed state remain owner-private.
use super::*;
use cec_abci::observer::VerifiedReplay;
use cec_store::{DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig};
use std::collections::BTreeMap;

fn image(path: &Path) -> BTreeMap<PathBuf, String> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, String>) {
        for entry in must(fs::read_dir(path), "S27_IMAGE") {
            let entry = must(entry, "S27_IMAGE");
            let kind = must(entry.file_type(), "S27_IMAGE");
            check(!kind.is_symlink(), "S27_NO_ALIAS");
            if kind.is_dir() {
                visit(root, &entry.path(), out);
            } else {
                check(kind.is_file(), "S27_REGULAR_FILE");
                out.insert(
                    must(entry.path().strip_prefix(root), "S27_IMAGE_PATH").to_path_buf(),
                    sha(&must(fs::read(entry.path()), "S27_IMAGE_READ")),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(path, path, &mut out);
    out
}
fn refuse_legacy(f: &Fixture, target: &ApplicationGenesis) {
    let root = f.config.keyring_dir.parent().expect("S27_ROOT");
    let before = image(root);
    check(
        matches!(
            LockedLegacySource::open_for_context(
                &f.config.wallet_dir,
                &f.config.keyring_dir,
                target,
            ),
            Err(crate::WalletError::Network)
        ),
        "S27_INCOMPATIBLE_OPEN_REFUSED",
    );
    check(before == image(root), "S27_REFUSAL_EXACT_FILES");
    // A check is DATA, not a permit. The original-context open reacquires the
    // real lease and inspects current retained state on every call.
    drop(must(
        LockedLegacySource::open_for_context(
            &f.config.wallet_dir,
            &f.config.keyring_dir,
            &f.genesis,
        ),
        "S27_ORIGINAL_OPEN_POSITIVE",
    ));
    check(before == image(root), "S27_POSITIVE_OPEN_READ_ONLY");
}
fn replay(f: &Fixture, height: u64) -> VerifiedReplay {
    must(
        VerifiedReplay::replay_until(
            &f.genesis,
            &f.config.native_observer,
            &f.config.engine_genesis_file,
            &f.config.history_cache,
            height,
            Instant::now() + Duration::from_secs(300),
        ),
        "S27_GENUINE_SIGNED_HISTORY",
    )
}
fn open_wallet(f: &Fixture, history: Option<&VerifiedReplay>) -> Wallet {
    let mut w = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "S27_ORIGINAL_WALLET_OPEN",
    );
    if let Some(history) = history {
        must(w.scan(&f.genesis.crypto(), history), "S27_ORIGINAL_SCAN");
    } else {
        must(
            w.initialize_genesis(&f.genesis.crypto(), f.genesis.ledger(), f.context().genesis),
            "S27_ORIGINAL_GENESIS",
        );
    }
    w
}
fn vote(result: std::result::Result<VoteOutcome, cec_store::StoreError>) -> Vote {
    match must(result, "S27_DURABLE_VOTE") {
        VoteOutcome::Vote(pending) => pending.vote,
        _ => panic!("S27_DURABLE_VOTE_EXPECTED"),
    }
}
fn certificate(f: &Fixture, phase: Phase, tx: Id, votes: &[Vote]) -> Certificate {
    must(
        Certificate::collect(
            &f.genesis.ledger().context(),
            f.genesis.ledger().descriptor().roster(),
            phase,
            tx,
            votes,
        ),
        "S27_ORIGINAL_CERTIFICATE",
    )
}
fn reopened_writers(f: &Fixture, root: &Path) -> Vec<DurableWriter> {
    (0..3)
        .map(|i| {
            must(
                DurableWriter::open(
                    WriterConfig {
                        database: root.join(format!("writer-{i}")),
                        identity: root.join(format!("cec-identity-{i}")),
                    },
                    f.genesis.ledger().clone(),
                    cec_crypto::ProfileArtifacts::embedded(),
                ),
                "S27_ORIGINAL_SIGNING_HISTORY_REOPEN",
            )
        })
        .collect()
}
fn note_identity(
    crypto: &NativeCrypto,
    w: &Wallet,
    history: &VerifiedReplay,
    tx: Id,
    bytes: &[u8],
) {
    use orchard::{
        Note,
        note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
        value::NoteValue,
    };
    let fvk = cec_crypto::FullViewingKey::from(&must(w.spending_key(), "S27_OWNER_KEY"));
    check(
        history.ledger().applied().contains_key(&tx),
        "S27_COMMITTED_PAYMENT",
    );
    let payment = must(
        crypto.verify_payment(
            bytes,
            &history.ledger().payment_context(),
            history.ledger().accepted_roots(),
        ),
        "S27_NOTE_VERIFIED_PAYMENT",
    );
    let received = payment.trial_decrypt(&fvk.to_ivk(cec_crypto::Scope::External));
    let received = received
        .iter()
        .find(|n| n.note.value().inner() == 100)
        .expect("S27_REAL_OWNED_OUTPUT");
    let note = received.note;
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let nf = note.nullifier(&fvk).to_bytes();
    let package = cec_crypto::pndr_nd1::Package {
        role: 1,
        eid: tx,
        slot: received.action_index as u8,
        generation: 1,
        opening: cec_crypto::pndr_private::Opening {
            version: 3,
            cmx,
            address: note.recipient().to_raw_address_bytes(),
            value: note.value().inner(),
            rho: note.rho().to_bytes(),
            rseed: *note.rseed().as_bytes(),
            memo: received.memo,
        },
    };
    // ND1 is canonical private DATA here; wrapping is not PNDR monetary admission.
    let decoded = must(
        cec_crypto::pndr_nd1::Package::decode(&must(package.encode(), "S27_ND1_ENCODE")),
        "S27_ND1_DECODE",
    );
    let rho = Option::<Rho>::from(Rho::from_bytes(&decoded.opening.rho)).expect("S27_RHO");
    let seed = Option::<RandomSeed>::from(RandomSeed::from_bytes(decoded.opening.rseed, &rho))
        .expect("S27_RSEED");
    let address = Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(
        &decoded.opening.address,
    ))
    .expect("S27_ADDRESS");
    let rebuilt = Option::<Note>::from(Note::from_parts(
        address,
        NoteValue::from_raw(decoded.opening.value),
        rho,
        seed,
        NoteVersion::V3,
    ))
    .expect("S27_NOTE_RECONSTRUCTION");
    check(
        ExtractedNoteCommitment::from(rebuilt.commitment()).to_bytes() == cmx
            && rebuilt.nullifier(&fvk).to_bytes() == nf,
        "S27_SAME_NATIVE_NOTE_AND_OWNER_NULLIFIER",
    );
    let saved = w.notes.get(&nf).expect("S27_ONE_WALLET_NOTE");
    check(
        saved.commitment == cmx
            && saved.note.nullifier(&fvk).to_bytes() == nf
            && history.ledger().spends().get(&nf).is_none(),
        "S27_COMMON_SPENT_INDEX_MEANING",
    );
    check(
        must(w.balances(), "S27_BALANCE").spendable == 403
            && w.notes.values().filter(|n| n.commitment == cmx).count() == 1,
        "S27_ONE_ASSET_EXACT_BALANCE",
    );
}
fn public_target(plan: &Plan, check_controls: bool) -> ApplicationGenesis {
    // Only these two generic public serialized files are made available. Never
    // open the old fixture's wallet, writer DB, keyring or private captures.
    let path =
        PathBuf::from(std::env::var_os("CEC_PNDR_S27_PUBLIC_FIXTURE").expect("S27_PUBLIC_INPUT"));
    let engine = path.join("engine-genesis.json");
    let raw = read_bounded(&engine, 8 * 1024 * 1024);
    let value: serde_json::Value = must(serde_json::from_slice(&raw), "S27_PUBLIC_GENESIS");
    let config = must(
        cec_api::id(
            value["app_state"]["config_hash_hex"]
                .as_str()
                .expect("S27_CONFIG"),
        ),
        "S27_CONFIG",
    );
    let target = must(
        ApplicationGenesis::load_pndr_evaluation(
            &plan.observer.path,
            &engine,
            Sha256::digest(&raw).into(),
            config,
            cec_crypto::ProfileArtifacts::embedded(),
        ),
        "S27_PNDR_EVALUATION_POSITIVE",
    );
    check(
        !target.ledger().descriptor().network_admission_allowed(),
        "S27_PUBLIC_DISABLED",
    );
    if !check_controls {
        return target;
    }
    let rows = read_bounded(&path.join("schedule.jsonl"), 1024 * 1024);
    let row: serde_json::Value = must(
        serde_json::from_slice(rows.split(|b| *b == b'\n').next().expect("S27_ROW")),
        "S27_ROW",
    );
    let entries = row["entries_hex"]
        .as_array()
        .expect("S27_ENTRIES")
        .iter()
        .map(|v| must(hex::decode(v.as_str().expect("S27_ENTRY")), "S27_ENTRY"))
        .collect::<Vec<_>>();
    check(entries.len() == 1, "S27_ONE_PNDR_POSITIVE");
    let mut ledger = target.ledger().clone();
    let checked = must(
        ledger.prepare(&target.crypto(), 1, &entries),
        "S27_PNDR_COMMON_EVALUATOR",
    );
    must(ledger.activate(&checked), "S27_PNDR_ACTIVATE_OFFLINE");
    check(
        ledger.applied().len() == 1 && ledger.burned() == 1,
        "S27_PNDR_ONE_EFFECT",
    );
    let before = ledger.state_hash();
    check(
        ledger.prepare(&target.crypto(), 2, &entries).is_err(),
        "S27_PNDR_DUPLICATE_REFUSED",
    );
    check(
        before == ledger.state_hash(),
        "S27_PNDR_DUPLICATE_NO_EFFECT",
    );
    // A maintained consumer lacking this profile must refuse writable use.
    let pages = plan.fixture_root.join("pndr-pages");
    let paged = must(
        cec_ledger::paged_state::PagedLedger::import_genesis(&pages, target.ledger()),
        "S27_NEW_FORMAT_STATE",
    );
    let descriptor = paged.descriptor();
    drop(paged);
    let before = image(&pages);
    check(
        cec_ledger::paged_state::PagedLedger::open(
            &pages,
            target.ledger().descriptor().bytes(),
            &descriptor,
        )
        .is_err(),
        "S27_UNSUPPORTED_WRITABLE_OPEN",
    );
    check(before == image(&pages), "S27_DOWNGRADE_PRESERVES_STATE");
    target
}

#[test]
#[ignore = "S27 four-family genuine offline rehearsal; pinned private Plan and public S15 inputs required"]
fn four_legacy_state_families() {
    let plan = Plan::load();
    plan.verify();
    let target = public_target(&plan, true);
    let root = plan.fixture_root.join("legacy");
    let mut f = Fixture::fresh_s27(&root, &plan);
    let writers = (0..3)
        .map(|i| {
            let path = root.join(format!("cec-identity-{i}"));
            must(
                DurableWriter::create(
                    WriterConfig {
                        database: root.join(format!("writer-{i}")),
                        identity: path.clone(),
                    },
                    must(
                        ProvisionedIdentity::open_unbound(&path),
                        "S27_PRISTINE_SIGNER",
                    ),
                    f.genesis.ledger().clone(),
                    cec_crypto::ProfileArtifacts::embedded(),
                ),
                "S27_DURABLE_WRITER",
            )
        })
        .collect::<Vec<_>>();
    let mut w = open_wallet(&f, None);
    let request = must(
        PaymentRequest::from_address(&f.address, &f.context().network, 100),
        "S27_REQUEST",
    );
    let original = must(
        w.prepare_payment(&f.genesis.crypto(), &request),
        "S27_ORIGINAL_SIGNED",
    );
    let tx = *original.tx_id();
    let bytes = Zeroizing::new(original.bytes().to_vec());
    drop(original); // Actual local returned result deliberately client-discarded.
    check(
        must(w.retry(&tx), "S27_EXACT_RETRY").bytes() == bytes.as_slice(),
        "S27_RETRY_IDENTITY",
    );
    let retained = encoded(&w.disk);
    let first_vote = vote(writers[0].reserve(&bytes));
    check(
        must(writers[0].pending_votes(), "S27_PARTIAL_HISTORY").len() == 1,
        "S27_ACTUAL_PARTIAL_RESERVATION",
    );
    drop(writers);
    drop(w);
    // A syntactically valid config edit around the same retained store cannot
    // turn the normal runtime loader into the explicit offline evaluation API.
    let mut edited: serde_json::Value = must(
        serde_json::from_slice(&read_bounded(&root.join("config.json"), 65536)),
        "S27_CONFIG_EDIT",
    );
    let target_path =
        PathBuf::from(std::env::var_os("CEC_PNDR_S27_PUBLIC_FIXTURE").expect("S27_PUBLIC_INPUT"))
            .join("engine-genesis.json");
    edited["engine_genesis_file"] = serde_json::json!(target_path);
    edited["expected_engine_sha256"] =
        serde_json::json!(sha(&read_bounded(&target_path, 8 * 1024 * 1024)));
    edited["expected_config_hash"] =
        serde_json::json!(hex::encode(target.ledger().context().config));
    let edited_path = plan.fixture_root.join("edited-context.json");
    write600(
        &edited_path,
        &must(serde_json::to_vec(&edited), "S27_CONFIG_EDIT"),
    );
    let before = image(&root);
    check(
        matches!(
            crate::runtime_daemon::RuntimeEnvironment::load(&edited_path),
            Err(crate::runtime_daemon::RuntimeError::Bootstrap)
        ),
        "S27_CONFIG_EDIT_RUNTIME_REFUSAL",
    );
    check(before == image(&root), "S27_CONFIG_EDIT_NO_STORE_MUTATION");
    refuse_legacy(&f, &target);
    check(
        !f.config.keyring_dir.join("llwr-wallet-id").exists() && !f.objects().exists(),
        "S27_BEFORE_MIGRATION_WRITES",
    );
    let mut w = open_wallet(&f, None);
    check(
        retained.as_slice() == encoded(&w.disk).as_slice(),
        "S27_L1_COUNTERS_LOCKS_BYTES",
    );
    check(
        must(w.retry(&tx), "S27_L1_RETRY").bytes() == bytes.as_slice(),
        "S27_L1_ELIGIBLE_EXACT",
    );
    let writers = reopened_writers(&f, &root);
    check(
        vote(writers[0].reserve(&bytes)) == first_vote,
        "S27_PARTIAL_EXACT_VOTE",
    );
    println!("S27 L1 PASS pending_partial_original_context");

    // L2 is a distinct disposable current-journal branch. Never restore an old
    // head or sign a competing candidate; retain the L1 source and its archive.
    let archive = root.join("l2-current.age");
    must(w.export_journal(&archive), "S27_L2_EXPORT");
    drop(w);
    f.config.wallet_dir = root.join("l2-wallet");
    let mut w = must(
        Wallet::restore_journal(&f.config.wallet_dir, &f.config.keyring_dir, &archive),
        "S27_L2_CURRENT_BRANCH",
    );
    must(
        w.initialize_genesis(&f.genesis.crypto(), f.genesis.ledger(), f.context().genesis),
        "S27_L2_ELIGIBILITY",
    );
    let votes = writers
        .iter()
        .map(|writer| vote(writer.reserve(&bytes)))
        .collect::<Vec<_>>();
    let rc = certificate(&f, Phase::Reserve, tx, &votes);
    drop(must(
        writers[0].publish(&bytes, &must(rc.encode(), "S27_RC")),
        "S27_CLIENT_DISCARDED_PUBLISH_RESULT",
    ));
    let votes = writers
        .iter()
        .map(|writer| vote(writer.publish(&bytes, &must(rc.encode(), "S27_RC"))))
        .collect::<Vec<_>>();
    let pc = certificate(&f, Phase::Publish, tx, &votes);
    drop(writers);
    let receipt = Zeroizing::new(must(
        Receipt::encode(&bytes, &rc, &pc),
        "S27_WITHHELD_GENUINE_RECEIPT",
    ));
    must(
        Receipt::decode(
            &receipt,
            &f.genesis.ledger().context(),
            f.genesis.ledger().descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
        ),
        "S27_ORIGINAL_RECEIPT_AUTHENTIC",
    );
    check(
        Receipt::decode(
            &receipt,
            &target.ledger().context(),
            target.ledger().descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
        )
        .is_err(),
        "S27_WRONG_RECEIPT_CONTEXT",
    );
    check(
        must(w.operation_state(&tx), "S27_UNCERTAIN") == crate::OperationStatus::Pending,
        "S27_WITHHELD_REMAINS_PENDING",
    );
    drop(w);
    refuse_legacy(&f, &target);
    let mut w = open_wallet(&f, None);
    let mut bad = receipt.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let before = image(&root);
    check(
        matches!(
            w.receive_final(&f.genesis.crypto(), &bad, None),
            Err(crate::WalletError::Receipt)
        ),
        "S27_INVALID_RECEIPT_REFUSED",
    );
    check(before == image(&root), "S27_BAD_RECEIPT_NO_MUTATION");
    must(
        w.receive_final(&f.genesis.crypto(), &receipt, None),
        "S27_RELEASE_ORIGINAL_RECEIPT",
    );
    check(
        must(w.operation_state(&tx), "S27_RECEIPT_DATA")
            == crate::OperationStatus::FinalNotYetSpendable,
        "S27_RECEIPT_NOT_FINALITY",
    );
    let mut schedule = Schedule::new(&f);
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &receipt).expect("S27_FRAME");
    schedule.append(
        &f.genesis.crypto(),
        timestamp(1_700_000_000, 0, 1),
        vec![entry.clone()],
    );
    schedule.append(&f.genesis.crypto(), timestamp(1_700_000_001, 0, 2), vec![]);
    schedule.publish(&mut f, &plan, "l2-history");
    let history = replay(&f, 2);
    must(
        w.scan(&f.genesis.crypto(), &history),
        "S27_AUTHENTIC_RECONCILIATION",
    );
    check(
        history.ledger().burned() == 1 && history.ledger().applied().len() == 1,
        "S27_SINGLE_FEE_EFFECT",
    );
    for nf in &w
        .disk
        .operations
        .iter()
        .find(|op| op.tx == tx)
        .expect("S27_ORIGINAL_RECORD")
        .inputs
    {
        check(
            history.ledger().spends().get(nf) == Some(&tx),
            "S27_ORIGINAL_INPUT_SINGLE_SPEND",
        );
    }
    note_identity(&f.genesis.crypto(), &w, &history, tx, &bytes);
    check(
        must(w.operation_state(&tx), "S27_TERMINAL") == crate::OperationStatus::Checkpointed
            && matches!(w.retry(&tx), Err(crate::WalletError::TerminalOperation)),
        "S27_CORRECT_TERMINAL",
    );
    let before = image(&root);
    must(
        w.receive_final(&f.genesis.crypto(), &receipt, None),
        "S27_DUPLICATE_RECEIPT",
    );
    must(w.scan(&f.genesis.crypto(), &history), "S27_DUPLICATE_SCAN");
    note_identity(&f.genesis.crypto(), &w, &history, tx, &bytes);
    check(before == image(&root), "S27_NO_DUPLICATE_CREDIT_OR_WRITE");
    check(
        matches!(
            schedule.ledger.prepare_with_context(
                &f.genesis.crypto(),
                timestamp(1_700_000_002, 0, 3),
                &[entry]
            ),
            Err(cec_ledger::LedgerError::Spent)
        ),
        "S27_SAME_LEDGER_DUPLICATE",
    );
    let old = replay(&f, 1);
    check(
        matches!(
            w.scan(&f.genesis.crypto(), &old),
            Err(crate::WalletError::History)
        ),
        "S27_HISTORY_ROLLBACK_REFUSED",
    );
    check(before == image(&root), "S27_ROLLBACK_NO_MUTATION");
    println!("S27 L2 PASS client_discard_withheld_receipt_signed_reconciliation_single_effect");

    drop(w);
    recovery_and_swap(f, history, target, &plan);
}

fn recovery_and_swap(f: Fixture, history: VerifiedReplay, target: ApplicationGenesis, plan: &Plan) {
    let root = f
        .config
        .keyring_dir
        .parent()
        .expect("S27_ROOT")
        .to_path_buf();
    let mut w = open_wallet(&f, Some(&history));
    let request = must(
        PaymentRequest::from_address(&f.address, &f.context().network, 100),
        "S27_REQUEST",
    );
    let parent = must(
        w.prepare_payment(&f.genesis.crypto(), &request),
        "S27_L3_PARENT",
    );
    let parent_id = *parent.tx_id();
    let child = must(
        w.prepare_recovery(&f.genesis.crypto(), &parent_id),
        "S27_L3_RECOVERY_CANDIDATE",
    );
    let child_id = *child.tx_id();
    let child_bytes = Zeroizing::new(child.bytes().to_vec());
    let seal = cec_core::recovery_v2::Seal {
        context: f.genesis.ledger().context(),
        payment: child_bytes.to_vec(),
    };
    let control = must(seal.encode_entry(), "S27_L3_ORIGINAL_CONTROL");
    let seal_id = must(seal.id(), "S27_L3_CONTROL_ID");
    must(
        history.ledger().validate_checkpoint_entry_with_context(
            &f.genesis.crypto(),
            timestamp(1_700_000_002, 0, 3),
            &control,
        ),
        "S27_L3_ORIGINAL_CONTROL_VALID",
    );
    write600(&root.join("l3-unsubmitted-control.bin"), &control);
    check(
        history.ledger().burned() == 1 && history.ledger().recovery_seal(&seal_id).is_none(),
        "S27_L3_RETAINED_UNSUBMITTED_OBLIGATION",
    );
    let retained = encoded(&w.disk);
    drop(w);
    refuse_legacy(&f, &target);
    let mut w = open_wallet(&f, Some(&history));
    check(
        retained.as_slice() == encoded(&w.disk).as_slice(),
        "S27_L3_FULL_RETAINED_OBLIGATIONS",
    );
    check(
        must(w.retry(&child_id), "S27_L3_RETRY").bytes() == child_bytes.as_slice()
            && matches!(
                w.retry(&parent_id),
                Err(crate::WalletError::TerminalOperation)
            ),
        "S27_L3_PARENT_CHILD_ELIGIBILITY",
    );
    check(
        target
            .ledger()
            .prepare(&target.crypto(), 1, &[control])
            .is_err(),
        "S27_NO_PNDR_RECOVERY_ACTIVATION",
    );
    println!("S27 L3 PASS active_original_recovery_control_parent_locks_counters");

    let (quote, salt, _secret) = agreement(&f);
    let exact = match must(
        w.prepare_signed_escrow(
            &f.genesis.crypto(),
            [27; 32],
            &quote,
            &salt,
            quote.terms.cec_activation_cutoff,
            quote.terms.cec_minimum_remaining,
        ),
        "S27_VALID_FROZEN_OBLIGATION",
    ) {
        crate::swap::EscrowPreparation::Ready(out) => Zeroizing::new(out.bytes().to_vec()),
        _ => panic!("S27_FROZEN_FIXTURE_CAPACITY"),
    };
    must(
        f.genesis.crypto().verify_swap_lock(
            &exact,
            &history.ledger().payment_context(),
            &f.context().genesis,
            history.ledger().accepted_roots(),
        ),
        "S27_ORIGINAL_FROZEN_NATIVE_VERIFICATION",
    );
    let frozen = must(
        (Control::Seal {
            lock: exact.to_vec(),
        })
        .encode_entry(),
        "S27_FROZEN_ENCODING",
    );
    must(
        history.ledger().validate_checkpoint_entry_with_context(
            &f.genesis.crypto(),
            timestamp(1_700_000_004, 0, 5),
            &frozen,
        ),
        "S27_VALID_ORIGINAL_SWAP_CONTROL",
    );
    let target_before = target.ledger().state_hash();
    check(
        matches!(
            target.ledger().validate_checkpoint_entry_with_context(
                &target.crypto(),
                timestamp(1_700_000_004, 0, 1),
                &frozen
            ),
            Err(cec_ledger::LedgerError::Core(cec_core::Error::InvalidState))
        ),
        "S27_UNSUPPORTED_SWAP_PROFILE_GATE",
    );
    check(
        target.ledger().state_hash() == target_before && target.ledger().swap_records().is_empty(),
        "S27_NO_NEW_FUNDING_OR_RESERVATION",
    );
    let retained = encoded(&w.disk);
    drop(w);
    refuse_legacy(&f, &target);
    let w = open_wallet(&f, Some(&history));
    check(
        retained.as_slice() == encoded(&w.disk).as_slice()
            && must(w.escrow_outbox([27; 32]), "S27_RETAINED_FROZEN").bytes() == exact.as_slice(),
        "S27_L4_EXACT_OBLIGATION",
    );
    let legacy_disk = w.disk.clone();
    drop(w);
    println!("S27 L4 PASS valid_frozen_obligation_unsupported_profile_before_funding");

    // Supported wallet-format migration preserves monetary context and bytes.
    // No actor/network worker is started and no pending operation is dispatched.
    let mut backend = f.migrate_at_height(2);
    let metadata = must(backend.wallet.store.metadata(), "S27_MIGRATED_METADATA");
    check(
        metadata.network == legacy_disk.network
            && metadata.profile == legacy_disk.profile
            && metadata.next_receiver == legacy_disk.next_receiver
            && metadata.next_change == legacy_disk.next_change,
        "S27_FORMAT_MIGRATION_ORIGINAL_CONTEXT_COUNTERS",
    );
    for original in &legacy_disk.operations {
        let operation = must(
            backend.wallet.store.operation(&original.tx),
            "S27_MIGRATED_OPERATION",
        )
        .expect("S27_ALL_OPERATIONS_RETAINED");
        let mut raw = Zeroizing::new(Vec::new());
        must(
            backend
                .wallet
                .store
                .stream_blob(&operation.bytes, &mut *raw),
            "S27_MIGRATED_EXACT_BYTES",
        );
        check(
            raw.as_slice() == original.bytes
                && operation.original == original.recovery_of
                && operation.owned_real_inputs == original.inputs,
            "S27_FORMAT_MIGRATION_NO_REWRITE",
        );
    }
    let escrow = must(
        backend.wallet.store.swap_outbox(&[27; 32]),
        "S27_MIGRATED_FROZEN",
    )
    .expect("S27_FROZEN_RETAINED");
    check(
        escrow.bytes.as_slice() == exact.as_slice(),
        "S27_FORMAT_MIGRATION_FROZEN_IDENTITY",
    );
    drop(backend);
    let before = image(&root);
    let id: Id = must(
        read_bounded(&f.config.keyring_dir.join("llwr-wallet-id"), 32).try_into(),
        "S27_ID",
    );
    let l = target.ledger();
    let context = Context {
        network: l.context().network,
        config: l.context().config,
        genesis: l.genesis_hash(),
        profile: l.context().profile,
    };
    check(
        matches!(
            OpenedJointHead::open(
                &f.config.keyring_dir,
                &f.objects().join("objects"),
                context,
                id
            ),
            Err(cec_abci::joint_head::Error::Foreign)
        ),
        "S27_JOINT_REBIND_REFUSED",
    );
    check(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir).is_err(),
        "S27_LEGACY_CONSUMER_REFUSES_JOINT",
    );
    check(before == image(&root), "S27_JOINT_REFUSALS_EXACT");
    drop(f.reopen());
    println!("S27 SHARED PASS genuine_pndr_positive_duplicate_history_downgrade_original_reopen");
    plan.verify();
}

/// Same retained S27 state only. It admits no replacement of the L1/L2 payment,
/// genesis, keys or signing history. The first run can be continued after a
/// fixture/oracle error without regenerating equivalent original proofs.
#[test]
#[ignore = "S27 retained L2 continuation only; no financial network or new L1/L2 proof"]
fn finish_retained_l2_recovery_and_swap() {
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("legacy");
    let mut config = must(
        Config::read(&root.join("config.json")),
        "S27_RETAINED_CONFIG",
    );
    config.wallet_dir = root.join("l2-wallet");
    config.history_cache = root.join("l2-history");
    let genesis = Arc::new(must(config.bootstrap(), "S27_RETAINED_GENESIS"));
    let w = must(
        Wallet::open(&config.wallet_dir, &config.keyring_dir),
        "S27_RETAINED_WALLET",
    );
    check(
        w.disk.observed.as_ref().is_some_and(|o| o.height == 2)
            && w.disk.operations.len() == 1
            && w.disk.operations[0].state == crate::OperationState::Checkpointed,
        "S27_RETAINED_L2_ALREADY_RECONCILED",
    );
    let address = must(
        crate::address::encode_address(
            &genesis.ledger().context().network,
            &cec_crypto::FullViewingKey::from(&must(w.spending_key(), "S27_RETAINED_KEY"))
                .address_at(0u32, cec_crypto::Scope::External),
        ),
        "S27_RETAINED_RECEIVER",
    );
    let tx = w.disk.operations[0].tx;
    let exact = Zeroizing::new(w.disk.operations[0].bytes.clone());
    drop(w);
    let f = Fixture {
        config,
        genesis,
        address,
        signers: None,
    };
    let history = replay(&f, 2);
    let mut w = open_wallet(&f, Some(&history));
    note_identity(&f.genesis.crypto(), &w, &history, tx, &exact);
    let before = image(&root);
    check(
        matches!(
            w.scan(&f.genesis.crypto(), &replay(&f, 1)),
            Err(crate::WalletError::History)
        ),
        "S27_SUPPORTED_OLD_HISTORY_REFUSAL",
    );
    check(before == image(&root), "S27_RETAINED_ROLLBACK_NO_MUTATION");
    drop(w);
    println!("S27 L2 PASS retained_exact_payment_signed_height_one_rollback");
    let target = public_target(&plan, false);
    recovery_and_swap(f, history, target, &plan);
}
