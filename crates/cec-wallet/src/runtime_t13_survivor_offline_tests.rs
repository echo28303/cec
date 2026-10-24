//! Bounded genuine authenticated offline T13 slice; no validator or HTTP work.
use super::*;
use crate::wallet_store::CurrentState;
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, put_bytes},
};
use cec_crypto::{Anchor, NativeCrypto, PaymentOutput, SpendInput, SpendingKey};
use cec_ledger::Ledger;
use ed25519_dalek::{Signer, SigningKey};

fn fixture_keys(p: &Plan) -> Vec<SigningKey> {
    let raw = Zeroizing::new(read600(
        &p.fixture_directory.join("cec-fixture-signing-keys.private"),
        128,
    ));
    need(raw.len() == 128, "T13_FIXTURE_KEYS");
    raw.chunks_exact(32)
        .map(|b| SigningKey::from_bytes(&checked(b.try_into(), "T13_FIXTURE_KEY")))
        .collect()
}
fn certificate(l: &Ledger, keys: &[SigningKey], raw: &[u8], phase: Phase) -> Certificate {
    let tx = cec_crypto::transaction_id(raw);
    let votes = keys
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, k)| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: k.sign(&l.context().statement(phase, tx)).to_bytes(),
        })
        .collect::<Vec<_>>();
    checked(
        Certificate::collect(&l.context(), l.descriptor().roster(), phase, tx, &votes),
        "T13_FIXTURE_CERTIFICATE",
    )
}
fn ordinary(l: &Ledger, keys: &[SigningKey], raw: &[u8]) -> Vec<u8> {
    let receipt = checked(
        Receipt::encode(
            raw,
            &certificate(l, keys, raw, Phase::Reserve),
            &certificate(l, keys, raw, Phase::Publish),
        ),
        "T13_FIXTURE_RECEIPT",
    );
    let mut out = Vec::new();
    checked(put_bytes(&mut out, &receipt), "T13_FIXTURE_ENTRY");
    out
}
fn seal(l: &Ledger, raw: &[u8]) -> (Id, Vec<u8>) {
    let seal = cec_core::recovery_v2::Seal {
        context: l.context(),
        payment: raw.to_vec(),
    };
    (
        checked(seal.id(), "T13_SEAL_ID"),
        checked(seal.encode_entry(), "T13_SEAL_ENTRY"),
    )
}
fn resolve(l: &Ledger, keys: &[SigningKey], id: Id) -> Vec<u8> {
    let s = checked(l.recovery_seal(&id).ok_or(()), "T13_AUTHENTICATED_SEAL");
    let reports = keys
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, k)| {
            let mut r = cec_core::recovery_v2::Report {
                context: l.context(),
                seal_id: id,
                seal_height: s.first_height(),
                scope: *s.scope(),
                signer: i as u32,
                candidates: vec![],
                signature: [0; 64],
            };
            r.signature = k
                .sign(&checked(r.statement(), "T13_REPORT_STATEMENT"))
                .to_bytes();
            r
        })
        .collect();
    let r = checked(
        l.build_recovery_resolve(&NativeCrypto::checked_new().unwrap(), &id, reports, vec![]),
        "T13_GENUINE_RESOLVE",
    );
    checked(r.encode_entry(), "T13_RESOLVE_ENTRY")
}
fn full(p: &Plan, g: &ApplicationGenesis, h: u64) -> VerifiedReplay {
    checked(
        VerifiedReplay::replay(
            g,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &p.history_cache,
            h,
        ),
        "T13_INDEPENDENT_FULL_REPLAY",
    )
}
fn signed_suffix(p: &Plan, g: &ApplicationGenesis, h: u64, entries: Vec<Vec<u8>>) {
    signed_suffix_common(p, g, h, entries, None)
}
fn signed_suffix_common(
    p: &Plan,
    g: &ApplicationGenesis,
    h: u64,
    mut entries: Vec<Vec<u8>>,
    crash: Option<(
        &FullViewingKey,
        &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
    )>,
) {
    let old_binding = p.store(g).joint_head().unwrap().selection_hash().unwrap();
    let frozen = snapshot(p, g, &format!("suffix-{h}-before"));
    let replay = full(p, g, h - 1);
    let mut l = replay.ledger().clone();
    let before = l.state_hash();
    entries.sort_by_key(|entry| checked(l.entry_id(entry), "T13_CANONICAL_CHECKPOINT_ENTRY_ID"));
    let prepared=l.prepare(&g.crypto(),h,&entries).unwrap_or_else(|error|{
        let code=match error{
            cec_ledger::LedgerError::Order=>"T13_PREPARE_ORDER",
            cec_ledger::LedgerError::Spent=>"T13_PREPARE_SPENT",
            cec_ledger::LedgerError::Height=>"T13_PREPARE_HEIGHT",
            cec_ledger::LedgerError::Core(_)=>"T13_PREPARE_CORE_VALIDATION",
            cec_ledger::LedgerError::Crypto(_)=>"T13_PREPARE_CRYPTOGRAPHY",
            _=>"T13_PREPARE_OTHER",
        };
        write600(&p.evidence_directory.join(format!("prepare-{h}-failure-private.json")),&serde_json::to_vec(&json!({"schema":"cec-llwr-t13-offline-prepare-failure-v1","height":h,"code":code,"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>()})).unwrap());
        panic!("{code}");
    });
    checked(l.activate(&prepared), "T13_FIXTURE_HISTORY_ACTIVATION");
    let mut schedule = if h == 4 {
        read600(&p.fixture_directory.join("schedule.jsonl"), 65536)
    } else {
        read600(
            &p.fixture_directory
                .join(format!("t13-schedule-{}.jsonl", h - 1)),
            1024 * 1024,
        )
    };
    checked(
        serde_json::to_writer(
            &mut schedule,
            &json!({"schema":"cec-llwr-signed-schedule-row-v1","height":h,"header_app_hash_hex":hex::encode(before),"post_app_hash_hex":hex::encode(l.state_hash()),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>()}),
        ),
        "T13_SCHEDULE_CODEC",
    );
    schedule.push(b'\n');
    write600(
        &p.fixture_directory.join(format!("t13-schedule-{h}.jsonl")),
        &schedule,
    );
    let ready = p.fixture_directory.join(format!("t13-ready-{h}"));
    let end = deadline();
    while !ready.exists() {
        need(Instant::now() < end, "T13_OFFLINE_SIGNING_DEADLINE");
        thread::sleep(Duration::from_millis(100));
    }
    need(
        read600(&ready, 128) == b"T13_AUTHENTICATED_OFFLINE_SUFFIX_READY",
        "T13_OFFLINE_SIGNING_MARKER",
    );
    // Production native verifier, followed by production CEC full replay. A
    // component-produced checkpoint is never itself treated as authentication.
    let signed = full(p, g, h);
    need(
        signed.ledger().state_hash() == l.state_hash(),
        "T13_SIGNED_MONETARY_PREFIX",
    );
    if let Some((fvk, authorized)) = crash {
        need(h == 5, "T13_OTHER_DRIVER_PRIVATE_TERMINAL_CRASH_PREFIX");
        other_driver::crash_suffix(p, g, fvk, authorized);
    } else {
        let (mut w, _) = p.wallet(g);
        let start = checked(
            incremental::begin_suffix(
                g,
                checked(w.store.joint_head(), "T13_SUFFIX_HEAD"),
                &p.public_directory,
            ),
            "T13_SUFFIX_START",
        );
        let completed = checked(
            start.replay_with_cancel(
                g,
                &p.public_directory,
                &p.native_observer.path,
                &p.engine_genesis.path,
                &p.history_cache,
                h,
                Arc::new(AtomicBool::new(false)),
                deadline(),
            ),
            "T13_SUFFIX_AUTHENTICATION",
        );
        let mut scan = checked(w.begin_runtime_scan(completed), "T13_PRIVATE_SCAN_START");
        while !checked(
            w.scan_runtime_chunk(&g.crypto(), &mut scan, 1),
            "T13_PRIVATE_SCAN_BATCH_ONE",
        ) {}
        let view = checked(
            w.commit_runtime_replay(scan, g, &p.public_directory),
            "T13_COHERENT_SELECTION",
        );
        need(
            view.height() == h && view.state_hash() == l.state_hash(),
            "T13_SELECTED_PREFIX",
        );
        drop(view);
        drop(w);
    }
    settle_runtime(p, g);
    let after = snapshot(p, g, &format!("suffix-{h}-after"));
    need(
        p.store(g).check_joint_selection(old_binding).is_err(),
        "T13_STALE_GENERATION_BINDING_REFUSED",
    );
    for (key, value) in frozen
        .rows
        .iter()
        .filter(|(k, _)| !k.starts_with(b"p/index/"))
    {
        need(
            after.rows.get(key) == Some(value),
            "T13_IMMUTABLE_PRIVATE_HISTORY_CHANGED",
        );
    }
}
fn publish(
    p: &Plan,
    g: &ApplicationGenesis,
    command: Id,
    original: Option<Id>,
    address: &str,
    amount: u64,
) -> (Id, Zeroizing<Vec<u8>>) {
    if let Some(parent) = original {
        let ordinal = {
            let (mut w, _) = p.wallet(g);
            w.runtime_record(&row_key(b"budget/", &parent))
                .unwrap()
                .map(|raw| {
                    serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["candidates"]
                        .as_u64()
                        .unwrap() as u32
                })
                .unwrap_or(0)
        };
        let local = automatic_local(p, g, parent, ordinal);
        let mut backend = p.backend(Arc::new(p.genesis()));
        execute(&mut backend, TypedRuntimeCommand::Pause);
        execute(
            &mut backend,
            TypedRuntimeCommand::Policy {
                policy: RuntimePolicy {
                    version: 1,
                    enabled: true,
                    max_candidates_per_root: if command == [0xc6; 32] { 1 } else { 2 },
                    max_fee_per_root: 2,
                    aggregate_fee_limit: 3,
                    max_active_roots: 1,
                    scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(parent)])),
                },
            },
        );
        execute(
            &mut backend,
            TypedRuntimeCommand::Recover {
                command_id: hex::encode(local),
                original_tx_id_hex: hex::encode(parent),
            },
        );
        execute(&mut backend, TypedRuntimeCommand::Resume);
        let end = deadline();
        loop {
            need(Instant::now() < end, "T13_RUNTIME_PROOF_DEADLINE");
            if let Some(work) = checked(
                backend.select_work(Pool::Proof),
                "T13_RUNTIME_POLICY_SELECTION",
            ) {
                let WorkJob::Proof { ticket, job } = work else {
                    panic!("T13_RUNTIME_UNEXPECTED_NETWORK_WORK")
                };
                let proof = checked(RuntimeBackend::prove(job), "T13_RUNTIME_GENUINE_PROOF");
                checked(
                    backend.apply_result(ticket, WorkerResult::Proof(Ok(proof))),
                    "T13_RUNTIME_PUBLICATION",
                );
                let (w, v) = backend.protected_fixture_wallet_view();
                let tx = checked(w.store.live_child(&parent), "T13_RUNTIME_CHILD").unwrap();
                let op = w.store.operation(&tx).unwrap().unwrap();
                let mut raw = Zeroizing::new(Vec::new());
                w.store.stream_blob(&op.bytes, &mut *raw).unwrap();
                need(
                    v.applied(&tx).unwrap().is_none(),
                    "T13_LOCAL_PROOF_NO_FINALITY",
                );
                execute(
                    &mut backend,
                    TypedRuntimeCommand::Policy {
                        policy: RuntimePolicy {
                            version: 1,
                            enabled: false,
                            max_candidates_per_root: if command == [0xc6; 32] { 1 } else { 2 },
                            max_fee_per_root: 2,
                            aggregate_fee_limit: 3,
                            max_active_roots: 1,
                            scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(
                                parent,
                            )])),
                        },
                    },
                );
                let (w, _) = backend.protected_fixture_wallet_view();
                let ordinal = w.store.metadata().unwrap().operation_count;
                write600(
                    &p.evidence_directory
                        .join(format!("private-proof-ticket-{ordinal}.json")),
                    &serde_json::to_vec(&json!({"id":ticket.id,"generation":ticket.generation}))
                        .unwrap(),
                );
                let _ = snapshot_owned(p, &mut w.store, &format!("private-birth-{ordinal}"));
                return (tx, raw);
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    let (mut w, mut v) = p.wallet(g);
    let selected = if let Some(tx) = original {
        checked(
            w.select_recovery(&g.crypto(), &mut v, command, tx),
            "T13_RECOVERY_AUTHORITY",
        )
    } else {
        let r = checked(
            PaymentRequest::from_address(address, &v.context().network, amount),
            "T13_PAYMENT_REQUEST",
        );
        checked(
            w.select_payment(&mut v, command, &r),
            "T13_OWNED_REAL_SELECTION",
        )
    };
    drop(v);
    let proof = match checked(
        w.reserve_selected(selected),
        "T13_DURABLE_PRIVATE_RESERVATION",
    ) {
        ReservedSend::Proof(p) => p,
        _ => panic!("T13_NEW_PROOF_REQUIRED"),
    };
    let proof = checked(proof.prove(&g.crypto()), "T13_GENUINE_PROOF");
    drop(w);
    let (mut w, mut v) = p.wallet(g);
    let checked_proof = checked(
        w.check_proof(&g.crypto(), &mut v, proof),
        "T13_COMMON_PROOF_RECHECK",
    );
    drop(v);
    let s = checked(
        w.publish_checked(checked_proof),
        "T13_DURABLE_CHILD_PUBLICATION",
    );
    let ordinal = w.store.metadata().unwrap().operation_count;
    let _ = snapshot_owned(p, &mut w.store, &format!("private-birth-{ordinal}"));
    (*s.tx_id(), Zeroizing::new(s.bytes().to_vec()))
}
fn contender(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    sk: &SpendingKey,
    nf: Id,
    receiver: &str,
) -> Zeroizing<Vec<u8>> {
    let (mut w, mut v) = p.wallet(g);
    let d = checked(
        checked(w.store.note_data(&nf), "T13_CONTENDER_NOTE").ok_or(()),
        "T13_CONTENDER_NOTE_REQUIRED",
    );
    let note = checked(
        crate::wallet_v2::reconstruct(&d, fvk),
        "T13_CONTENDER_OWNER",
    );
    let path = checked(v.witness(d.position.unwrap()), "T13_CONTENDER_WITNESS");
    let r = checked(
        PaymentRequest::from_address(receiver, &v.context().network, d.value - 1),
        "T13_CONTENDER_OUTPUT",
    );
    let c = cec_crypto::PaymentContext {
        network_id: v.context().network,
        config_hash: v.context().config,
        profile_id: v.context().profile,
        fee: 1,
    };
    let anchor = checked(
        Option::<Anchor>::from(Anchor::from_bytes(v.root())).ok_or(()),
        "T13_CONTENDER_ANCHOR",
    );
    let raw = checked(
        g.crypto().build_payment(
            &c,
            &[SpendInput {
                spending_key: sk.clone(),
                note,
                path,
            }],
            &[PaymentOutput::new(r.receiver, d.value - 1)],
            anchor,
        ),
        "T13_CONTENDER_GENUINE_PROOF",
    );
    let replay = full(p, g, v.height());
    checked(
        g.crypto()
            .verify_payment(&raw, &c, replay.ledger().accepted_roots()),
        "T13_CONTENDER_COMMON_VERIFIER",
    );
    Zeroizing::new(raw)
}

/// Independent semantic projection reads full authenticated Ledger history and
/// original private authorization records. It never calls incremental note,
/// candidate, lineage or recovery readers to determine an expected outcome.
fn validate_full(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    s: &Snapshot,
    h: u64,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let replay = full(p, g, h);
    let l = replay.ledger();
    compare_authenticated_prefix(p, g, &replay);
    validate_intents(p, g, fvk, s, authorized);
    validate_runtime(p, g, s, authorized);
    validate_census(p, s, l, authorized);
    ordinary_finality::validate_receipts(p, g, s, l, authorized);
    other_driver::validate_controls(p, s, h);
    let initial = saved_snapshot(p, "private-initial-authority");
    validate_blob_closure(s, &initial, authorized);
    let mut expected = expected_notes(&replay, fvk);
    ordinary_finality::add_receipt_notes(p, g, fvk, l, &mut expected);
    validate_events(
        p,
        s,
        &initial,
        l,
        authorized,
        &expected.keys().copied().collect::<Vec<_>>(),
    );
    validate_accounting(
        p,
        s,
        &saved_snapshot(p, "private-initial-authority"),
        h,
        authorized,
    );
    need(
        s.metadata["network"] == json!(l.context().network)
            && s.metadata["profile"] == json!(l.context().profile)
            && s.metadata["binding"]
                == json!({"config":l.context().config,"genesis":l.genesis_hash(),"fee":1})
            && s.metadata["private_floor"] == json!({"height":h,"state_hash":l.state_hash()})
            && s.metadata["observed_floor"] == s.metadata["private_floor"]
            && s.metadata["public_scan_count"] == json!(l.committed_payments().len())
            && s.metadata["seed_only_guard"] == false
            && s.metadata["contradiction_guard"] == false
            && s.metadata["contradiction"].is_null(),
        "T13_FULL_CONTEXT_GUARDS_CURSORS",
    );
    need(
        rows(s, b"p/index/note/").count() == expected.len()
            && rows(s, b"p/note/").count() == expected.len()
            && rows(s, b"p/note-nullifier/").count() == expected.len(),
        "T13_FULL_NOTE_CENSUS",
    );
    for (nf, n) in &expected {
        let d: crate::wallet_store::NoteData = checked(
            serde_json::from_value(row(s, b"p/index/note/", nf).clone()),
            "T13_NOTE_DATA",
        );
        need(
            d.origin == n.origin
                && usize::from(d.action) == n.action
                && d.nullifier == n.nullifier
                && d.commitment == n.commitment
                && d.value == n.note.value().inner()
                && d.position == n.position
                && d.recipient == n.note.recipient().to_raw_address_bytes()
                && d.rho == n.note.rho().to_bytes()
                && d.rseed == *n.note.rseed().as_bytes()
                && d.note_version == 3
                && d.internal
                    == (fvk.scope_for_address(&n.note.recipient()) == Some(Scope::Internal)),
            "T13_FULL_NOTE_LOGICAL_STATE",
        );
        let key = [row_key(b"p/note/", &n.origin), vec![n.action as u8]].concat();
        need(
            s.rows.get(&key)
                == Some(&ordinary_finality::retained_note(
                    p,
                    row(s, b"p/index/note/", nf),
                    &authorized[0].0,
                ))
                && row(s, b"p/note-nullifier/", nf) == &json!((n.origin, n.action as u8)),
            "T13_FULL_RETAINED_REVERSE_NOTES",
        );
        let Some(position) = n.position else { continue };
        let witness = checked(l.tree().witness(position), "T13_FULL_WITNESS");
        need(
            witness
                .root(ExtractedNoteCommitment::from(n.note.commitment()))
                .to_bytes()
                == l.root()
                && l.commitments()[position as usize] == n.commitment,
            "T13_FULL_WITNESS_ROOT_POSITION",
        );
    }
    need(
        rows(s, b"p/op/").count() == authorized.len()
            && s.metadata["operation_count"] == json!(authorized.len())
            && rows(s, b"p/intent/").count() == authorized.len()
            && s.metadata["intent_count"] == json!(authorized.len()),
        "T13_FULL_AUTHORIZATION_CENSUS",
    );
    let mut locks = BTreeMap::new();
    let mut ordinary_active = 0;
    let mut recovery_active = 0;
    let mut children = 0;
    for (tx, parent, real, bytes) in authorized {
        let op = row(s, b"p/op/", tx);
        let payment = checked(
            g.crypto()
                .verify_payment(bytes, &l.payment_context(), l.accepted_roots()),
            "T13_FULL_ORIGINAL_PROOF",
        );
        need(
            op["tx"] == json!(tx)
                && op["original"] == json!(parent)
                && op["owned_real_inputs"] == json!(real)
                && op["candidate_scope"] == json!(payment.nullifiers())
                && blob(s, &op["bytes"]).as_slice() == bytes.as_slice(),
            "T13_FULL_EXACT_PRIVATE_AUTHORIZATION",
        );
        need(
            real.iter().all(|nf| {
                expected.get(nf).is_some_and(|n| n.note.value().inner() > 0)
                    && payment.nullifiers().contains(nf)
            }),
            "T13_FULL_REAL_INPUT_MEMBERSHIP",
        );
        let included = l.applied().contains_key(tx);
        let conflict = payment
            .nullifiers()
            .iter()
            .any(|nf| l.spends().get(nf).is_some_and(|winner| winner != tx));
        let invalidated = parent.is_some() && !included && conflict;
        let recovery_cover = parent.is_none()
            && authorized
                .iter()
                .any(|(c, p, _, _)| p == &Some(*tx) && l.applied().contains_key(c))
            && real.iter().all(|nf| l.spends().contains_key(nf));
        let exhausted = parent.is_none()
            && !included
            && !recovery_cover
            && real.iter().all(|nf| l.spends().contains_key(nf));
        let state = if included {
            "Checkpointed"
        } else if recovery_cover {
            "Recovered"
        } else if conflict {
            "Conflicted"
        } else {
            "Pending"
        };
        need(
            row(s, b"p/index/state/", tx)["state"] == state,
            "T13_FULL_OPERATION_STATE",
        );
        let active = !included && !recovery_cover && !exhausted && !invalidated;
        need(
            s.rows.contains_key(&row_key(b"p/index/active/", tx)) == active,
            "T13_FULL_ACTIVE_OPERATION",
        );
        if parent.is_some() {
            children += 1;
            recovery_active += usize::from(active);
        } else {
            ordinary_active += usize::from(active);
        }
        if invalidated {
            let evidence = row(s, b"p/index/invalidation/", tx);
            let nf = value_id(&evidence["nullifier"]);
            let winner = value_id(&evidence["spending_tx"]);
            let height = evidence["height"].as_u64().unwrap();
            need(
                payment.nullifiers().contains(&nf)
                    && l.spends().get(&nf) == Some(&winner)
                    && l.applied().get(&winner).is_some_and(|p| p.0 == height)
                    && value_id(&evidence["state_hash"])
                        == replay.blocks()[height as usize - 1].state_hash,
                "T13_FULL_INVALIDATION_AUTHENTICATION",
            );
        } else {
            need(
                !s.rows.contains_key(&row_key(b"p/index/invalidation/", tx)),
                "T13_FULL_INVALIDATION_ABSENCE",
            );
        }
        if parent.is_none() {
            let descendants = authorized
                .iter()
                .filter(|(_, p, _, _)| p == &Some(*tx))
                .collect::<Vec<_>>();
            let live = descendants
                .iter()
                .find(|(c, _, _, b)| {
                    !l.applied().contains_key(c)
                        && !g
                            .crypto()
                            .verify_payment(b, &l.payment_context(), l.accepted_roots())
                            .unwrap()
                            .nullifiers()
                            .iter()
                            .any(|nf| l.spends().contains_key(nf))
                })
                .map(|(c, _, _, _)| *c);
            let lineage = row(s, b"p/index/lineage/", tx);
            need(
                lineage["original"] == json!(tx)
                    && lineage["child_count"] == json!(descendants.len())
                    && lineage["live_child"] == json!(live),
                "T13_FULL_LINEAGE",
            );
            for (index, (c, _, _, _)) in descendants.iter().enumerate() {
                let key = [
                    row_key(b"p/child/", tx),
                    (index as u64 + 1).to_be_bytes().to_vec(),
                ]
                .concat();
                need(s.rows.get(&key) == Some(&json!(c)), "T13_FULL_ALL_CHILDREN");
            }
            if active {
                for nf in real {
                    let owning_child = live.filter(|child| {
                        authorized
                            .iter()
                            .any(|(c, _, subset, _)| c == child && subset.contains(nf))
                    });
                    locks.insert(*nf, json!({"original":tx,"current_child":owning_child}));
                }
            }
        }
    }
    need(
        rows(s, b"p/child/").count() == children
            && rows(s, b"p/index/lock/").count() == locks.len()
            && s.metadata["active_ordinary"] == json!(ordinary_active)
            && s.metadata["active_recovery"] == json!(recovery_active),
        "T13_FULL_LOCK_ACTIVE_CENSUS",
    );
    for (nf, lock) in locks {
        need(
            row(s, b"p/index/lock/", &nf) == &lock,
            "T13_FULL_ORIGINAL_REAL_LOCK",
        );
    }
    for (_, reference) in rows(s, b"p/blob/") {
        let _ = blob(s, reference);
    }
    for (prefix, count, target) in [
        (
            b"p/op-seq/".as_slice(),
            authorized.len(),
            b"p/op/".as_slice(),
        ),
        (
            b"p/intent-seq/".as_slice(),
            authorized.len(),
            b"p/intent/".as_slice(),
        ),
    ] {
        need(rows(s, prefix).count() == count, "T13_FULL_SEQUENCE_CENSUS");
        for i in 1..=count {
            let key = [prefix.to_vec(), (i as u64).to_be_bytes().to_vec()].concat();
            let id = value_id(s.rows.get(&key).unwrap());
            need(
                row(s, target, &id)["sequence"] == json!(i),
                "T13_FULL_SEQUENCE_BINDING",
            );
        }
    }
    let (mut w, mut v) = p.wallet(g);
    need(
        v.height() == h
            && v.state_hash() == l.state_hash()
            && v.root() == l.root()
            && v.tree_size() == l.tree_size(),
        "T13_FULL_INCREMENTAL_CONTEXT",
    );
    for (nf, n) in expected {
        need(
            v.spend(&nf).unwrap() == l.spends().get(&nf).copied(),
            "T13_FULL_INCREMENTAL_SPENT",
        );
        let Some(position) = n.position else { continue };
        let path = v.witness(position).unwrap();
        need(
            path.root(ExtractedNoteCommitment::from(n.note.commitment()))
                .to_bytes()
                == l.root(),
            "T13_INCREMENTAL_WITNESS",
        );
    }
    checked(w.store.audit(), "T13_DURABLE_ACCOUNTING_AUDIT");
}
fn private_equal(a: &Snapshot, b: &Snapshot) -> bool {
    a.selected == b.selected
        && a.generation == b.generation
        && a.metadata == b.metadata
        && a.rows == b.rows
}

fn transition(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    label: &str,
    h: u64,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let a = snapshot(p, g, label);
    validate_full(p, g, fvk, &a, h, authorized);
    let b = snapshot(p, g, &format!("{label}-reopen"));
    need(
        private_equal(&a, &b),
        "T13_COMPLETE_PRIVATE_REOPEN_MISMATCH",
    );
    // Sensitivity is a logical DATA perturbation of an already read-only frozen
    // view. It never writes authority, notes, proofs, or an encrypted generation.
    let mut altered = saved_snapshot(p, label);
    altered.metadata["seed_only_guard"] = json!(true);
    need(
        !private_equal(&altered, &a),
        "T13_COMPARATOR_GUARD_SENSITIVITY",
    );
    need(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_full(p, g, fvk, &altered, h, authorized)
        }))
        .is_err(),
        "T13_FULL_REFERENCE_GUARD_PERTURBATION_NOT_DETECTED",
    );
    let mut omitted = a.clone();
    omitted
        .rows
        .get_mut(&row_key(b"p/op/", &authorized[0].0))
        .unwrap()["owned_real_inputs"] = json!([]);
    need(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_full(p, g, fvk, &omitted, h, authorized)
        }))
        .is_err(),
        "T13_FULL_REFERENCE_OMITTED_REAL_NOT_DETECTED",
    );
    if authorized.len() >= 3 {
        let mut omitted_survivor = a.clone();
        omitted_survivor
            .rows
            .get_mut(&row_key(b"p/op/", &authorized[2].0))
            .unwrap()["owned_real_inputs"] = json!([]);
        need(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                validate_full(p, g, fvk, &omitted_survivor, h, authorized)
            }))
            .is_err(),
            "T13_REPLACEMENT_OMITTED_REAL_SURVIVOR_NOT_DETECTED",
        );
    }
    if let Some((key, _)) = rows(&a, b"p/index/invalidation/").next() {
        let mut wrong = a.clone();
        wrong.rows.get_mut(key).unwrap()["spending_tx"] = json!(([0u8; 32]));
        need(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                validate_full(p, g, fvk, &wrong, h, authorized)
            }))
            .is_err(),
            "T13_FULL_REFERENCE_WRONG_INVALIDATION_NOT_DETECTED",
        );
    }
    let initial = saved_snapshot(p, "private-initial-authority");
    let mut extra = a.clone();
    need(
        extra
            .rows
            .insert(
                row_key(b"p/blob/", &[0; 32]),
                rows(&a, b"p/blob/").next().unwrap().1.clone(),
            )
            .is_none(),
        "T13_EXTRA_BLOB_HOOK_SCOPE",
    );
    need(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_blob_closure(&extra, &initial, authorized)
        }))
        .is_err(),
        "T13_DANGLING_BLOB_NOT_DETECTED",
    );
    let mut extra = a.clone();
    need(
        extra
            .rows
            .insert(
                [row_key(b"p/chunk/", &[0; 32]), 0u32.to_be_bytes().to_vec()].concat(),
                json!([]),
            )
            .is_none(),
        "T13_EXTRA_CHUNK_HOOK_SCOPE",
    );
    need(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_blob_closure(&extra, &initial, authorized)
        }))
        .is_err(),
        "T13_DANGLING_CHUNK_NOT_DETECTED",
    );
    let mut store = p.store(g);
    need(
        store.check_joint_selection([0; 32]).is_err(),
        "T13_FOREIGN_SELECTION_AUTHORITY_REFUSED",
    );
    drop(store);
    let selected = p.selected();
    let mut context = p.context(g);
    context.network[0] ^= 1;
    let root = p.sender_wallet().join("indexed-objects-v2");
    need(
        matches!(
            OpenedJointHead::open(
                &p.sender_keyring(),
                &root.join("objects"),
                context,
                p.wallet_id()
            ),
            Err(cec_abci::joint_head::Error::Foreign)
        ),
        "T13_PRODUCTION_WRONG_CONTEXT_REFUSED",
    );
    need(
        p.selected() == selected,
        "T13_NEGATIVE_CONTEXT_CHANGED_SELECTION",
    );
    let (mut wallet, mut view) = p.wallet(g);
    let before = wallet.store.generation();
    need(
        matches!(
            wallet.select_recovery(&g.crypto(), &mut view, [0xe1; 32], [0; 32]),
            Err(crate::WalletError::Artifact)
        ),
        "T13_PRODUCTION_MISSING_ORIGINAL_AUTHORITY_REFUSED",
    );
    need(
        wallet.store.generation() == before && p.selected() == selected,
        "T13_MISSING_AUTHORITY_CHANGED_GENERATION",
    );
}

#[test]
#[ignore = "explicit pinned T13 fresh offline signing fixture; no validators, transport, or live native finality"]
fn authenticated_offline_invalidated_child_survivor_dummy() {
    let p = Plan::load();
    need(p.expected_sender_atomic == 100, "T13_TWO_REAL_PLAN");
    new_dir(&p.evidence_directory);
    let g = p.genesis();
    let keys = fixture_keys(&p);
    initialize_batch_one(&p, &g);
    let (fvk, sk, address, _) = pristine_current(&p, &g);
    let sink = checked(
        String::from_utf8(read600(
            &p.fixture_directory.join("t13-sink-address.private"),
            1024,
        )),
        "T13_SINK_ADDRESS",
    );
    write600(
        &p.evidence_directory.join("t13-self-address.private"),
        address.as_bytes(),
    );
    let _ = snapshot(&p, &g, "private-initial-authority");
    let initial = full(&p, &g, 3);
    let notes = expected_notes(&initial, &fvk);
    let consumed = *notes
        .iter()
        .find(|(_, n)| n.note.value().inner() == 60)
        .unwrap()
        .0;
    let survivor = *notes
        .iter()
        .find(|(_, n)| n.note.value().inner() == 40)
        .unwrap()
        .0;
    let winner = contender(&p, &g, &fvk, &sk, consumed, &sink);
    let winning_tx = cec_crypto::transaction_id(&winner);
    let winner_receipt = ordinary(initial.ledger(), &keys, &winner);
    let (parent, parent_bytes) = publish(&p, &g, [0xc1; 32], None, &sink, 99);
    let (mut w, mut v) = p.wallet(&g);
    let real = checked(w.store.operation(&parent), "T13_PARENT_AUTH")
        .unwrap()
        .owned_real_inputs;
    need(
        real.len() == 2 && real.contains(&consumed) && real.contains(&survivor),
        "T13_ORIGINAL_TWO_REAL_AUTHORITY",
    );
    drop(v);
    drop(w);
    let (child1, child1_bytes) = publish(&p, &g, [0xc2; 32], Some(parent), "", 0);
    let mut authorized = vec![
        (parent, None, real, parent_bytes),
        (child1, Some(parent), vec![consumed, survivor], child1_bytes),
    ];
    // Input ordering is private authorization DATA, captured at original
    // preparation. Values/survivors/outcomes are independently derived above.
    {
        let (mut w, _) = p.wallet(&g);
        authorized[1].2 = w
            .store
            .operation(&child1)
            .unwrap()
            .unwrap()
            .owned_real_inputs;
    }
    transition(&p, &g, &fvk, "before-seal", 3, &authorized);
    let (first_seal, entry) = seal(initial.ledger(), &authorized[1].3);
    signed_suffix(&p, &g, 4, vec![entry]);
    transition(&p, &g, &fvk, "before-invalidation", 4, &authorized);
    signed_suffix(&p, &g, 5, vec![winner_receipt]);
    transition(&p, &g, &fvk, "after-invalidation", 5, &authorized);
    {
        let (mut w, mut v) = p.wallet(&g);
        let before = w.store.generation();
        need(
            v.spend(&consumed).unwrap() == Some(winning_tx)
                && v.spend(&survivor).unwrap().is_none()
                && v.applied(&child1).unwrap().is_none(),
            "T13_REAL_SURVIVOR_HISTORY",
        );
        let evidence = w.store.child_invalidation(&child1).unwrap().unwrap();
        need(
            evidence.child == child1
                && evidence.nullifier == consumed
                && evidence.spending_tx == winning_tx
                && evidence.height == 5
                && evidence.state_hash == v.state_hash(),
            "T13_EXACT_INVALIDATION",
        );
        need(
            w.store.live_child(&parent).unwrap().is_none()
                && w.store.terminal_conflict(&parent).unwrap().is_none()
                && !w
                    .runtime_original_retired(&g.crypto(), &mut v, parent)
                    .unwrap(),
            "T13_INVALIDATION_NEVER_CLOSES_SURVIVOR",
        );
        need(
            w.selected_outbox(
                &g.crypto(),
                &mut v,
                value_id(row(
                    &saved_snapshot(&p, "after-invalidation"),
                    b"p/credit-owner/",
                    &child1,
                )),
            )
            .is_err(),
            "T13_INVALIDATED_OUTBOX_REFUSES",
        );
        need(
            w.select_recovery(&g.crypto(), &mut v, [0xd0; 32], child1)
                .is_err(),
            "T13_CHILD_NOT_PARENT_AUTHORITY",
        );
        // Public prefix/time/status reads and intact reopen preserve the exact
        // selected generation. None grants another private reservation.
        need(
            w.store.generation() == before,
            "T13_READS_NO_GENERATION_AUTHORITY",
        );
        checked(
            w.ensure_recovery_budget(&g.crypto(), &mut v, parent, 2),
            "T13_EXPLICIT_SECOND_CANDIDATE_AUTHORITY",
        );
    }
    let (child2, child2_bytes) = publish(&p, &g, [0xc3; 32], Some(parent), "", 0);
    {
        let (mut w, mut v) = p.wallet(&g);
        let op = w.store.operation(&child2).unwrap().unwrap();
        need(
            op.owned_real_inputs == vec![survivor]
                && op.candidate_scope.contains(&survivor)
                && !op.candidate_scope.contains(&consumed),
            "T13_EXACT_SURVIVING_REAL_SUBSET",
        );
        let paid = g
            .crypto()
            .verify_payment(
                &child2_bytes,
                &full(&p, &g, 5).ledger().payment_context(),
                full(&p, &g, 5).ledger().accepted_roots(),
            )
            .unwrap();
        let outputs = paid.trial_decrypt(&fvk.to_ivk(Scope::Internal));
        need(
            outputs.iter().map(|n| n.note.value().inner()).sum::<u64>() == 39,
            "T13_REPLACEMENT_FEE_CONSERVATION",
        );
        let dummy = *op
            .candidate_scope
            .iter()
            .find(|nf| **nf != survivor)
            .unwrap();
        need(
            v.spend(&dummy).unwrap().is_none() && w.store.note_data(&dummy).unwrap().is_none(),
            "T13_REPLACEMENT_DUMMY_IS_NOT_OWNED_VALUE",
        );
    }
    authorized.push((child2, Some(parent), vec![survivor], child2_bytes));
    transition(&p, &g, &fvk, "replacement-persisted", 5, &authorized);
    let l = full(&p, &g, 5);
    let mut malformed = authorized[2].3.to_vec();
    let last = malformed.len() - 1;
    malformed[last] ^= 1;
    need(
        g.crypto()
            .verify_payment(
                &malformed,
                &l.ledger().payment_context(),
                l.ledger().accepted_roots(),
            )
            .is_err(),
        "T13_INVALID_REPLACEMENT_PROOF_REFUSED",
    );
    let first_resolve = resolve(l.ledger(), &keys, first_seal);
    let (second_seal, second_entry) = seal(l.ledger(), &authorized[2].3);
    signed_suffix(&p, &g, 6, vec![first_resolve, second_entry]);
    {
        let (mut w, mut v) = p.wallet(&g);
        need(
            w.store.terminal_conflict(&parent).unwrap().is_none()
                && !w
                    .runtime_original_retired(&g.crypto(), &mut v, parent)
                    .unwrap(),
            "T13_SUPERSEDED_SEAL_NEVER_CLOSES_REAL_SURVIVOR",
        );
    }
    transition(
        &p,
        &g,
        &fvk,
        "superseded-with-live-replacement",
        6,
        &authorized,
    );
    let l = full(&p, &g, 6);
    let r = resolve(l.ledger(), &keys, second_seal);
    signed_suffix(&p, &g, 7, vec![r]);
    transition(&p, &g, &fvk, "replacement-outcome", 7, &authorized);
    {
        let (mut w, mut v) = p.wallet(&g);
        need(
            w.store.state_data(&parent).unwrap().unwrap().state == CurrentState::Recovered
                && w.runtime_original_retired(&g.crypto(), &mut v, parent)
                    .unwrap()
                && v.spend(&survivor).unwrap() == Some(child2)
                && v.spend(&consumed).unwrap() == Some(winning_tx),
            "T13_RECOVERED_COMPLETE_ORIGINAL_REAL_COVERAGE",
        );
        let out = w
            .received_spendability(&mut v, &g.crypto(), child2)
            .unwrap();
        need(
            out.included
                && out.owned_output_count > 0
                && out.owned_output_count == out.witness_verified_output_count,
            "T13_RESULT_NOTES_WITNESSES",
        );
    }
    let (successor, successor_bytes) = publish(&p, &g, [0xc4; 32], None, &address, 38);
    {
        let (mut w, _) = p.wallet(&g);
        let real = w
            .store
            .operation(&successor)
            .unwrap()
            .unwrap()
            .owned_real_inputs;
        need(real.len() == 1, "T13_SUCCESSOR_REAL39");
        authorized.push((successor, None, real, successor_bytes));
    }
    let l = full(&p, &g, 7);
    let receipt = ordinary(l.ledger(), &keys, &authorized[3].3);
    signed_suffix(&p, &g, 8, vec![receipt]);
    transition(&p, &g, &fvk, "successor-signed-inclusion", 8, &authorized);
    let l = full(&p, &g, 8);
    let resulting = expected_notes(&l, &fvk);
    let real38 = *resulting
        .iter()
        .find(|(nf, n)| n.note.value().inner() == 38 && !l.ledger().spends().contains_key(*nf))
        .unwrap()
        .0;
    let terminal_winner = contender(&p, &g, &fvk, &sk, real38, &sink);
    let terminal_winner_id = cec_crypto::transaction_id(&terminal_winner);
    let (bparent, bbytes) = publish(&p, &g, [0xc5; 32], None, &sink, 37);
    let (bchild, bcbytes) = publish(&p, &g, [0xc6; 32], Some(bparent), "", 0);
    authorized.push((bparent, None, vec![real38], bbytes));
    authorized.push((bchild, Some(bparent), vec![real38], bcbytes));
    transition(&p, &g, &fvk, "dummy-before-invalidation", 8, &authorized);
    let original_dummy = {
        let (mut w, _) = p.wallet(&g);
        let op = w.store.operation(&bparent).unwrap().unwrap();
        *op.candidate_scope.iter().find(|nf| **nf != real38).unwrap()
    };
    let bdummy = {
        let (mut w, _) = p.wallet(&g);
        let op = w.store.operation(&bchild).unwrap().unwrap();
        need(
            op.owned_real_inputs == vec![real38],
            "T13_B_SINGLE_REAL_INPUT",
        );
        *op.candidate_scope.iter().find(|nf| **nf != real38).unwrap()
    };
    let receipt = ordinary(l.ledger(), &keys, &terminal_winner);
    signed_suffix(&p, &g, 9, vec![receipt]);
    transition(&p, &g, &fvk, "dummy-all-real-consumed", 9, &authorized);
    {
        let (mut w, mut v) = p.wallet(&g);
        need(
            v.spend(&real38).unwrap() == Some(terminal_winner_id)
                && v.spend(&bdummy).unwrap().is_none()
                && v.spend(&original_dummy).unwrap().is_none()
                && w.store.note_data(&original_dummy).unwrap().is_none()
                && w.store.note_data(&bdummy).unwrap().is_none(),
            "T13_B_REAL_CONSUMED_DUMMY_UNSPENT",
        );
        need(
            w.store.state_data(&bparent).unwrap().unwrap().state == CurrentState::Conflicted
                && w.store.terminal_conflict(&bparent).unwrap().is_some()
                && w.runtime_original_retired(&g.crypto(), &mut v, bparent)
                    .unwrap()
                && w.store.lock_data(&real38).unwrap().is_none(),
            "T13_B_TERMINAL_CONFLICTED",
        );
        let before = w.store.generation();
        for command in [[0xd1; 32], [0xd2; 32], [0xd3; 32]] {
            need(
                w.select_recovery(&g.crypto(), &mut v, command, bparent)
                    .is_err(),
                "T13_DUMMY_CANNOT_AUTHORIZE_REPLACEMENT",
            );
        }
        need(
            w.store.generation() == before,
            "T13_B_NO_REPEAT_RESERVATION_OR_COUNTER",
        );
        need(
            w.store.metadata().unwrap().active_ordinary == 0
                && w.store.metadata().unwrap().active_recovery == 0,
            "T13_B_NO_PERMANENT_DEBT",
        );
    }
    write600(&p.evidence_directory.join("t13-result.json"),&serde_json::to_vec(&json!({"schema":"cec-llwr-t13-survivor-component-result-v1","status":"PASS_COMPONENT_SEMANTICS","signed_heights":[3,4,5,6,7,8,9],"intact_reopen_pairs":9,"independent_full_semantics":true,"native_initializations":0,"native_continuations":0,"live_delivery":"NOT_RUN","native_T13":"NOT_RUN","complete_private_equivalence":"EXECUTED_ASSERTIONS_PENDING_REVIEW"})).unwrap());
}

fn settle_runtime(p: &Plan, _g: &ApplicationGenesis) {
    let mut backend = p.backend(Arc::new(p.genesis()));
    for _ in 0..12 {
        need(
            checked(
                backend.select_work(Pool::Proof),
                "T13_RUNTIME_RECONCILIATION",
            )
            .is_none(),
            "T13_DISABLED_POLICY_NO_REPLACEMENT",
        );
    }
}

fn validate_accounting(
    p: &Plan,
    s: &Snapshot,
    initial: &Snapshot,
    h: u64,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let children = authorized.iter().filter(|(_, p, _, _)| p.is_some()).count();
    for field in [
        "schema",
        "seed",
        "next_receiver",
        "resolution_cursor",
        "admission",
    ] {
        need(
            s.metadata[field] == initial.metadata[field],
            "T13_FULL_UNCHANGED_METADATA",
        );
    }
    let mut counter: [u8; 11] =
        serde_json::from_value(initial.metadata["next_change"].clone()).unwrap();
    for _ in 0..children + usize::from(ordinary_finality::selected(p)) {
        counter = increment(counter);
    }
    need(
        s.metadata["next_change"] == json!(counter)
            && s.metadata["receipt_count"] == json!(usize::from(ordinary_finality::known(p))),
        "T13_FULL_COUNTER_FEE_RESERVATION",
    );
    let mut totals = [0u64; 4];
    let mut terminal_credits = 0;
    let mut owner = BTreeMap::new();
    for (tx, _, _, _) in authorized {
        owner.insert(*tx, value_id(row(s, b"p/credit-owner/", tx)));
    }
    need(
        rows(s, b"p/credit-assignment/").count() == authorized.len()
            && rows(s, b"p/credit-owner/").count() == authorized.len(),
        "T13_FULL_CREDIT_CENSUS",
    );
    for (tx, parent, _, _) in authorized {
        let id = owner[tx];
        let birth = row(s, b"p/credit-assignment/", &id);
        let active = s.rows.contains_key(&row_key(b"p/index/active/", tx));
        let done = if active {
            if ordinary_finality::known(p) && *tx == authorized[0].0 {
                3
            } else {
                1
            }
        } else {
            15
        };
        need(
            birth["id"] == json!(id)
                && birth["done"] == 0
                && birth["recovery"] == json!(parent.is_some())
                && birth["recovery_root"] == json!(parent.map(|p| owner[&p])),
            "T13_FULL_CREDIT_AUTHORIZATION",
        );
        let mut expected = birth.clone();
        expected["done"] = json!(done);
        let domain = if active {
            b"p/index/completion/".as_slice()
        } else {
            terminal_credits += 1;
            b"p/credit-final/".as_slice()
        };
        need(
            row(s, domain, &id) == &expected,
            "T13_FULL_CREDIT_TERMINAL_PHASE",
        );
        for (i, field) in ["objects", "heads"].iter().enumerate() {
            let values: Vec<u64> = serde_json::from_value(birth[*field].clone()).unwrap();
            need(values.len() == 4, "T13_CREDIT_VECTOR");
            for (phase, value) in values.iter().enumerate() {
                totals[i] += value;
                if done & (1 << phase) == 0 {
                    totals[i + 2] += value;
                }
            }
        }
    }
    need(
        rows(s, b"p/index/completion/").count() + terminal_credits == authorized.len()
            && rows(s, b"p/credit-final/").count() == terminal_credits,
        "T13_FULL_TERMINAL_CREDIT_COMPLETENESS",
    );
    let m = &s.metadata["completion"];
    for (i, (assigned, remaining, consumed)) in [
        (
            "object_assigned_highwater",
            "object_remaining",
            "object_consumed_highwater",
        ),
        (
            "head_assigned_highwater",
            "head_remaining",
            "head_consumed_highwater",
        ),
    ]
    .iter()
    .enumerate()
    {
        need(
            m[*assigned] == json!(totals[i])
                && m[*remaining] == json!(totals[i + 2])
                && m[*consumed] == json!(totals[i] - totals[i + 2]),
            "T13_FULL_COMPLETION_CONSERVATION",
        );
    }
    for field in ["emergency_object_highwater", "emergency_head_highwater"] {
        need(
            m[field] == initial.metadata["completion"][field],
            "T13_FULL_EMERGENCY_ACCOUNTING",
        );
    }
    need(
        m["ordinary_open"] == s.metadata["active_ordinary"]
            && m["recovery_open"] == s.metadata["active_recovery"],
        "T13_FULL_COMPLETION_DEBT",
    );
    let mut future = [0u64; 6];
    let mut budgets = 0;
    let mut finals = 0;
    let mut topups = 0;
    for (tx, parent, _, _) in authorized.iter().filter(|(_, p, _, _)| p.is_none()) {
        let _ = parent;
        budgets += 1;
        let id = owner[tx];
        let descendants = authorized
            .iter()
            .filter(|(_, p, _, _)| p == &Some(*tx))
            .collect::<Vec<_>>();
        let assigned = if descendants.len() > 1 { 2u32 } else { 1u32 };
        let closed = !s.rows.contains_key(&row_key(b"p/index/active/", tx));
        let budget = row(
            s,
            if closed {
                finals += 1;
                b"p/recovery-budget-final/"
            } else {
                b"p/index/recovery-budget/"
            },
            &id,
        );
        need(
            budget["root"] == json!(id)
                && budget["assigned"] == json!(assigned)
                && budget["drawn"] == json!(descendants.len())
                && budget["closed"] == json!(closed),
            "T13_FULL_BACKED_CANDIDATE_HIGHWATER",
        );
        for (k, field) in ["unit_objects", "unit_heads"].iter().enumerate() {
            let unit = budget[*field].as_u64().unwrap();
            need(unit > 0, "T13_FUTURE_UNIT");
            future[k] += unit * u64::from(assigned);
            future[k + 2] += unit * descendants.len() as u64;
            if closed {
                future[k + 4] += unit * (u64::from(assigned) - descendants.len() as u64);
            }
        }
        for (i, (child, _, _, _)) in descendants.iter().enumerate() {
            let key = [
                row_key(b"p/recovery-budget-draw/", &id),
                (i as u32 + 1).to_be_bytes().to_vec(),
            ]
            .concat();
            need(
                s.rows.get(&key) == Some(&json!(owner[child])),
                "T13_FULL_IMMUTABLE_CANDIDATE_DRAW",
            );
        }
        let mut prev = 0;
        for total in if assigned == 2 {
            vec![1u32, 2]
        } else {
            vec![1u32]
        } {
            topups += 1;
            let key = [
                row_key(b"p/recovery-budget-topup/", &id),
                total.to_be_bytes().to_vec(),
            ]
            .concat();
            let row = s.rows.get(&key).unwrap();
            need(
                row["root"] == json!(id)
                    && row["total"] == total
                    && row["added"] == total - prev
                    && row["objects"]
                        == budget["unit_objects"].as_u64().unwrap() * u64::from(total - prev)
                    && row["heads"]
                        == budget["unit_heads"].as_u64().unwrap() * u64::from(total - prev),
                "T13_FULL_EXPLICIT_BACKING_TOPUP",
            );
            prev = total;
        }
    }
    need(
        rows(s, b"p/index/recovery-budget/").count() == budgets - finals
            && rows(s, b"p/recovery-budget-final/").count() == finals
            && rows(s, b"p/recovery-budget-topup/").count() == topups
            && rows(s, b"p/recovery-budget-draw/").count() == children,
        "T13_FULL_FUTURE_RESERVATION_CENSUS",
    );
    for (k, (assigned, drawn, released, remaining)) in [
        (
            "future_object_assigned_highwater",
            "future_object_drawn_highwater",
            "future_object_released_highwater",
            "future_object_remaining",
        ),
        (
            "future_head_assigned_highwater",
            "future_head_drawn_highwater",
            "future_head_released_highwater",
            "future_head_remaining",
        ),
    ]
    .iter()
    .enumerate()
    {
        need(
            m[*assigned] == json!(future[k])
                && m[*drawn] == json!(future[k + 2])
                && m[*released] == json!(future[k + 4])
                && m[*remaining] == json!(future[k] - future[k + 2] - future[k + 4]),
            "T13_FULL_FUTURE_CREDIT_CONSERVATION",
        );
    }
    let invalidations = usize::from(h >= 5) + usize::from(h >= 9);
    let state_events = if ordinary_finality::selected(p) {
        usize::from(h >= 5)
    } else {
        usize::from(h >= 5) + 2 * usize::from(h >= 7) + usize::from(h >= 8) + usize::from(h >= 9)
    };
    let receipts = usize::from(ordinary_finality::known(p));
    let note_count = rows(s, b"p/index/note/").count();
    let updated_receipt_notes = usize::from(ordinary_finality::selected(p) && h >= 5);
    let event_count = note_count
        + 3 * authorized.len()
        + children
        + usize::from(ordinary_finality::selected(p))
        + invalidations
        + state_events
        + receipts
        + updated_receipt_notes;
    need(
        s.metadata["event_count"] == json!(event_count)
            && rows(s, b"p/event/").count() == event_count,
        "T13_FULL_EVENT_CENSUS",
    );
    let mut kinds = BTreeMap::<String, usize>::new();
    for (i, (key, e)) in rows(s, b"p/event/").enumerate() {
        need(
            key == &[b"p/event/".to_vec(), (i as u64 + 1).to_be_bytes().to_vec()].concat()
                && e["sequence"] == json!(i + 1),
            "T13_FULL_EVENT_SEQUENCE",
        );
        *kinds
            .entry(e["data"]["kind"].as_str().unwrap().into())
            .or_default() += 1;
    }
    let mut expected = BTreeMap::from([
        ("Note".to_string(), note_count + updated_receipt_notes),
        ("Intent".into(), authorized.len()),
        ("Operation".into(), authorized.len()),
        ("IntentProved".into(), authorized.len()),
    ]);
    if children > 0 {
        expected.insert(
            "Counter".into(),
            children + usize::from(ordinary_finality::selected(p)),
        );
    }
    if receipts > 0 {
        expected.insert("Receipt".into(), receipts);
    }
    if invalidations > 0 {
        expected.insert("Invalidation".into(), invalidations);
    }
    if state_events > 0 {
        expected.insert("State".into(), state_events);
    }
    need(kinds == expected, "T13_FULL_EVENT_SEMANTICS");
}

fn validate_runtime(
    p: &Plan,
    g: &ApplicationGenesis,
    s: &Snapshot,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let children = authorized
        .iter()
        .filter(|(_, p, _, _)| p.is_some())
        .collect::<Vec<_>>();
    need(
        rows(s, b"p/index/runtime/command/").count() == children.len(),
        "T13_FULL_RUNTIME_COMMAND_CENSUS",
    );
    let mut roots = BTreeMap::<Id, usize>::new();
    let mut active_commands = 0;
    let mut retired_commands = 0;
    let mut command_keys = Vec::new();
    for (index, (tx, parent, _, _)) in authorized
        .iter()
        .enumerate()
        .filter(|(_, (_, p, _, _))| p.is_some())
    {
        let root = parent.unwrap();
        *roots.entry(root).or_default() += 1;
        let command = value_id(row(s, b"p/credit-owner/", tx));
        let cmd = row(s, b"p/index/runtime/command/", &command);
        let ordinal = authorized[..index]
            .iter()
            .filter(|(_, p, _, _)| p == &Some(root))
            .count() as u32;
        let local = automatic_local(p, g, root, ordinal);
        let association = json!({"schema":"cec-wallet-runtime-backend-v1","local_id":local,"kind":"recover","address":null,"amount":null,"original":root});
        // Struct serialization order is normative for association hashing.
        let canonical = Zeroizing::new(
            serde_json::to_vec(&OracleRecoveryAssociation {
                schema: "cec-wallet-runtime-backend-v1",
                local_id: local,
                kind: "recover",
                address: None,
                amount: None,
                original: Some(root),
            })
            .unwrap(),
        );
        let mut digest = Sha256::new();
        digest.update(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0");
        digest.update(&*canonical);
        let included = row(s, b"p/index/state/", tx)["state"] == "Checkpointed";
        let active = s.rows.contains_key(&row_key(b"p/index/active/", tx));
        active_commands += usize::from(active);
        retired_commands += usize::from(!active);
        command_keys.push(row_key(b"active/", &command));
        let ticket: serde_json::Value = serde_json::from_slice(&read600(
            &p.evidence_directory
                .join(format!("private-proof-ticket-{}.json", index + 1)),
            4096,
        ))
        .unwrap();
        let expected_ticket_generation = match index {
            1 => 1,
            2 => 3,
            5 => 5,
            _ => panic!("T13_UNHANDLED_PROOF_TICKET"),
        };
        let birth = saved_snapshot(p, &format!("private-birth-{}", index + 1));
        need(
            ticket == json!({"id":command,"generation":expected_ticket_generation})
                && row(&birth, b"p/index/runtime/command/", &command)["generation"]
                    == ticket["generation"]
                && cmd["generation"] == json!(expected_ticket_generation + u64::from(!active))
                && cmd["failures"] == 0
                && cmd["retry_after_ms"].as_u64().is_some_and(|deadline| {
                    deadline
                        <= std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as u64
                })
                && cmd["retry_epoch"].as_array().is_some_and(|v| v.len() == 32)
                && cmd.as_object().unwrap().len() == 13,
            "T13_EXACT_PROOF_TICKET_RETIREMENT_GENERATION",
        );
        // retry_epoch and retry_after_ms are incidental process boot identity and
        // rebased deadline. With no failures, reopen still rebases zero to its
        // boot clock. Both raw values participate in intact-generation equality.
        need(
            cmd["association"] == association
                && cmd["payload_hash"] == json!(Id::from(digest.finalize()))
                && cmd["intent"] == json!(command)
                && cmd["tx"] == json!(tx)
                && cmd["charged"] == true
                && cmd["fee_reserved"] == 1
                && cmd["released"] == true
                && cmd["capacity_deferred"] == false
                && cmd["stage"]
                    == if included {
                        json!("checkpoint_included")
                    } else {
                        json!("outbox")
                    }
                && s.rows
                    .contains_key(&row_key(b"p/index/runtime/active/", &command))
                    == active,
            "T13_FULL_RUNTIME_PRIVATE_AUTHORITY",
        );
    }
    let mut active_roots = 0;
    for (root, count) in &roots {
        let closed = !s.rows.contains_key(&row_key(b"p/index/active/", root));
        active_roots += usize::from(!closed);
        need(
            row(s, b"p/index/runtime/budget/", root)
                == &json!({"candidates":count,"reserved_fee":count,"closed":closed}),
            "T13_FULL_RUNTIME_CANDIDATE_FEE_HIGHWATER",
        );
    }
    let meta = s.rows.get(b"p/index/runtime/meta".as_slice()).unwrap();
    let latest_root = children.last().unwrap().1.unwrap();
    let expected_policy = RuntimePolicy {
        version: 1,
        enabled: false,
        max_candidates_per_root: if authorized.len() >= 6 { 1 } else { 2 },
        max_fee_per_root: 2,
        aggregate_fee_limit: 3,
        max_active_roots: 1,
        scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(
            latest_root,
        )])),
    };
    need(
        meta["schema"] == "cec-wallet-runtime-backend-v1"
            && meta["network"] == json!(g.ledger().context().network)
            && meta["profile"] == json!(g.ledger().context().profile)
            && meta["wallet"] == json!(p.wallet_id())
            && meta["paused"] == false
            && meta["policy"] == serde_json::to_value(expected_policy).unwrap()
            && meta["endpoint_cursor"] == 0
            && meta["next_generation"]
                == json!(children.len() + retired_commands + other_driver::control_count(p))
            && meta["control_cursor"].is_null()
            && (meta["cursor"].is_null()
                || command_keys.iter().any(|k| meta["cursor"] == json!(k)))
            && (meta["discovery_cursor"].is_null()
                || roots.keys().any(|r| meta["discovery_cursor"] == json!(r)))
            && ["sync_after_ms", "discovery_after_ms", "control_after_ms"]
                .iter()
                .all(|k| meta[*k].as_u64().is_some())
            && meta.as_object().unwrap().len() == 17,
        "T13_EXACT_RUNTIME_POLICY_CONTEXT_GENERATIONS_CURSORS",
    );
    // Scheduler deadlines depend on incidental local clocks. Independent history
    // comparison excludes only these three clocks, command retry_after_ms and
    // retry_epoch;
    // intact reopen includes every raw field. Durable generation/failure/policy,
    // command association, budget, and cursor membership are asserted above.
    need(
        meta["reserved_recovery_fee"] == json!(children.len())
            && meta["active_recovery_roots"] == json!(active_roots)
            && meta["active"] == json!(active_commands)
            && meta["policy"]["enabled"] == false
            && meta["policy"]["aggregate_fee_limit"] == 3,
        "T13_FULL_RUNTIME_POLICY_ACCOUNTING",
    );
    need(
        rows(s, b"p/index/runtime/budget/").count() == roots.len()
            && rows(s, b"p/index/runtime/active/").count() == active_commands
            && rows(s, b"p/index/runtime/recovery-reason/").count() == 0,
        "T13_FULL_RUNTIME_INDEX_CENSUS",
    );
}

fn validate_intents(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    s: &Snapshot,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let initial = saved_snapshot(p, "private-initial-authority");
    for (index, (tx, _, _, _)) in authorized.iter().enumerate() {
        let birth = saved_snapshot(p, &format!("private-birth-{}", index + 1));
        let command = value_id(row(&birth, b"p/credit-owner/", tx));
        for (prefix, id) in [
            (b"p/op/".as_slice(), *tx),
            (b"p/credit-owner/".as_slice(), *tx),
            (b"p/intent/".as_slice(), command),
            (b"p/credit-assignment/".as_slice(), command),
        ] {
            need(
                row(s, prefix, &id) == row(&birth, prefix, &id),
                "T13_EXACT_PRIVATE_BIRTH_AUTHORITY",
            );
        }
        if let Some(current) = s.rows.get(&row_key(b"p/index/runtime/command/", &command)) {
            let born = row(&birth, b"p/index/runtime/command/", &command);
            for field in [
                "association",
                "payload_hash",
                "intent",
                "released",
                "tx",
                "charged",
                "fee_reserved",
                "capacity_deferred",
            ] {
                need(
                    current[field] == born[field],
                    "T13_EXACT_PRIVATE_RUNTIME_BIRTH",
                );
            }
        }
    }
    let mut counter: [u8; 11] =
        serde_json::from_value(initial.metadata["next_change"].clone()).unwrap();
    let sink = String::from_utf8(read600(
        &p.fixture_directory.join("t13-sink-address.private"),
        1024,
    ))
    .unwrap();
    let sink_address =
        crate::address::decode_address(&sink, &g.ledger().context().network).unwrap();
    let sink_bytes = Zeroizing::new(read600(
        &p.fixture_directory.join("t13-sink-fvk.private"),
        96,
    ));
    let sink_view = checked(
        FullViewingKey::from_bytes(&checked(
            sink_bytes.as_slice().try_into(),
            "T13_SINK_FVK_LENGTH",
        ))
        .ok_or(()),
        "T13_SINK_FVK_CODEC",
    );
    let self_address = crate::address::decode_address(
        &String::from_utf8(read600(
            &p.evidence_directory.join("t13-self-address.private"),
            1024,
        ))
        .unwrap(),
        &g.ledger().context().network,
    )
    .unwrap();
    for (index, (tx, parent, real, bytes)) in authorized.iter().enumerate() {
        let prefix = [3, 3, 5, 7, 8, 8][index];
        let full = full(p, g, prefix);
        let l = full.ledger();
        let id = value_id(row(s, b"p/credit-owner/", tx));
        let intent = row(s, b"p/intent/", &id);
        need(
            row(s, b"p/index/proof-intent/", &id) == &json!({"Proved":{"tx":tx}}),
            "T13_FULL_PROVED_INTENT_STATE",
        );
        let receiver = if parent.is_some() {
            let a = fvk.address_at(zip32::DiversifierIndex::from(counter), Scope::Internal);
            counter = increment(counter);
            a
        } else if index == 3 {
            self_address
        } else {
            sink_address
        };
        let change = usize::from(ordinary_finality::selected(p) && index == 0);
        let used_change = counter;
        if change != 0 {
            counter = increment(counter);
        }
        let amount = if change != 0 {
            98
        } else {
            [99, 99, 39, 38, 37, 37][index]
        };
        need(
            intent["id"] == json!(id)
                && intent["original"] == json!(parent)
                && intent["snapshot"] == json!({"height":prefix,"state_hash":l.state_hash()})
                && intent["anchor"] == json!(l.root())
                && intent["inputs"] == json!(real)
                && intent["receiver"] == json!(receiver.to_raw_address_bytes().as_slice())
                && intent["amount"] == amount
                && intent["change"] == json!(change)
                && intent["change_index"]
                    == if change != 0 {
                        json!(used_change)
                    } else {
                        json!(null)
                    },
            "T13_FULL_PRIVATE_INTENT_SEMANTICS",
        );
        let notes = expected_notes(&full, fvk);
        let witnesses = intent["witnesses"].as_array().unwrap();
        need(
            witnesses.len() == real.len(),
            "T13_FULL_INTENT_WITNESS_CENSUS",
        );
        let mut value = 0;
        for (nf, witness) in real.iter().zip(witnesses) {
            let note = notes.get(nf).unwrap();
            value += note.note.value().inner();
            let path = l.tree().witness(note.position.unwrap()).unwrap();
            need(
                witness["position"] == path.position()
                    && witness["siblings"]
                        == json!(
                            path.auth_path()
                                .iter()
                                .map(|n| n.to_bytes())
                                .collect::<Vec<_>>()
                        ),
                "T13_FULL_RETAINED_WITNESS_BYTES",
            );
        }
        need(
            value == amount + change as u64 + 1,
            "T13_FULL_INTENT_FEE_CONSERVATION",
        );
        let payment = g
            .crypto()
            .verify_payment(bytes, &l.payment_context(), l.accepted_roots())
            .unwrap();
        let output = payment.trial_decrypt(&fvk.to_ivk(if parent.is_some() {
            Scope::Internal
        } else {
            Scope::External
        }));
        if parent.is_some() || index == 3 {
            need(
                output
                    .iter()
                    .filter(|n| n.note.value().inner() > 0)
                    .all(|n| n.note.recipient() == receiver)
                    && output.iter().map(|n| n.note.value().inner()).sum::<u64>() == amount,
                "T13_FULL_OWNED_OUTPUT_SCOPE_VALUE",
            );
        } else {
            let expected = payment.trial_decrypt(&sink_view.to_ivk(Scope::External));
            need(
                expected
                    .iter()
                    .filter(|n| n.note.value().inner() > 0)
                    .all(|n| n.note.recipient() == receiver)
                    && expected.iter().map(|n| n.note.value().inner()).sum::<u64>() == amount
                    && output.iter().map(|n| n.note.value().inner()).sum::<u64>() == 0,
                "T13_FULL_ORDINARY_SINK_OUTPUT_SCOPE_VALUE",
            );
        }
    }
}

fn validate_census(
    p: &Plan,
    s: &Snapshot,
    l: &Ledger,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let notes = rows(s, b"p/index/note/").count();
    let active = authorized
        .iter()
        .filter(|(tx, _, _, _)| s.rows.contains_key(&row_key(b"p/index/active/", tx)))
        .count();
    let originals = authorized.iter().filter(|(_, p, _, _)| p.is_none()).count();
    let active_originals = authorized
        .iter()
        .filter(|(tx, p, _, _)| {
            p.is_none() && s.rows.contains_key(&row_key(b"p/index/active/", tx))
        })
        .count();
    let children = authorized.len() - originals;
    let invalidated = authorized
        .iter()
        .filter(|(tx, p, _, _)| {
            p.is_some() && s.rows.contains_key(&row_key(b"p/index/invalidation/", tx))
        })
        .count();
    let terminal = authorized
        .iter()
        .filter(|(tx, p, _, _)| {
            p.is_none() && s.rows.contains_key(&row_key(b"p/terminal-conflict/", tx))
        })
        .count();
    let families: [(&[u8], usize); 26] = [
        (b"p/candidate/", 2 * authorized.len()),
        (b"p/child/", children),
        (b"p/index/candidate/", 2 * active),
        (b"p/index/state/", authorized.len()),
        (b"p/index/active/", active),
        (b"p/index/active-intent/", 0),
        (b"p/index/proof-intent/", authorized.len()),
        (b"p/index/original/", active_originals),
        (b"p/index/lineage/", originals),
        (b"p/lineage/", originals),
        (b"p/index/note-event/", notes),
        (b"p/invalidation/", invalidated),
        (b"p/index/invalidation/", invalidated),
        (b"p/terminal-conflict/", terminal),
        (b"p/index/terminal-conflict/", 0),
        (b"p/terminal-prepared/", 0),
        (b"p/index/terminal-prepared/", 0),
        (b"p/terminal-prepared-child/", 0),
        (b"p/index/terminal-prepared-child/", 0),
        (
            b"p/index/receipt-final/",
            2 * usize::from(ordinary_finality::known(p)),
        ),
        (b"p/receipt/", usize::from(ordinary_finality::known(p))),
        (b"p/receipt-seq/", usize::from(ordinary_finality::known(p))),
        (
            b"p/receipt-scope/",
            2 * usize::from(ordinary_finality::known(p)),
        ),
        (b"p/receiver-command/", 0),
        (b"p/index/public-payment/", l.committed_payments().len()),
        (b"p/index/lock/", rows(s, b"p/index/lock/").count()),
    ];
    for (prefix, count) in families {
        need(
            rows(s, prefix).count() == count,
            "T13_COMPLETE_FAMILY_CENSUS",
        );
    }
    let allowed: [&[u8]; 48] = [
        b"p/blob/",
        b"p/chunk/",
        b"p/candidate/",
        b"p/child/",
        b"p/credit-assignment/",
        b"p/credit-owner/",
        b"p/credit-final/",
        b"p/event/",
        b"p/intent/",
        b"p/intent-seq/",
        b"p/lineage/",
        b"p/note/",
        b"p/note-nullifier/",
        b"p/op/",
        b"p/op-seq/",
        b"p/invalidation/",
        b"p/terminal-conflict/",
        b"p/recovery-budget-final/",
        b"p/recovery-budget-topup/",
        b"p/recovery-budget-draw/",
        b"p/index/active/",
        b"p/index/active-intent/",
        b"p/index/candidate/",
        b"p/index/completion/",
        b"p/index/lineage/",
        b"p/index/lock/",
        b"p/index/note/",
        b"p/index/note-event/",
        b"p/index/original/",
        b"p/index/proof-intent/",
        b"p/index/recovery-budget/",
        b"p/index/state/",
        b"p/index/runtime/meta",
        b"p/index/runtime/command/",
        b"p/index/runtime/active/",
        b"p/index/runtime/budget/",
        b"p/index/runtime/recovery-reason/",
        b"p/index/note-value/",
        b"p/index/invalidation/",
        b"p/index/terminal-conflict/",
        b"p/index/public-payment/",
        b"p/index/receipt-final/",
        b"p/receipt/",
        b"p/receipt-seq/",
        b"p/receipt-scope/",
        b"p/receiver-command/",
        b"p/terminal-prepared/",
        b"p/terminal-prepared-child/",
    ];
    need(
        s.rows
            .keys()
            .all(|k| allowed.iter().any(|p| k.starts_with(p)))
            && s.metadata.as_object().unwrap().len() == 31
            && [
                "swap_scan_count",
                "swap_credit_objects",
                "swap_credit_heads",
                "swap_count",
                "native_control_count",
                "native_control_objects",
                "native_control_heads",
            ]
            .iter()
            .all(|field| s.metadata[*field] == 0)
            && s.metadata["native_control_counts"] == json!([0, 0, 0, 0]),
        "T13_NO_UNHANDLED_PRIVATE_RECORD",
    );
    let mut value_rows = 0;
    for (nf, d) in rows(s, b"p/index/note/").map(|(_, d)| (value_id(&d["nullifier"]), d)) {
        let value = d["value"].as_u64().unwrap();
        let eligible = value > 0
            && !d["position"].is_null()
            && !l.spends().contains_key(&nf)
            && !s.rows.contains_key(&row_key(b"p/index/lock/", &nf));
        let key = [
            b"p/index/note-value/".to_vec(),
            (u64::MAX - value).to_be_bytes().to_vec(),
            nf.to_vec(),
        ]
        .concat();
        need(
            s.rows.get(&key).cloned()
                == if eligible {
                    value_rows += 1;
                    Some(json!(nf))
                } else {
                    None
                },
            "T13_COMPLETE_NOTE_VALUE_INDEX",
        );
    }
    need(
        rows(s, b"p/index/note-value/").count() == value_rows,
        "T13_COMPLETE_VALUE_INDEX_CENSUS",
    );
    for (tx, parent, _, _) in authorized {
        let op = row(s, b"p/op/", tx);
        for nf in serde_json::from_value::<[Id; 2]>(op["candidate_scope"].clone()).unwrap() {
            let key = [row_key(b"p/candidate/", &nf), tx.to_vec()].concat();
            need(
                s.rows.get(&key) == Some(&json!(tx)),
                "T13_EXACT_RETAINED_SCOPE_INDEX",
            );
            let current = [row_key(b"p/index/candidate/", &nf), tx.to_vec()].concat();
            need(
                s.rows.get(&current).cloned()
                    == if s.rows.contains_key(&row_key(b"p/index/active/", tx)) {
                        Some(json!(tx))
                    } else {
                        None
                    },
                "T13_EXACT_CURRENT_SCOPE_INDEX",
            );
        }
        if parent.is_none() {
            need(
                row(s, b"p/lineage/", tx)
                    == &json!({"original":tx,"child_count":0,"live_child":null}),
                "T13_RETAINED_PARENT_LINEAGE",
            );
        }
        if let Some(invalidation) = s.rows.get(&row_key(b"p/index/invalidation/", tx)) {
            let key = [
                row_key(b"p/invalidation/", tx),
                invalidation["height"]
                    .as_u64()
                    .unwrap()
                    .to_be_bytes()
                    .to_vec(),
            ]
            .concat();
            need(
                s.rows.get(&key) == Some(invalidation),
                "T13_RETAINED_INVALIDATION_BYTES",
            );
        }
        if let Some(terminal) = s.rows.get(&row_key(b"p/terminal-conflict/", tx)) {
            let real = &authorized.iter().find(|(id, _, _, _)| id == tx).unwrap().2;
            let consumed = terminal["consumed"].as_array().unwrap();
            need(consumed.len() == real.len(), "T13_TERMINAL_REAL_COVERAGE");
            for (nf, spent) in real.iter().zip(consumed) {
                let winner = l.spends()[nf];
                let h = l.applied()[&winner].0;
                need(
                    spent["nullifier"] == json!(nf)
                        && spent["spending_tx"] == json!(winner)
                        && spent["height"] == h
                        && spent["state_hash"] == json!(l.state_hash()),
                    "T13_TERMINAL_AUTHENTICATED_WINNERS",
                );
            }
        }
    }
}

fn automatic_local(p: &Plan, g: &ApplicationGenesis, original: Id, ordinal: u32) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-AUTOMATIC-RECOVERY-v1\0");
    hash.update(g.ledger().context().network);
    hash.update(g.ledger().context().profile);
    hash.update(p.wallet_id());
    hash.update(original);
    hash.update(ordinal.to_be_bytes());
    let digest = hash.finalize();
    let mut local = [0; 16];
    local.copy_from_slice(&digest[..16]);
    local
}

fn validate_blob_closure(
    s: &Snapshot,
    initial: &Snapshot,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    // Direct current initialization retains no converted source-wallet blob.
    // Every retained blob must be reachable from current financial history.
    need(
        rows(initial, b"p/blob/").count() == 0 && rows(initial, b"p/chunk/").count() == 0,
        "T13_CURRENT_INITIAL_BLOB_ABSENCE",
    );
    let mut references = Vec::new();
    for (tx, _, _, _) in authorized {
        references.push(row(s, b"p/op/", tx)["bytes"].clone());
    }
    for (_, receipt) in rows(s, b"p/receipt/") {
        references.push(receipt["bytes"].clone());
    }
    let mut descriptors = BTreeMap::new();
    let mut chunks = BTreeSet::new();
    for reference in references {
        let id = value_id(&reference["id"]);
        let key = row_key(b"p/blob/", &id);
        if let Some(old) = descriptors.insert(key, reference.clone()) {
            need(old == reference, "T13_DUPLICATE_BLOB_REFERENCE");
        }
        for i in 0..reference["chunks"].as_u64().unwrap() {
            chunks.insert([row_key(b"p/chunk/", &id), (i as u32).to_be_bytes().to_vec()].concat());
        }
        let _ = blob(s, &reference);
    }
    let actual = rows(s, b"p/blob/")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect::<BTreeMap<_, _>>();
    let actual_chunks = rows(s, b"p/chunk/")
        .map(|(k, _)| k.clone())
        .collect::<BTreeSet<_>>();
    need(
        actual == descriptors && actual_chunks == chunks,
        "T13_EXACT_REFERENCED_BLOB_CHUNK_CENSUS",
    );
}

fn validate_events(
    p: &Plan,
    s: &Snapshot,
    initial: &Snapshot,
    l: &Ledger,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
    expected_note_ids: &[Id],
) {
    let mut external_used = [0u8; 11];
    external_used[0] = 1;
    let mut expected =
        vec![json!({"kind":"Counter","data":{"internal":false,"used":external_used}})];
    let mut counter: [u8; 11] =
        serde_json::from_value(initial.metadata["next_change"].clone()).unwrap();
    for nf in expected_note_ids {
        expected.push(json!({"kind":"Note","data":{"nullifier":nf}}));
        if ordinary_finality::selected(p)
            && l.height() >= 5
            && row(s, b"p/index/note/", nf)["origin"] == json!(authorized[0].0)
        {
            expected.push(json!({"kind":"Note","data":{"nullifier":nf}}));
        }
    }
    for (tx, parent, _, _) in authorized {
        let intent = value_id(row(s, b"p/credit-owner/", tx));
        expected.extend([
            json!({"kind":"Intent","data":{"intent":intent}}),
            json!({"kind":"Operation","data":{"tx":tx,"original":parent}}),
            json!({"kind":"IntentProved","data":{"intent":intent,"tx":tx}}),
        ]);
        if parent.is_some() || (ordinary_finality::selected(p) && *tx == authorized[0].0) {
            expected.push(json!({"kind":"Counter","data":{"internal":true,"used":counter}}));
            counter = increment(counter);
        }
    }
    let h = l.height();
    if ordinary_finality::known(p) {
        expected.push(json!({"kind":"Receipt","data":{"tx":authorized[0].0}}));
    }
    if h >= 5 {
        expected.push(json!({"kind":"State","data":{"tx":authorized[0].0,"state":if ordinary_finality::selected(p) { "Checkpointed" } else { "Conflicted" }}}));
        expected.push(json!({"kind":"Invalidation","data":{"child":authorized[1].0,"height":5}}));
    }
    if h >= 7 {
        expected.extend([
            json!({"kind":"State","data":{"tx":authorized[2].0,"state":"Checkpointed"}}),
            json!({"kind":"State","data":{"tx":authorized[0].0,"state":"Recovered"}}),
        ]);
    }
    if h >= 8 {
        expected.push(json!({"kind":"State","data":{"tx":authorized[3].0,"state":"Checkpointed"}}));
    }
    if h >= 9 {
        expected.extend([
            json!({"kind":"State","data":{"tx":authorized[4].0,"state":"Conflicted"}}),
            json!({"kind":"Invalidation","data":{"child":authorized[5].0,"height":9}}),
        ]);
    }
    let mut wanted = expected
        .into_iter()
        .map(|v| serde_json::to_vec(&v).unwrap())
        .collect::<Vec<_>>();
    let mut observed = rows(s, b"p/event/")
        .map(|(_, v)| serde_json::to_vec(&v["data"]).unwrap())
        .collect::<Vec<_>>();
    wanted.sort();
    observed.sort();
    need(wanted == observed, "T13_FULL_EVENT_PAYLOAD_MULTISET");
    for (_, note) in rows(s, b"p/index/note/") {
        let nf = value_id(&note["nullifier"]);
        let ids = rows(s, b"p/event/")
            .filter(|(_, e)| e["data"] == json!({"kind":"Note","data":{"nullifier":nf}}))
            .map(|(_, e)| e["sequence"].as_u64().unwrap())
            .collect::<Vec<_>>();
        need(
            ids.len()
                == if ordinary_finality::selected(p)
                    && l.height() >= 5
                    && note["origin"] == json!(authorized[0].0)
                {
                    2
                } else {
                    1
                }
                && row(s, b"p/index/note-event/", &nf) == &json!(ids.last().unwrap()),
            "T13_FULL_NOTE_EVENT_POINTER",
        );
    }
    for (tx, _, _, _) in authorized {
        let latest = rows(s, b"p/event/")
            .filter(|(_, e)| {
                let d = &e["data"];
                match d["kind"].as_str().unwrap() {
                    "Operation" | "State" => d["data"]["tx"] == json!(tx),
                    "Invalidation" => d["data"]["child"] == json!(tx),
                    _ => false,
                }
            })
            .map(|(_, e)| e["sequence"].as_u64().unwrap())
            .max()
            .unwrap();
        need(
            row(s, b"p/index/state/", tx)["latest_event"] == latest,
            "T13_FULL_LATEST_STATE_EVENT_POINTER",
        );
    }
    for (index, payment) in l.committed_payments().iter().enumerate() {
        let tx = *payment.payment().tx_id();
        let (height, position) = l.applied()[&tx];
        need(
            row(s, b"p/index/public-payment/", &tx)
                == &json!({"global_index":index,"height":height,"index":position,"first_position":payment.first_position()}),
            "T13_FULL_PRIVATE_PAYMENT_CURSOR_POSITION",
        );
    }
}

#[path = "runtime_t13_ordinary_finality_offline_tests.rs"]
mod ordinary_finality;

#[path = "runtime_t13_other_driver_offline_tests.rs"]
mod other_driver;
