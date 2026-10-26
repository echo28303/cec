//! Independent public recovery bytes with no wallet operation/child mapping.
//! The offline signer supplies authenticated checkpoints; discovery and work
//! selection are production Rust paths. Network jobs are inspected, never run.
use super::*;
use cec_store::DurableWriter;

pub(super) struct Other {
    tx: Id,
    id: Id,
    raw: Zeroizing<Vec<u8>>,
    pub(super) entry: Vec<u8>,
    pub(super) real: Vec<Id>,
}
pub(super) fn prepare(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    sk: &SpendingKey,
    sink: &str,
) -> Other {
    let (mut w, mut v) = p.wallet(g);
    let before = w.store.generation();
    let counters = w.store.metadata().unwrap().clone();
    need(
        v.height() == 3 && counters.operation_count == 0 && counters.intent_count == 0,
        "T13_OTHER_DRIVER_BEFORE_LOCAL_FINANCIAL_ADMISSION",
    );
    let request = PaymentRequest::from_address(sink, &v.context().network, 99).unwrap();
    let selected = w.select_payment(&mut v, [0xe7; 32], &request).unwrap();
    let real = selected.selected_real_inputs().to_vec();
    need(
        (1..=2).contains(&real.len()),
        "T13_OTHER_DRIVER_REAL_INPUT_BOUND",
    );
    let mut inputs = Vec::new();
    let mut value = 0u64;
    for nf in &real {
        let data = w.store.note_data(nf).unwrap().unwrap();
        let note = crate::wallet_v2::reconstruct(&data, fvk).unwrap();
        let position = data.position.unwrap();
        let path = v.witness(position).unwrap();
        need(
            data.value > 0
                && note.nullifier(fvk).to_bytes() == *nf
                && v.commitment(position).unwrap() == data.commitment
                && path
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    == v.root()
                && v.spend(nf).unwrap().is_none()
                && w.store.lock_data(nf).unwrap().is_none(),
            "T13_OTHER_DRIVER_ORIGINAL_UNRESERVED_OWNED_WITNESS",
        );
        value = value.checked_add(data.value).unwrap();
        inputs.push(SpendInput {
            spending_key: sk.clone(),
            note,
            path,
        });
    }
    let amount = value.checked_sub(g.ledger().payment_context().fee).unwrap();
    let receiver = PaymentRequest::from_address(sink, &v.context().network, amount).unwrap();
    let raw = Zeroizing::new(
        g.crypto()
            .build_recovery_payment(
                &g.ledger().payment_context(),
                &inputs,
                &[PaymentOutput::new(receiver.receiver, amount)],
                Option::<Anchor>::from(Anchor::from_bytes(v.root())).unwrap(),
            )
            .unwrap(),
    );
    let replay = full(p, g, 3);
    let verified = g
        .crypto()
        .verify_payment(
            &raw,
            &replay.ledger().payment_context(),
            replay.ledger().accepted_roots(),
        )
        .unwrap();
    need(
        verified.kind() == cec_crypto::PaymentKind::Recovery
            && real.iter().all(|nf| verified.nullifiers().contains(nf)),
        "T13_OTHER_DRIVER_GENUINE_PROOF_REAL_SCOPE",
    );
    let tx = *verified.tx_id();
    let (id, entry) = seal(g.ledger(), &raw);
    need(
        w.store.operation(&tx).unwrap().is_none()
            && w.store.generation() == before
            && w.store.metadata().unwrap().next_change == counters.next_change
            && w.store.metadata().unwrap().next_receiver == counters.next_receiver
            && w.store.metadata().unwrap().operation_count == 0
            && w.store.metadata().unwrap().intent_count == 0,
        "T13_OTHER_DRIVER_NO_LOCAL_ADMISSION_OR_COUNTER",
    );
    // This disposable fixture owner's separate external authorization constructs
    // and pins the public candidate before local financial intents exist. It is
    // not observation-only authority and never clones a writable wallet/keyring.
    // The external fixed sink consumes no local receiver counter or admission.
    write600(
        &p.evidence_directory.join("other-driver.private"),
        &serde_json::to_vec(&json!({"tx":tx,"seal":id,"payment":raw.as_slice()})).unwrap(),
    );
    Other {
        tx,
        id,
        raw,
        entry,
        real,
    }
}
fn expected(local: Id, other: &Other) -> Vec<Id> {
    let mut ids = vec![local, other.id];
    ids.sort();
    ids
}
pub(super) fn reader(p: &Plan, g: &ApplicationGenesis, local: Id, other: &Other) {
    let (mut w, mut v) = p.wallet(g);
    let before = w.store.generation();
    let mut cursor = None;
    let mut found = Vec::new();
    for _ in 0..3 {
        let page = w
            .recovery_control_work(&g.crypto(), &mut v, cursor, 1)
            .unwrap();
        need(page.work_ids.len() <= 1, "T13_OTHER_DRIVER_BOUNDED_PAGE");
        found.extend(page.work_ids);
        match page.next {
            Some(next) => {
                need(
                    cursor.is_none_or(|old| next > old),
                    "T13_OTHER_DRIVER_EXCLUSIVE_CURSOR",
                );
                cursor = Some(next);
            }
            None => break,
        }
    }
    need(
        found == expected(local, other) && w.store.generation() == before,
        "T13_OTHER_DRIVER_COMPLETE_RETAINED_DISCOVERY",
    );
    need(
        w.store.operation(&other.tx).unwrap().is_none()
            && v.seal(&other.id).unwrap().unwrap().payment == other.raw.as_slice(),
        "T13_OTHER_DRIVER_EXACT_PUBLIC_BYTES_NO_LOCAL_MAPPING",
    );
    need(
        w.recovery_control_work(&g.crypto(), &mut v, None, 0)
            .is_err()
            && w.recovery_control_work(&g.crypto(), &mut v, None, 17)
                .is_err(),
        "T13_OTHER_DRIVER_PAGE_BOUND_REFUSAL",
    );
    let stale = v.selection_hash();
    need(
        w.store.check_joint_selection(stale).is_ok(),
        "T13_OTHER_DRIVER_MATCHED_PRIVATE_GENERATION",
    );
}
fn reports(writers: &[DurableWriter], other: &Other) -> Vec<cec_store::RecoveryReportArtifact> {
    writers
        .iter()
        .take(3)
        .map(|w| w.recovery_report(other.id).unwrap())
        .collect()
}
pub(super) fn protected(
    p: &Plan,
    g: &ApplicationGenesis,
    writers: &[DurableWriter],
    other: &Other,
    parent: Id,
    child: Id,
    real: &[Id],
) {
    let replay = full(p, g, 4);
    let artifacts = reports(writers, other);
    need(
        artifacts
            .iter()
            .all(|a| a.report.candidates == vec![parent]),
        "T13_OTHER_DRIVER_HIDDEN_PUBLISH_DISCOVERY",
    );
    let rs = artifacts
        .iter()
        .map(|a| a.report.clone())
        .collect::<Vec<_>>();
    need(
        replay
            .ledger()
            .build_recovery_resolve(&g.crypto(), &other.id, rs.clone(), vec![])
            .is_err(),
        "T13_OTHER_DRIVER_OMITTED_HIDDEN_CONTEXT_REFUSED",
    );
    let mut foreign = rs.clone();
    foreign[0].seal_id = [0; 32];
    need(
        replay
            .ledger()
            .build_recovery_resolve(
                &g.crypto(),
                &other.id,
                foreign,
                artifacts[0].candidates.clone(),
            )
            .is_err(),
        "T13_OTHER_DRIVER_WRONG_SEAL_CONTEXT_REFUSED",
    );
    need(
        replay
            .ledger()
            .build_recovery_resolve(
                &g.crypto(),
                &[0; 32],
                rs.clone(),
                artifacts[0].candidates.clone(),
            )
            .is_err(),
        "T13_OTHER_DRIVER_MISSING_SEAL_REFUSED",
    );
    let resolve = replay
        .ledger()
        .build_recovery_resolve(&g.crypto(), &other.id, rs, artifacts[0].candidates.clone())
        .unwrap();
    need(
        resolve.selected == vec![parent]
            && resolve.disposition == cec_core::recovery_v2::Disposition::OrdinarySelected,
        "T13_OTHER_DRIVER_PROTECTS_HIDDEN_ORDINARY",
    );
    let mut public = replay.ledger().clone();
    let prepared = public
        .prepare(&g.crypto(), 5, &[resolve.encode_entry().unwrap()])
        .unwrap();
    public.activate(&prepared).unwrap();
    need(
        public.collected_fees() == 1
            && public.applied().contains_key(&parent)
            && !public.applied().contains_key(&child)
            && !public.applied().contains_key(&other.tx)
            && real
                .iter()
                .all(|nf| public.spends().get(nf) == Some(&parent)),
        "T13_OTHER_DRIVER_ACTUAL_PROTECTED_MONEY_AND_REAL_COVERAGE",
    );
}
pub(super) fn runtime_discovery(
    p: &Plan,
    _g: &ApplicationGenesis,
    height: u64,
    local: Id,
    other: &Other,
) {
    need(height == 5, "T13_OTHER_DRIVER_RUNTIME_MILESTONE");
    let mut backend = p.backend(Arc::new(p.genesis()));
    let mut tickets = Vec::new();
    let mut found = Vec::new();
    let limit = Instant::now() + Duration::from_secs(5);
    while found.len() < 2 {
        need(
            Instant::now() < limit,
            "T13_OTHER_DRIVER_RUNTIME_SELECTION_DEADLINE",
        );
        if let Some(work) = backend.select_work(Pool::Network).unwrap() {
            let WorkJob::Network { ticket, job } = work else {
                panic!("T13_OTHER_DRIVER_NETWORK_POOL")
            };
            match job {
                NativeNetworkJob::Resolve { seal, .. } => {
                    found.push(seal);
                    tickets
                        .push(json!({"seal":seal,"id":ticket.id,"generation":ticket.generation}));
                }
                NativeNetworkJob::Sync { .. } => {}
                _ => panic!("T13_OTHER_DRIVER_UNEXPECTED_MONETARY_DISPATCH"),
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    need(
        found == expected(local, other),
        "T13_OTHER_DRIVER_PRODUCTION_RUNTIME_WORK_SELECTION",
    );
    write600(
        &p.evidence_directory
            .join("other-driver-control-tickets.private"),
        &serde_json::to_vec(&tickets).unwrap(),
    );
    // No worker network function or fake successful Resolve result is invoked.
    // Dropping jobs retires process-local flights; public finality arrives only
    // through subsequent authenticated signed suffix replay.
}
pub(super) fn control_count(p: &Plan) -> usize {
    usize::from(
        p.evidence_directory
            .join("other-driver-control-tickets.private")
            .exists(),
    ) * 2
}
pub(super) fn validate_controls(p: &Plan, s: &Snapshot, height: u64) {
    if control_count(p) == 0 {
        return;
    }
    need(height >= 5, "T13_OTHER_DRIVER_CONTROL_PUBLIC_PREFIX");
    let other: serde_json::Value = serde_json::from_slice(&read600(
        &p.evidence_directory.join("other-driver.private"),
        65536,
    ))
    .unwrap();
    let tickets: Vec<serde_json::Value> = serde_json::from_slice(&read600(
        &p.evidence_directory
            .join("other-driver-control-tickets.private"),
        4096,
    ))
    .unwrap();
    let local_child = rows(s, b"p/op/")
        .find(|(_, r)| !r["original"].is_null())
        .unwrap()
        .1;
    let local_raw = blob(s, &local_child["bytes"]);
    let context = cec_core::wire::Context {
        network: value_id(&s.metadata["network"]),
        config: value_id(&s.metadata["binding"]["config"]),
        profile: value_id(&s.metadata["profile"]),
    };
    let local_id = cec_core::recovery_v2::Seal {
        context,
        payment: local_raw.to_vec(),
    }
    .id()
    .unwrap();
    let mut expected = vec![local_id, value_id(&other["seal"])];
    expected.sort();
    need(tickets.len() == 2, "T13_OTHER_DRIVER_CONTROL_TICKET_CENSUS");
    for (i, ticket) in tickets.iter().enumerate() {
        let mut hash = Sha256::new();
        hash.update(b"CEC-WALLET-RUNTIME-RESOLVE-v1\0");
        hash.update(p.wallet_id());
        hash.update(expected[i]);
        need(
            ticket == &json!({"seal":expected[i],"id":Id::from(hash.finalize()),"generation":i+3}),
            "T13_OTHER_DRIVER_INDEPENDENT_CONTROL_ASSOCIATION_AND_GENERATION",
        );
    }
    need(
        !s.rows
            .contains_key(&row_key(b"p/op/", &value_id(&other["tx"]))),
        "T13_OTHER_DRIVER_NEVER_GAINED_PRIVATE_OPERATION",
    );
}
pub(super) fn terminal(
    p: &Plan,
    g: &ApplicationGenesis,
    writers: &[DurableWriter],
    other: &Other,
) -> Vec<u8> {
    let replay = full(p, g, 5);
    let artifacts = reports(writers, other);
    let r = replay
        .ledger()
        .build_recovery_resolve(
            &g.crypto(),
            &other.id,
            artifacts.iter().map(|a| a.report.clone()).collect(),
            artifacts[0].candidates.clone(),
        )
        .unwrap();
    need(
        r.selected.is_empty()
            && r.disposition == cec_core::recovery_v2::Disposition::AlreadyConsumed,
        "T13_OTHER_DRIVER_COMPLETE_ORIGINAL_REAL_CONTROL_ONLY",
    );
    r.encode_entry().unwrap()
}
pub(super) fn complete(p: &Plan, g: &ApplicationGenesis, local: Id, other: &Other) {
    let replay = full(p, g, 6);
    for id in [local, other.id] {
        let seal = replay.ledger().recovery_seal(&id).unwrap();
        need(
            seal.resolve_applied()
                && seal.disposition() == Some(cec_core::recovery_v2::Disposition::AlreadyConsumed)
                && seal.selected().is_empty(),
            "T13_OTHER_DRIVER_BOTH_EXACT_TERMINAL_CONTROLS",
        );
    }
    let (mut w, mut v) = p.wallet(g);
    need(
        w.recovery_control_work(&g.crypto(), &mut v, None, 1)
            .unwrap()
            .work_ids
            .is_empty()
            && w.store.operation(&other.tx).unwrap().is_none(),
        "T13_OTHER_DRIVER_RETIRED_WITHOUT_PRIVATE_MAPPING",
    );
    drop(v);
    drop(w);
    write600(&p.evidence_directory.join("other-driver-result.json"),&serde_json::to_vec(&json!({
        "schema":"cec-llwr-t13-other-driver-component-v1","status":"PASS_COMPONENT_SEMANTICS",
        "production_runtime_resolve_selections":2,"network_jobs_executed":0,"native_initializations":0,
        "native_continuations":0,"independent_full_comparisons":9,"oracle_reopen_pairs":9,
        "terminal_suffix_raw_reopen_pairs":3,"terminal_suffix_actual_sigkills":3,
        "exact_public_controls":2,"local_private_operations":2,"comparison_review":"PENDING"
    })).unwrap());
}
#[test]
#[ignore = "fresh pinned authenticated offline independent other-driver fixture; zero validators/network execution"]
fn authenticated_offline_other_driver_hidden_delivery() {
    ordinary_finality::ordinary_case(false, true)
}

// The parent owns three sequential deaths on the original encrypted wallet.
// No private generation or keyring is cloned or rolled back between attempts.
const SUFFIX_CHILD: &str = "runtime_child_offline_tests::t13_survivor::other_driver::authenticated_offline_other_driver_suffix_process";
pub(super) fn crash_suffix(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    let before = snapshot(p, g, "other-suffix-source");
    for boundary in ["object", "manifest", "head"] {
        let mode = format!("other-suffix-{boundary}");
        let (child, pipe) = spawn_selected_child(p, &mode, None, SUFFIX_CHILD);
        reap(
            p,
            &mode,
            child,
            pipe,
            format!("LLWR_KILL_{}_DURABLE\n", boundary.to_ascii_uppercase()).as_bytes(),
        );
        let after = snapshot(p, g, &format!("{mode}-selected"));
        let reopened = snapshot(p, g, &format!("{mode}-raw-reopen"));
        need(
            private_equal(&after, &reopened),
            "T13_OTHER_SUFFIX_RAW_INTACT_REOPEN",
        );
        for (key, value) in before
            .rows
            .iter()
            .filter(|(k, _)| !k.starts_with(b"p/index/"))
        {
            need(
                after.rows.get(key) == Some(value),
                "T13_OTHER_SUFFIX_IMMUTABLE_AUTHORITY_INTACT",
            );
        }
        if boundary != "head" {
            need(
                private_equal(&before, &after),
                "T13_OTHER_SUFFIX_PRE_HEAD_NO_TERMINAL_AUTHORITY",
            );
            transition(p, g, fvk, &format!("{mode}-oracle"), 4, authorized);
        } else {
            need(
                after.selected != before.selected && after.metadata["private_floor"]["height"] == 5,
                "T13_OTHER_SUFFIX_HEAD_SELECTS_AUTHENTICATED_TERMINAL_PREFIX",
            );
            let (mut w, mut v) = p.wallet(g);
            need(
                w.store.state_data(&authorized[0].0).unwrap().unwrap().state
                    == CurrentState::Checkpointed
                    && w.store.state_data(&authorized[1].0).unwrap().unwrap().state
                        == CurrentState::Conflicted
                    && w.store
                        .child_invalidation(&authorized[1].0)
                        .unwrap()
                        .is_some()
                    && authorized[0].2.iter().all(|nf| {
                        v.spend(nf).unwrap() == Some(authorized[0].0)
                            && w.store.lock_data(nf).unwrap().is_none()
                    }),
                "T13_OTHER_SUFFIX_HEAD_ATOMIC_ORIGINAL_REAL_CHILD_INVALIDATION",
            );
            drop(v);
            drop(w);
            settle_runtime(p, g);
            transition(p, g, fvk, &format!("{mode}-oracle"), 5, authorized);
        }
    }
    write600(&p.evidence_directory.join("other-suffix-crash-result.json"),&serde_json::to_vec(&json!({
        "status":"PASS_COMPONENT_PRIVATE_TERMINAL_SUFFIX_SIGKILL","boundaries":["Object","Manifest","Head"],
        "actual_sigkills":3,"intact_raw_reopen_pairs":3,"independent_full_comparisons":3,
        "oracle_reopen_pairs":3,"native_initializations":0,"native_continuations":0
    })).unwrap());
}
#[test]
#[ignore = "parent-only authenticated offline private terminal suffix SIGKILL process"]
fn authenticated_offline_other_driver_suffix_process() {
    let p = Plan::load();
    let mode = std::env::var(MODE_ENV).unwrap();
    need(
        [
            "other-suffix-object",
            "other-suffix-manifest",
            "other-suffix-head",
        ]
        .contains(&mode.as_str()),
        "T13_OTHER_SUFFIX_PARENT_MODE_REQUIRED",
    );
    let fd: i32 = std::env::var(RECEIPT_ENV).unwrap().parse().unwrap();
    need(fd >= 3, "T13_OTHER_SUFFIX_PARENT_FD");
    let pipe = unsafe { File::from_raw_fd(fd) };
    let metadata = pipe.metadata().unwrap();
    need(
        metadata.mode() & libc::S_IFMT == libc::S_IFIFO
            && metadata.uid() == unsafe { libc::geteuid() },
        "T13_OTHER_SUFFIX_OWNED_PARENT_PIPE",
    );
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "T13_OTHER_SUFFIX_PIPE_CLOEXEC",
    );
    IndexedStore::set_crash_receipt(pipe);
    let g = p.genesis();
    let (mut w, v) = p.wallet(&g);
    need(
        v.height() == 4,
        "T13_OTHER_SUFFIX_ORIGINAL_HEIGHT4_REQUIRED",
    );
    drop(v);
    let point = if mode.ends_with("object") {
        Failpoint::KillObjectDurable
    } else if mode.ends_with("manifest") {
        Failpoint::KillManifestDurable
    } else {
        Failpoint::KillHeadDurable
    };
    let completed = w
        .begin_runtime_suffix(&g, &p.public_directory)
        .unwrap()
        .replay_with_cancel(
            &g,
            &p.public_directory,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &p.history_cache,
            5,
            Arc::new(AtomicBool::new(false)),
            deadline(),
        )
        .unwrap();
    let mut scan = w.begin_runtime_scan(completed).unwrap();
    if mode.ends_with("object") {
        w.fail_once(point);
    }
    let mut turns = 0;
    while !w.scan_runtime_chunk(&g.crypto(), &mut scan, 1).unwrap() {
        turns += 1;
        need(turns <= 64, "T13_OTHER_SUFFIX_BOUNDED_PRIVATE_SCAN");
    }
    if !mode.ends_with("object") {
        w.fail_once(point);
    }
    let _ = w.commit_runtime_replay(scan, &g, &p.public_directory);
    panic!("T13_OTHER_SUFFIX_EXPECTED_SIGKILL_NOT_REACHED");
}
