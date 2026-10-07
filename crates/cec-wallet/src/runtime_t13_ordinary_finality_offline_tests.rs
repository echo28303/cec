//! Reachable ordinary finality over retained recovery work, using fresh durable
//! fixture-only writers. Transport is withheld DATA; no validator is started.
use super::*;
use cec_store::{DurableWriter, VoteOutcome, WriterConfig};

pub(super) fn selected(p: &Plan) -> bool {
    p.evidence_directory
        .join("ordinary-selected.private")
        .exists()
}
pub(super) fn known(p: &Plan) -> bool {
    p.evidence_directory.join("ordinary-known.private").exists()
}

pub(super) fn add_receipt_notes(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    l: &Ledger,
    expected: &mut BTreeMap<Id, crate::OwnedNote>,
) {
    if !known(p) {
        return;
    }
    let raw = Zeroizing::new(read600(
        &p.evidence_directory.join("ordinary-receipt.private"),
        65536,
    ));
    let receipt = Receipt::decode(
        &raw,
        &l.context(),
        l.descriptor().roster(),
        cec_crypto::PAYMENT_BYTES,
    )
    .unwrap();
    let payment = g
        .crypto()
        .verify_payment(receipt.payment, &l.payment_context(), l.accepted_roots())
        .unwrap();
    if !l.applied().contains_key(payment.tx_id()) {
        checked(
            crate::collect_payment(expected, fvk, &payment, None),
            "T13_INDEPENDENT_UNCHECKPOINTED_RECEIPT_NOTES",
        );
    }
}
pub(super) fn retained_note(p: &Plan, data: &serde_json::Value, parent: &Id) -> serde_json::Value {
    let mut expected = data.clone();
    if selected(p) && known(p) && data["origin"] == json!(parent) {
        expected["position"] = json!(null);
    }
    expected
}

pub(super) fn validate_receipts(
    p: &Plan,
    g: &ApplicationGenesis,
    s: &Snapshot,
    l: &Ledger,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
) {
    if !known(p) {
        return;
    }
    let tx = authorized[0].0;
    let raw = Zeroizing::new(read600(
        &p.evidence_directory.join("ordinary-receipt.private"),
        65536,
    ));
    let receipt = checked(
        Receipt::decode(
            &raw,
            &l.context(),
            l.descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
        ),
        "T13_ORDINARY_REFERENCE_RECEIPT",
    );
    need(
        !receipt.is_recovery() && receipt.payment == authorized[0].3.as_slice(),
        "T13_ORDINARY_REFERENCE_EXACT_PAYMENT",
    );
    let payment = checked(
        g.crypto()
            .verify_payment(receipt.payment, &l.payment_context(), l.accepted_roots()),
        "T13_ORDINARY_REFERENCE_PROOF",
    );
    // Independently expected receipt state includes the positive owned change;
    // its position remains absent until authenticated ordinary inclusion.
    let cached = row(s, b"p/receipt/", &tx);
    need(
        cached["tx"] == json!(tx)
            && cached["sequence"] == 1
            && cached["candidate_scope"] == json!(payment.nullifiers())
            && blob(s, &cached["bytes"]).as_slice() == raw.as_slice(),
        "T13_ORDINARY_COMPLETE_RECEIPT_RECORD",
    );
    need(
        s.rows
            .get(&[b"p/receipt-seq/".to_vec(), 1u64.to_be_bytes().to_vec()].concat())
            == Some(&json!(tx)),
        "T13_ORDINARY_RECEIPT_SEQUENCE",
    );
    for nf in payment.nullifiers() {
        need(
            row(s, b"p/index/receipt-final/", nf) == &json!(tx)
                && s.rows
                    .get(&[row_key(b"p/receipt-scope/", nf), tx.to_vec()].concat())
                    == Some(&json!(tx)),
            "T13_ORDINARY_COMPLETE_RECEIPT_SCOPE",
        );
    }
}
fn writers(p: &Plan, g: &ApplicationGenesis) -> Vec<DurableWriter> {
    (0..4)
        .map(|i| {
            checked(
                DurableWriter::open(
                    WriterConfig {
                        database: p.fixture_directory.join(format!("ordinary-writer-{i}")),
                        identity: p.fixture_directory.join(format!("ordinary-identity-{i}")),
                    },
                    g.ledger().clone(),
                    cec_crypto::ProfileArtifacts::embedded(),
                ),
                "T13_FRESH_FIXTURE_WRITER_REOPEN",
            )
        })
        .collect()
}
fn commit_writers(writers: &[DurableWriter], height: u64, entries: &[Vec<u8>]) {
    for w in writers {
        let r = checked(
            w.prepare_checkpoint(height, entries, [height as u8; 32]),
            "T13_DURABLE_FIXTURE_CHECKPOINT_STAGE",
        );
        checked(
            w.commit_checkpoint(height, r.input_hash),
            "T13_DURABLE_FIXTURE_CHECKPOINT_COMMIT",
        );
    }
}
fn receipt(raw: &[u8], rc: &Certificate, pc: &Certificate) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(checked(
        Receipt::encode(raw, rc, pc),
        "T13_ORDINARY_ASSEMBLY_FROM_EARLIER_VOTES",
    ))
}
fn deliver(p: &Plan, g: &ApplicationGenesis, tx: Id, raw: &[u8]) {
    let (mut w, mut v) = p.wallet(g);
    let prefix = (v.height(), v.state_hash(), v.root(), v.tree_size());
    let count = w.store.metadata().unwrap().receipt_count;
    let stale = v.selection_hash();
    checked(
        w.learn_receipt(&g.crypto(), &mut v, tx, raw),
        "T13_AUTHENTIC_LATE_RECEIPT_PERSISTENCE",
    );
    if count == 0 {
        need(
            w.store.check_joint_selection(stale).is_err(),
            "T13_ACTUAL_PRE_RECEIPT_GENERATION_REFUSED",
        );
    }
    checked(
        w.refresh_view(&mut v),
        "T13_RECEIPT_COHERENT_PRIVATE_SELECTION_REFRESH",
    );
    let generation = w.store.generation();
    checked(
        w.learn_receipt(&g.crypto(), &mut v, tx, raw),
        "T13_EXACT_RECEIPT_REPEAT",
    );
    need(
        w.store.generation() == generation
            && w.store.metadata().unwrap().receipt_count == count.max(1),
        "T13_ORDINARY_RECEIPT_IDEMPOTENCE",
    );
    need(
        prefix == (v.height(), v.state_hash(), v.root(), v.tree_size()),
        "T13_RECEIPT_DOES_NOT_INSTALL_CHECKPOINT",
    );
    if v.height() < 5 {
        need(
            v.applied(&tx).unwrap().is_none(),
            "T13_FINALITY_IS_NOT_CHECKPOINT_INCLUSION",
        );
        let out = checked(
            w.received_spendability(&mut v, &g.crypto(), tx),
            "T13_RECEIPT_SPENDABILITY_QUERY",
        );
        need(
            !out.included && out.owned_output_count == 0 && out.witness_verified_output_count == 0,
            "T13_RECEIPT_NOT_CHECKPOINT_SPENDABLE",
        );
    }
    checked(w.store.audit(), "T13_RECEIPT_DURABLE_POLICY_AUDIT");
    drop(v);
    drop(w);
    if !known(p) {
        write600(
            &p.evidence_directory.join("ordinary-known.private"),
            b"authenticated receipt delivered",
        );
    }
}
fn control_lookup(p: &Plan, g: &ApplicationGenesis, seal: Id) {
    let (mut w, mut v) = p.wallet(g);
    let mut next = None;
    let mut found = Vec::new();
    loop {
        let page = checked(
            w.recovery_control_work(&g.crypto(), &mut v, next, 1),
            "T13_RETAINED_CONTEXT_CONTROL_READER",
        );
        found.extend(page.work_ids);
        match page.next {
            Some(cursor) => next = Some(cursor),
            None => break,
        }
    }
    need(
        found == vec![seal],
        "T13_INVALIDATED_CHILD_STILL_RELEVANT_SEAL_DISCOVERY",
    );
}
pub(super) fn ordinary_case(assembly_late: bool, other_driver: bool) {
    let p = Plan::load();
    need(p.expected_sender_atomic == 100, "T13_ORDINARY_PLAN");
    new_dir(&p.evidence_directory);
    write600(
        &p.evidence_directory.join("ordinary-selected.private"),
        if assembly_late {
            b"late assembly"
        } else {
            b"hidden completed delivery"
        },
    );
    let g = p.genesis();
    let (fvk, sk, address) = {
        let mut w = checked(
            Wallet::open(&p.sender_wallet(), &p.sender_keyring()),
            "T13_ORDINARY_ORIGINAL_OWNER",
        );
        (
            w.viewing_key().unwrap(),
            SpendingKey::from_zip32_seed(&w.disk.seed, 1, zip32::AccountId::ZERO).unwrap(),
            w.receiver().unwrap(),
        )
    };
    write600(
        &p.evidence_directory.join("t13-self-address.private"),
        address.as_bytes(),
    );
    let sink = String::from_utf8(read600(
        &p.fixture_directory.join("t13-sink-address.private"),
        1024,
    ))
    .unwrap();
    migrate_batch_one(&p, &g);
    let _ = snapshot(&p, &g, "private-initial-authority");
    let other = other_driver.then(|| super::other_driver::prepare(&p, &g, &fvk, &sk, &sink));
    let (parent, bytes) = publish(&p, &g, [0xc1; 32], None, &sink, 98);
    let writers = writers(&p, &g);
    let l = full(&p, &g, 3);
    let votes = writers
        .iter()
        .take(3)
        .map(
            |w| match checked(w.reserve(&bytes), "T13_DURABLE_PRE_FENCE_RESERVE") {
                VoteOutcome::Vote(v) => v.vote,
                _ => panic!("T13_PRE_FENCE_RESERVE_REQUIRED"),
            },
        )
        .collect::<Vec<_>>();
    let rc = checked(
        Certificate::collect(
            &l.ledger().context(),
            l.ledger().descriptor().roster(),
            Phase::Reserve,
            parent,
            &votes,
        ),
        "T13_DURABLE_RESERVE_QUORUM",
    );
    let votes = writers
        .iter()
        .take(3)
        .map(|w| {
            match checked(
                w.publish(&bytes, &rc.encode().unwrap()),
                "T13_DURABLE_PRE_FENCE_PUBLISH",
            ) {
                VoteOutcome::Vote(v) => v.vote,
                _ => panic!("T13_PRE_FENCE_PUBLISH_REQUIRED"),
            }
        })
        .collect::<Vec<_>>();
    let collect_pc = || {
        checked(
            Certificate::collect(
                &l.ledger().context(),
                l.ledger().descriptor().roster(),
                Phase::Publish,
                parent,
                &votes,
            ),
            "T13_DURABLE_PUBLISH_QUORUM",
        )
    };
    // Both branches retain legitimately produced durable votes. Only delivery
    // has a completed PC and receipt before the committed fence.
    let early_pc = if assembly_late {
        None
    } else {
        Some(collect_pc())
    };
    let early = early_pc.as_ref().map(|pc| receipt(&bytes, &rc, pc));
    let real = {
        let (mut w, _) = p.wallet(&g);
        w.store
            .operation(&parent)
            .unwrap()
            .unwrap()
            .owned_real_inputs
    };
    let (child, child_bytes) = publish(&p, &g, [0xc2; 32], Some(parent), "", 0);
    let child_real = {
        let (mut w, _) = p.wallet(&g);
        w.store
            .operation(&child)
            .unwrap()
            .unwrap()
            .owned_real_inputs
    };
    let authorized = vec![
        (parent, None, real.clone(), bytes),
        (child, Some(parent), child_real, child_bytes),
    ];
    transition(&p, &g, &fvk, "ordinary-before-knowledge", 3, &authorized);
    if let Some(other) = &other {
        need(
            other.real == real,
            "T13_OTHER_DRIVER_SAME_ORIGINAL_REAL_AUTHORITY",
        );
    }
    let (id, entry) = seal(l.ledger(), &authorized[1].3);
    let mut entries = vec![entry];
    if let Some(other) = &other {
        entries.push(other.entry.clone());
    }
    entries.sort_by_key(|entry| l.ledger().entry_id(entry).unwrap());
    signed_suffix(&p, &g, 4, entries.clone());
    commit_writers(&writers, 4, &entries);
    for w in writers.iter().take(3) {
        need(
            !matches!(w.reserve(&authorized[0].3), Ok(VoteOutcome::Vote(_)))
                && !matches!(
                    w.publish(&authorized[0].3, &rc.encode().unwrap()),
                    Ok(VoteOutcome::Vote(_))
                ),
            "T13_NO_POST_FENCE_NEW_OR_REPLAYED_VOTE",
        );
    }
    if let Some(other) = &other {
        super::other_driver::reader(&p, &g, id, other);
    } else {
        control_lookup(&p, &g, id);
    }
    transition(&p, &g, &fvk, "ordinary-sealed-hidden", 4, &authorized);
    let h4 = full(&p, &g, 4);
    let artifacts = writers
        .iter()
        .take(3)
        .map(|w| {
            checked(
                w.recovery_report(id),
                "T13_COMPLETE_DURABLE_REPORT_DISCOVERY",
            )
        })
        .collect::<Vec<_>>();
    need(
        artifacts.iter().all(|a| {
            a.report.candidates == vec![parent]
                && a.candidates.len() == 1
                && a.candidates[0].payment == authorized[0].3.as_slice()
        }),
        "T13_HIDDEN_PUBLISH_INTENTS_NOT_OMITTED",
    );
    let reports = artifacts
        .iter()
        .map(|a| a.report.clone())
        .collect::<Vec<_>>();
    let candidates = artifacts[0].candidates.clone();
    if let Some(other) = &other {
        super::other_driver::protected(&p, &g, &writers, other, parent, child, &real);
    }
    need(
        h4.ledger()
            .build_recovery_resolve(&g.crypto(), &id, reports.clone(), vec![])
            .is_err(),
        "T13_OMITTED_ORDINARY_CANDIDATE_TABLE_REFUSED",
    );
    let mut invalid_reports = reports.clone();
    invalid_reports[0].signature[0] ^= 1;
    need(
        h4.ledger()
            .build_recovery_resolve(&g.crypto(), &id, invalid_reports, candidates.clone())
            .is_err(),
        "T13_MALFORMED_REPORT_CERTIFICATE_REFUSED",
    );
    let mut foreign_reports = reports.clone();
    foreign_reports[0].context.network[0] ^= 1;
    need(
        h4.ledger()
            .build_recovery_resolve(&g.crypto(), &id, foreign_reports, candidates.clone())
            .is_err(),
        "T13_FOREIGN_REPORT_CONTEXT_REFUSED",
    );
    need(
        h4.ledger()
            .build_recovery_resolve(&g.crypto(), &id, reports[..2].to_vec(), candidates.clone())
            .is_err(),
        "T13_INCOMPLETE_REPORT_QUORUM_REFUSED",
    );
    let protected = checked(
        h4.ledger()
            .build_recovery_resolve(&g.crypto(), &id, reports.clone(), candidates.clone()),
        "T13_PROTECTED_ORDINARY_RESOLVE",
    );
    need(
        protected.selected == vec![parent]
            && protected.disposition == cec_core::recovery_v2::Disposition::OrdinarySelected,
        "T13_REPORTS_PRESERVE_ACTUAL_ORDINARY_WINNER",
    );
    // A second independent public-only evaluation checks the actual monetary
    // transition selected by the hidden-intent reports. This mutable Ledger is
    // public DATA, never a second wallet/keyring writer or replay capability.
    let mut protected_public = h4.ledger().clone();
    let protected_entry = checked(
        protected.encode_entry(),
        "T13_PROTECTED_RESOLVE_CANONICAL_ENTRY",
    );
    let prepared = checked(
        protected_public.prepare(&g.crypto(), 5, &[protected_entry]),
        "T13_PROTECTED_RESOLVE_MONETARY_VERIFICATION",
    );
    checked(
        protected_public.activate(&prepared),
        "T13_PROTECTED_RESOLVE_PUBLIC_MONETARY_FOLD",
    );
    need(
        protected_public.applied().contains_key(&parent)
            && !protected_public.applied().contains_key(&child)
            && protected_public.burned() == 1
            && protected_public.ordinary_outcome_count() == 1
            && protected_public.committed_payments().len() == 1
            && real
                .iter()
                .all(|nf| protected_public.spends().get(nf) == Some(&parent)),
        "T13_HIDDEN_REPORTS_COMPLETE_ACTUAL_ORDINARY_PAYMENT",
    );
    let pc = early_pc.unwrap_or_else(collect_pc);
    let late = early.unwrap_or_else(|| receipt(&authorized[0].3, &rc, &pc));
    write600(
        &p.evidence_directory.join("ordinary-receipt.private"),
        &late,
    );
    {
        deliver(&p, &g, parent, &late);
        transition(
            &p,
            &g,
            &fvk,
            "ordinary-late-receipt-persisted",
            4,
            &authorized,
        );
        let (mut w, mut v) = p.wallet(&g);
        let before = w.store.generation();
        need(
            w.select_recovery(&g.crypto(), &mut v, [0xd5; 32], parent)
                .is_err()
                && w.store.generation() == before,
            "T13_KNOWN_RECEIPT_RETAINED_CHILD_REFUSES_NEW_RECOVERY",
        );
        for nf in &real {
            need(
                w.store.receipt_for_input(nf).unwrap() == Some(parent),
                "T13_NEW_ORDINARY_KNOWLEDGE_IS_SELECTED_GUARD_AUTHORITY",
            );
            need(
                w.store.lock_data(nf).unwrap().is_some(),
                "T13_LATE_RECEIPT_NEVER_UNLOCKS_ORIGINAL_INPUTS",
            );
        }
        // Raw ordinary retry is already forbidden by retained recovery selection.
        need(
            w.selected_outbox(&g.crypto(), &mut v, [0xc1; 32]).is_err(),
            "T13_SELECTED_RECOVERY_FORBIDS_RAW_ORDINARY_RETRY",
        );
    }
    // Independently final ordinary bytes can checkpoint before the first Resolve.
    // The unresolved invalidated Seal must still be discovered from retained
    // private context, even after active child/lock indexes have retired.
    let mut ordinary_entry = Vec::new();
    checked(
        put_bytes(&mut ordinary_entry, &late),
        "T13_ORDINARY_CHECKPOINT_ENTRY",
    );
    if other.is_some() {
        signed_suffix_common(
            &p,
            &g,
            5,
            vec![ordinary_entry.clone()],
            Some((&fvk, &authorized)),
        );
    } else {
        signed_suffix(&p, &g, 5, vec![ordinary_entry.clone()]);
    }
    commit_writers(&writers, 5, &[ordinary_entry]);
    transition(
        &p,
        &g,
        &fvk,
        "ordinary-checkpoint-before-late-repeat",
        5,
        &authorized,
    );
    if let Some(other) = &other {
        super::other_driver::reader(&p, &g, id, other);
    } else {
        control_lookup(&p, &g, id);
    }
    if let Some(other) = &other {
        super::other_driver::runtime_discovery(&p, &g, 5, id, other);
    }
    deliver(&p, &g, parent, &late);
    transition(
        &p,
        &g,
        &fvk,
        "ordinary-checkpoint-receipt-known",
        5,
        &authorized,
    );
    let h5 = full(&p, &g, 5);
    let terminal = checked(
        h5.ledger()
            .build_recovery_resolve(&g.crypto(), &id, reports, candidates),
        "T13_INVALIDATED_SEAL_TERMINAL_RESOLVE",
    );
    need(
        terminal.selected.is_empty()
            && terminal.disposition == cec_core::recovery_v2::Disposition::AlreadyConsumed,
        "T13_CONTROL_ONLY_NOT_REFUND_OR_RECOVERY",
    );
    let terminal_entry = checked(terminal.encode_entry(), "T13_CONTROL_ONLY_ENTRY");
    let mut entries = vec![terminal_entry];
    if let Some(other) = &other {
        entries.push(super::other_driver::terminal(&p, &g, &writers, other));
    }
    entries.sort_by_key(|entry| h5.ledger().entry_id(entry).unwrap());
    signed_suffix(&p, &g, 6, entries.clone());
    commit_writers(&writers, 6, &entries);
    deliver(&p, &g, parent, &late);
    transition(
        &p,
        &g,
        &fvk,
        "ordinary-control-only-terminal",
        6,
        &authorized,
    );
    let final_replay = full(&p, &g, 6);
    need(
        final_replay.ledger().burned() == 1
            && final_replay.ledger().ordinary_outcome_count() == 1
            && final_replay.ledger().committed_payments().len() == 1,
        "T13_ONE_ACTUAL_ORDINARY_FEE",
    );
    let seal = final_replay.ledger().recovery_seal(&id).unwrap();
    need(
        seal.payment() == authorized[1].3.as_slice()
            && seal.resolve_applied()
            && seal.disposition() == Some(cec_core::recovery_v2::Disposition::AlreadyConsumed),
        "T13_EXACT_CHILD_SEAL_RETAINED",
    );
    {
        let (mut w, mut v) = p.wallet(&g);
        need(
            w.store.state_data(&parent).unwrap().unwrap().state == CurrentState::Checkpointed
                && w.store.state_data(&child).unwrap().unwrap().state == CurrentState::Conflicted
                && w.store.child_invalidation(&child).unwrap().is_some(),
            "T13_ORDINARY_NOT_RECOVERED_CHILD_RETAINED",
        );
        need(
            real.iter().all(|nf| {
                v.spend(nf).unwrap() == Some(parent) && w.store.lock_data(nf).unwrap().is_none()
            }),
            "T13_ORIGINAL_REAL_COVERAGE_TERMINAL",
        );
        need(
            w.runtime_original_retired(&g.crypto(), &mut v, parent)
                .unwrap()
                && w.store.metadata().unwrap().active_ordinary == 0
                && w.store.metadata().unwrap().active_recovery == 0,
            "T13_EXHAUSTED_ORIGINAL_REAL_TERMINAL",
        );
        need(
            w.recovery_control_work(&g.crypto(), &mut v, None, 1)
                .unwrap()
                .work_ids
                .is_empty(),
            "T13_RESOLVED_CONTROL_RETIRED_WITHOUT_HISTORY_LOSS",
        );
        let spendable = checked(
            w.received_spendability(&mut v, &g.crypto(), parent),
            "T13_ORDINARY_CHANGE_CHECKPOINT_SPENDABILITY",
        );
        need(
            spendable.included
                && spendable.owned_output_count == 1
                && spendable.witness_verified_output_count == 1,
            "T13_POSITIVE_OWNED_CHANGE_HAS_AUTHENTIC_WITNESS",
        );
        let before = w.store.generation();
        for bad in [&late[..late.len() - 1], &late[..20]] {
            need(
                w.learn_receipt(&g.crypto(), &mut v, parent, bad).is_err(),
                "T13_MALFORMED_INCOMPLETE_RECEIPT_REFUSED",
            );
        }
        need(
            w.learn_receipt(&g.crypto(), &mut v, [0; 32], &late)
                .is_err()
                && w.store.generation() == before,
            "T13_FOREIGN_RECEIPT_ID_NO_AUTHORITY",
        );
        let mut foreign = v.context();
        foreign.network[0] ^= 1;
        need(
            Receipt::decode(
                &late,
                &foreign,
                v.network_descriptor().roster(),
                cec_crypto::PAYMENT_BYTES,
            )
            .is_err(),
            "T13_WRONG_RECEIPT_NETWORK",
        );
        foreign = v.context();
        foreign.profile[0] ^= 1;
        need(
            Receipt::decode(
                &late,
                &foreign,
                v.network_descriptor().roster(),
                cec_crypto::PAYMENT_BYTES,
            )
            .is_err(),
            "T13_WRONG_RECEIPT_PROFILE",
        );
    }
    // Correct framing with too few otherwise genuine earlier signatures is a
    // separate negative from transport truncation.
    let mut incomplete = rc.encode().unwrap();
    need(
        incomplete.len() == 42 + 3 * 64,
        "T13_N4_CERTIFICATE_FIXTURE_SHAPE",
    );
    incomplete[37] = 3;
    incomplete[38..42].copy_from_slice(&2u32.to_le_bytes());
    incomplete.truncate(42 + 2 * 64);
    let mut incomplete_receipt = Vec::new();
    put_bytes(&mut incomplete_receipt, &authorized[0].3).unwrap();
    put_bytes(&mut incomplete_receipt, &incomplete).unwrap();
    put_bytes(&mut incomplete_receipt, &pc.encode().unwrap()).unwrap();
    {
        let (mut w, mut v) = p.wallet(&g);
        let before = w.store.generation();
        need(
            w.learn_receipt(&g.crypto(), &mut v, parent, &incomplete_receipt)
                .is_err()
                && w.store.generation() == before,
            "T13_INCOMPLETE_ORDINARY_RC_NO_AUTHORITY",
        );
    }
    let correct = snapshot(&p, &g, "ordinary-omission-reference");
    for prefix in [
        b"p/receipt/".as_slice(),
        b"p/index/receipt-final/",
        b"p/op/",
    ] {
        let mut wrong = correct.clone();
        let key = rows(&wrong, prefix).next().unwrap().0.clone();
        wrong.rows.remove(&key);
        need(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                validate_full(&p, &g, &fvk, &wrong, 6, &authorized)
            }))
            .is_err(),
            "T13_RELEVANT_RECEIPT_OMISSION_DETECTED",
        );
    }
    let mut wrong = correct.clone();
    wrong.metadata["private_floor"]["height"] = json!(5);
    need(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            validate_full(&p, &g, &fvk, &wrong, 6, &authorized)
        }))
        .is_err(),
        "T13_MIXED_PRIVATE_GENERATION_DETECTED",
    );
    if let Some(other) = &other {
        super::other_driver::complete(&p, &g, id, other);
    }
    missing_authority_negative(&p, &g);
    contradiction_negative(&p, &g, &fvk, &sk, &sink, &authorized, !assembly_late);
    write600(&p.evidence_directory.join("t13-ordinary-result.json"),&serde_json::to_vec(&json!({"schema":"cec-llwr-t13-ordinary-component-result-v1","status":"PASS_COMPONENT_SEMANTICS","mode":if assembly_late {"late_receipt_assembly_from_pre_fence_durable_votes"}else{"hidden_completed_receipt_late_delivery"},"independent_full_comparisons":6,"intact_reopen_pairs":6,"signed_suffixes":[4,5,6],"genuine_durable_writers":4,"native_initializations":0,"native_continuations":0,"live_delivery":"NOT_RUN","native_T13":"NOT_RUN","comparison_review":"PENDING","labeled_impossible_double_finality_negative":"guarded_and_retained","contradiction_intact_reopen_pairs":1,"actual_receipt_sigkill_boundaries":if assembly_late {0}else{3}})).unwrap());
}
#[test]
#[ignore = "fresh pinned authenticated offline ordinary hidden-delivery fixture; durable fixture votes; no validators"]
fn authenticated_offline_hidden_completed_receipt_delivery() {
    ordinary_case(false, false)
}
#[test]
#[ignore = "fresh pinned authenticated offline late-assembly fixture; only earlier durable votes; no validators"]
fn authenticated_offline_late_receipt_assembly() {
    ordinary_case(true, false)
}

/// Deliberately impossible double-finality evidence. Reading these disposable
/// fixture keys is a test-only malicious oracle: the intact DurableWriters could
/// never issue these conflicting post-fence votes. It is NOT a reachable outcome.
fn contradiction_negative(
    p: &Plan,
    g: &ApplicationGenesis,
    fvk: &FullViewingKey,
    sk: &SpendingKey,
    sink: &str,
    authorized: &[(Id, Option<Id>, Vec<Id>, Zeroizing<Vec<u8>>)],
    crash_boundaries: bool,
) {
    let replay = full(p, g, 6);
    let raw = contender(p, g, fvk, sk, authorized[0].2[0], sink);
    let tx = cec_crypto::transaction_id(&raw);
    let malicious_keys = (0..4)
        .map(|i| {
            let seed = Zeroizing::new(read600(
                &p.fixture_directory
                    .join(format!("ordinary-identity-{i}/cec-signing-key.bin")),
                32,
            ));
            SigningKey::from_bytes(&seed.as_slice().try_into().unwrap())
        })
        .collect::<Vec<_>>();
    let counterfeit = receipt(
        &raw,
        &certificate(replay.ledger(), &malicious_keys, &raw, Phase::Reserve),
        &certificate(replay.ledger(), &malicious_keys, &raw, Phase::Publish),
    );
    drop(malicious_keys);
    write600(
        &p.evidence_directory
            .join("impossible-double-finality-receipt.private"),
        &counterfeit,
    );
    let before = snapshot(p, g, "impossible-double-finality-before");
    if crash_boundaries {
        contradiction_crashes(p, g, tx, &counterfeit);
    }
    {
        let (mut w, mut v) = p.wallet(g);
        let prefix = (v.height(), v.state_hash(), v.root(), v.tree_size());
        need(
            matches!(
                w.learn_receipt(&g.crypto(), &mut v, tx, &counterfeit),
                Err(crate::WalletError::RecoveryGuarded)
            ),
            "T13_IMPOSSIBLE_DOUBLE_FINALITY_DURABLE_CONTRADICTION_GUARD",
        );
        checked(
            w.refresh_view(&mut v),
            "T13_CONTRADICTION_COHERENT_SELECTION_REFRESH",
        );
        let generation = w.store.generation();
        need(
            matches!(
                w.learn_receipt(&g.crypto(), &mut v, tx, &counterfeit),
                Err(crate::WalletError::RecoveryGuarded)
            ) && w.store.generation() == generation,
            "T13_CONTRADICTORY_RECEIPT_REPEAT_RETAINED",
        );
        need(
            prefix == (v.height(), v.state_hash(), v.root(), v.tree_size())
                && w.store.metadata().unwrap().contradiction_guard
                && w.store.metadata().unwrap().contradiction == Some(tx),
            "T13_CONTRADICTION_NEVER_OVERRIDES_CHAIN",
        );
        need(
            w.store.state_data(&authorized[0].0).unwrap().unwrap().state
                == CurrentState::Checkpointed
                && w.store.state_data(&authorized[1].0).unwrap().unwrap().state
                    == CurrentState::Conflicted,
            "T13_CONTRADICTION_NEVER_REFUNDS",
        );
        need(
            authorized[0]
                .2
                .iter()
                .all(|nf| v.spend(nf).unwrap() == Some(authorized[0].0)),
            "T13_CONTRADICTION_PRESERVES_ACTUAL_SPENDS",
        );
        checked(
            w.store.audit(),
            "T13_CONTRADICTION_PRIVATE_ACCOUNTING_AUDIT",
        );
    }
    let after = snapshot(p, g, "impossible-double-finality-after");
    let reopen = snapshot(p, g, "impossible-double-finality-reopen");
    need(
        private_equal(&after, &reopen),
        "T13_CONTRADICTION_INTACT_ENCRYPTED_REOPEN",
    );
    let cached = row(&after, b"p/receipt/", &tx);
    need(
        blob(&after, &cached["bytes"]).as_slice() == counterfeit.as_slice()
            && after.metadata["receipt_count"] == 2
            && after.metadata["contradiction_guard"] == true
            && after.metadata["contradiction"] == json!(tx),
        "T13_CONTRADICTION_EXACT_AUTHENTIC_EVIDENCE_RETAINED",
    );
    for (key, value) in &before.rows {
        if !key.starts_with(b"p/index/") {
            need(
                after.rows.get(key) == Some(value),
                "T13_CONTRADICTION_PRIVATE_HISTORY_PRESERVED",
            );
        }
    }
    for prefix in [
        b"p/index/lock/".as_slice(),
        b"p/index/runtime/budget/",
        b"p/index/runtime/command/",
        b"p/index/note/",
        b"p/index/state/",
        b"p/index/invalidation/",
        b"p/index/lineage/",
    ] {
        need(
            rows(&before, prefix).collect::<Vec<_>>() == rows(&after, prefix).collect::<Vec<_>>(),
            "T13_CONTRADICTION_DOES_NOT_RECREATE_PRIVATE_AUTHORITY",
        );
    }
    let final_replay = full(p, g, 6);
    compare_authenticated_prefix_with_guard(p, g, &final_replay, Some(tx));
    need(
        final_replay.ledger().state_hash() == replay.ledger().state_hash()
            && final_replay.ledger().burned() == 1
            && final_replay.ledger().applied().get(&tx).is_none(),
        "T13_IMPOSSIBLE_EVIDENCE_HAS_NO_MONETARY_EFFECT",
    );
}

fn missing_authority_negative(p: &Plan, g: &ApplicationGenesis) {
    let before = snapshot(p, g, "ordinary-authority-before");
    let selected = {
        let store = p.store(g);
        store
            .joint_head()
            .unwrap()
            .selected_backup_objects()
            .unwrap()
    };
    let target = p
        .sender_wallet()
        .join("indexed-objects-v2/objects")
        .join(hex::encode(selected[0].0));
    canonical(&target);
    let guard = MissingObject {
        original: target.clone(),
        saved: p
            .evidence_directory
            .join("ordinary-missing-authoritative-original"),
        corrupt: p
            .evidence_directory
            .join("ordinary-corrupt-authoritative-retained"),
    };
    checked(
        fs::rename(&target, &guard.saved),
        "T13_HIDE_SELECTED_AUTHORITY_OBJECT",
    );
    need(
        p.store_result(g).is_err(),
        "T13_MISSING_SELECTED_PRIVATE_AUTHORITY_FAILS_CLOSED",
    );
    drop(guard); // Restore the exact original inode; never reconstruct history.
    let after = snapshot(p, g, "ordinary-authority-restored-reopen");
    need(
        private_equal(&before, &after),
        "T13_ORIGINAL_AUTHORITY_RESTORE_INTACT_REOPEN",
    );
}

const RECEIPT_CHILD_TEST: &str = "runtime_child_offline_tests::t13_survivor::ordinary_finality::authenticated_offline_contradiction_receipt_process";
fn contradiction_crashes(p: &Plan, g: &ApplicationGenesis, tx: Id, raw: &[u8]) {
    for boundary in ["object", "manifest", "head"] {
        let mode = format!("ordinary-receipt-{boundary}");
        let before = snapshot(p, g, &format!("{mode}-before"));
        let (child, input) = spawn_selected_child(p, &mode, None, RECEIPT_CHILD_TEST);
        reap(
            p,
            &mode,
            child,
            input,
            format!("LLWR_KILL_{}_DURABLE\n", boundary.to_ascii_uppercase()).as_bytes(),
        );
        let after = snapshot(p, g, &format!("{mode}-after"));
        let reopen = snapshot(p, g, &format!("{mode}-reopen"));
        need(
            private_equal(&after, &reopen),
            "T13_RECEIPT_SIGKILL_INTACT_REOPEN",
        );
        let capture = record_data(&read600(
            &p.evidence_directory
                .join(format!("{mode}-source-head.private")),
            16384,
        ));
        let source: Vec<u8> = checked(
            serde_json::from_value(capture["source_head"].clone()),
            "T13_RECEIPT_STAGED_SOURCE_HEAD",
        );
        let reference = &capture["staged_blob"];
        let id = value_id(&reference["id"]);
        let descriptor_key = row_key(b"p/blob/", &id);
        need(
            blob(&after, reference).as_slice() == raw,
            "T13_RECEIPT_EXACT_STAGED_BLOB_EVERY_BOUNDARY",
        );
        let mut reference_keys = BTreeSet::from([descriptor_key.clone()]);
        for i in 0..reference["chunks"].as_u64().unwrap() {
            reference_keys
                .insert([row_key(b"p/chunk/", &id), (i as u32).to_be_bytes().to_vec()].concat());
        }
        let expected_blob_extras = reference_keys
            .iter()
            .filter(|key| !before.rows.contains_key(*key))
            .cloned()
            .collect::<BTreeSet<_>>();
        let actual_blob_extras = after
            .rows
            .keys()
            .filter(|key| {
                (key.starts_with(b"p/blob/") || key.starts_with(b"p/chunk/"))
                    && !before.rows.contains_key(*key)
            })
            .cloned()
            .collect::<BTreeSet<_>>();
        need(
            actual_blob_extras == expected_blob_extras,
            "T13_RECEIPT_STAGED_EXACT_DESCRIPTOR_CHUNK_CENSUS",
        );
        for (key, value) in &before.rows {
            need(
                after.rows.get(key) == Some(value),
                "T13_RECEIPT_PRIOR_PRIVATE_RECORDS_INTACT",
            );
        }
        if boundary == "head" {
            need(
                after.selected != source
                    && after.metadata["contradiction_guard"] == true
                    && after.metadata["contradiction"] == json!(tx)
                    && after.metadata["receipt_count"] == 2
                    && row(&after, b"p/receipt/", &tx)["bytes"] == *reference,
                "T13_RECEIPT_HEAD_ATOMIC_GUARD_AND_EXACT_EVIDENCE",
            );
            let cached = row(&after, b"p/receipt/", &tx);
            let scope: [Id; 2] = serde_json::from_value(cached["candidate_scope"].clone()).unwrap();
            let mut expected_extras = expected_blob_extras;
            expected_extras.insert(row_key(b"p/receipt/", &tx));
            expected_extras
                .insert([b"p/receipt-seq/".to_vec(), 2u64.to_be_bytes().to_vec()].concat());
            for nf in scope {
                expected_extras.insert([row_key(b"p/receipt-scope/", &nf), tx.to_vec()].concat());
                let point = row_key(b"p/index/receipt-final/", &nf);
                if !before.rows.contains_key(&point) {
                    expected_extras.insert(point);
                }
            }
            let old_events = before.metadata["event_count"].as_u64().unwrap();
            for offset in 1..=2 {
                expected_extras.insert(
                    [
                        b"p/event/".to_vec(),
                        (old_events + offset).to_be_bytes().to_vec(),
                    ]
                    .concat(),
                );
            }
            let actual_extras = after
                .rows
                .keys()
                .filter(|key| !before.rows.contains_key(*key))
                .cloned()
                .collect::<BTreeSet<_>>();
            need(
                actual_extras == expected_extras
                    && after.metadata["event_count"] == json!(old_events + 2),
                "T13_RECEIPT_HEAD_COMPLETE_AUTHORITY_RECORD_CENSUS",
            );
        } else {
            need(
                after.selected == source
                    && after.metadata == before.metadata
                    && !after.rows.contains_key(&row_key(b"p/receipt/", &tx)),
                "T13_RECEIPT_PRE_HEAD_EXACT_STAGED_SELECTION_NO_AUTHORITY",
            );
            let actual_extras = after
                .rows
                .keys()
                .filter(|key| !before.rows.contains_key(*key))
                .cloned()
                .collect::<BTreeSet<_>>();
            need(
                actual_extras == expected_blob_extras,
                "T13_RECEIPT_PRE_HEAD_COMPLETE_STAGED_RECORD_CENSUS",
            );
        }
        // A deliberately omitted/extra staged chunk must never pass the same
        // exact-key census; perturb only the already read-only frozen view.
        let mut mutated = after.clone();
        let chunk = [row_key(b"p/chunk/", &id), u32::MAX.to_be_bytes().to_vec()].concat();
        need(
            mutated.rows.insert(chunk, json!([])).is_none(),
            "T13_RECEIPT_CHUNK_MUTATION_SCOPE",
        );
        let extra_keys = mutated
            .rows
            .keys()
            .filter(|key| {
                (key.starts_with(b"p/blob/") || key.starts_with(b"p/chunk/"))
                    && !before.rows.contains_key(*key)
            })
            .cloned()
            .collect::<BTreeSet<_>>();
        let expected_keys = reference_keys
            .iter()
            .filter(|key| !before.rows.contains_key(*key))
            .cloned()
            .collect::<BTreeSet<_>>();
        need(
            extra_keys != expected_keys,
            "T13_RECEIPT_EXTRA_STAGED_CHUNK_DETECTED",
        );
        let replay = full(p, g, 6);
        compare_authenticated_prefix_with_guard(
            p,
            g,
            &replay,
            if boundary == "head" { Some(tx) } else { None },
        );
        let (mut w, mut v) = p.wallet(g);
        need(
            v.height() == 6 && v.state_hash() == full(p, g, 6).ledger().state_hash(),
            "T13_RECEIPT_CRASH_AUTHENTICATED_PREFIX_PRESERVED",
        );
        checked(
            w.store.audit(),
            "T13_RECEIPT_CRASH_PRIVATE_ACCOUNTING_AUDIT",
        );
    }
}
#[test]
#[ignore = "parent-owned ordinary contradictory-receipt SIGKILL subprocess; fresh offline fixture only"]
fn authenticated_offline_contradiction_receipt_process() {
    let p = Plan::load();
    let mode = checked(std::env::var(MODE_ENV), "T13_RECEIPT_PARENT_MODE_REQUIRED");
    need(
        [
            "ordinary-receipt-object",
            "ordinary-receipt-manifest",
            "ordinary-receipt-head",
        ]
        .contains(&mode.as_str()),
        "T13_RECEIPT_CHILD_MODE",
    );
    let fd: i32 = checked(
        checked(
            std::env::var(RECEIPT_ENV),
            "T13_RECEIPT_PARENT_PIPE_REQUIRED",
        )
        .parse(),
        "T13_RECEIPT_PARENT_FD",
    );
    need(fd >= 3, "T13_RECEIPT_PARENT_FD");
    let writer = unsafe { File::from_raw_fd(fd) };
    let info = writer.metadata().unwrap();
    need(
        info.mode() & libc::S_IFMT == libc::S_IFIFO && info.uid() == unsafe { libc::geteuid() },
        "T13_RECEIPT_OWNED_PARENT_PIPE",
    );
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "T13_RECEIPT_PIPE_CLOEXEC",
    );
    IndexedStore::set_crash_receipt(writer);
    let g = p.genesis();
    let raw = Zeroizing::new(read600(
        &p.evidence_directory
            .join("impossible-double-finality-receipt.private"),
        65536,
    ));
    let receipt = Receipt::decode(
        &raw,
        &g.ledger().context(),
        g.ledger().descriptor().roster(),
        cec_crypto::PAYMENT_BYTES,
    )
    .unwrap();
    let tx = cec_crypto::transaction_id(receipt.payment);
    let (mut w, mut v) = p.wallet(&g);
    need(
        v.height() == 6 && !w.store.metadata().unwrap().contradiction_guard,
        "T13_RECEIPT_CRASH_ORIGINAL_STATE_REQUIRED",
    );
    let point = if mode.ends_with("object") {
        Failpoint::KillObjectDurable
    } else if mode.ends_with("manifest") {
        Failpoint::KillManifestDurable
    } else {
        Failpoint::KillHeadDurable
    };
    let source = create600(
        &p.evidence_directory
            .join(format!("{mode}-source-head.private")),
    );
    checked(
        w.store.fail_next_receipt_selection(tx, point, source),
        "T13_RECEIPT_FINAL_BATCH_CRASH_ARM",
    );
    let _ = w.learn_receipt(&g.crypto(), &mut v, tx, &raw);
    panic!("T13_RECEIPT_TARGETED_SIGKILL_NOT_REACHED");
}
