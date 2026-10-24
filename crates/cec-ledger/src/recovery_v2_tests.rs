//! Genuine native ledger component evidence, with disposable in-memory keys.
//! These tests do not initialize a network or consume native campaign runs.
use super::*;
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    recovery_v2::{Candidate, Control, Disposition, Report, Seal},
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, PaymentKind, Scope, SpendInput, SpendingKey, generate_spending_key,
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;

fn descriptor(n: u8) -> Vec<u8> {
    let members = (0..n).map(|i| json!({
        "cec_public_key_hex": hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),
        "comet_public_key_hex": hex::encode(SigningKey::from_bytes(&[i+60;32]).verifying_key().to_bytes()),
        "transport_peer_id": Keypair::ed25519_from_bytes([i+120;32]).unwrap().public().to_peer_id().to_string(),
    })).collect::<Vec<_>>();
    let key = generate_spending_key();
    cj::encode(&json!({"schema_version":"cec-network-descriptor-v2","protocol_version":0,"epoch":0,
        "recovery_contract":RECOVERY_V2_CONTRACT,"network_nonce_hex":hex::encode(Sha256::digest(key.to_bytes())),
        "mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap()
}
fn cert(ledger: &Ledger, payment: &[u8], phase: Phase) -> Certificate {
    let tx = cec_crypto::transaction_id(payment);
    let votes = (0..ledger.descriptor().roster().quorum())
        .map(|i| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: SigningKey::from_bytes(&[i as u8 + 1; 32])
                .sign(&ledger.context().statement(phase, tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        phase,
        tx,
        &votes,
    )
    .unwrap()
}
fn ordinary_entry(ledger: &Ledger, payment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(
        &mut out,
        &Receipt::encode(
            payment,
            &cert(ledger, payment, Phase::Reserve),
            &cert(ledger, payment, Phase::Publish),
        )
        .unwrap(),
    )
    .unwrap();
    out
}
// These hand-signed transcripts test consensus crypto/selection boundaries.
// They do not establish completeness of distinct honest durable writers or
// prove reachability/liveness; durable writer report tests establish that layer.
fn reports(ledger: &Ledger, seal_id: Id, candidates: &[Candidate], indices: &[u32]) -> Vec<Report> {
    let seal = ledger.recovery_seal(&seal_id).unwrap();
    indices
        .iter()
        .map(|&i| {
            let mut r = Report {
                context: ledger.context(),
                seal_id,
                seal_height: seal.first_height(),
                scope: *seal.scope(),
                signer: i,
                candidates: if i == indices[0] {
                    candidates.iter().map(|c| c.id).collect()
                } else {
                    vec![]
                },
                signature: [0; 64],
            };
            r.signature = SigningKey::from_bytes(&[i as u8 + 1; 32])
                .sign(&r.statement().unwrap())
                .to_bytes();
            r
        })
        .collect()
}
fn sorted(ledger: &Ledger, mut entries: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    entries.sort_by_key(|entry| ledger.entry_id(entry).unwrap());
    entries
}
fn apply(ledger: &mut Ledger, crypto: &NativeCrypto, entries: Vec<Vec<u8>>) -> PreparedCheckpoint {
    let entries = sorted(ledger, entries);
    let p = ledger
        .prepare(crypto, ledger.height() + 1, &entries)
        .unwrap();
    let reused = ledger
        .proposal_candidates_with_context(
            crypto,
            BlockContext::legacy(ledger.height() + 1),
            entries.clone(),
        )
        .prepare_selected(&(0..entries.len()).collect::<Vec<_>>())
        .unwrap();
    crate::efficiency_02_tests::assert_equivalent(ledger, &p, &reused);
    ledger.activate(&p).unwrap();
    p
}

#[test]
fn descriptor_v2_explicit_identity_and_derived_bound() {
    for n in [4, 9] {
        let raw = descriptor(n);
        let d = NetworkDescriptor::parse(&raw).unwrap();
        assert!(d.recovery_v2_enabled());
        assert!(!d.recovery_enabled());
        let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let bound =
            cec_core::recovery_v2::max_resolve_entry_bytes(d.roster(), cec_crypto::PAYMENT_BYTES)
                .unwrap();
        v["consensus_limits"]["max_frame_bytes"] = json!(bound + 255);
        assert!(NetworkDescriptor::parse(&cj::encode(&v).unwrap()).is_err());
        v["consensus_limits"]["max_frame_bytes"] = json!(bound + 256);
        assert!(NetworkDescriptor::parse(&cj::encode(&v).unwrap()).is_ok());
        v["recovery_contract"] = json!(RECOVERY_CONTRACT);
        assert!(NetworkDescriptor::parse(&cj::encode(&v).unwrap()).is_err());
        v["schema_version"] = json!("cec-network-descriptor-v1");
        let legacy = NetworkDescriptor::parse(&cj::encode(&v).unwrap()).unwrap();
        assert_ne!(d.boot_id(), legacy.boot_id());
        assert!(!legacy.recovery_v2_enabled());
        assert!(legacy.recovery_enabled());
    }
}

#[test]
#[ignore = "genuine native proof/ledger component checks; run optimized"]
fn genuine_seal_resolve_fold_replay_and_invalidated_survivor() {
    let crypto = NativeCrypto::checked_new().unwrap();
    let raw = descriptor(4);
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let key = generate_spending_key();
    let view = FullViewingKey::from(&key);
    let artifacts = generate_genesis(
        &crypto,
        &d,
        &[
            PaymentOutput::new(view.address_at(0u32, Scope::External), 100),
            PaymentOutput::new(view.address_at(1u32, Scope::External), 100),
        ],
    )
    .unwrap();
    let initial =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let notes = initial.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
    assert_eq!(notes.len(), 2);
    let spend = |i: usize| SpendInput {
        spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
        note: notes[i].note.clone(),
        path: initial
            .tree()
            .witness(notes[i].action_index as u64)
            .unwrap(),
    };
    let recovery = crypto
        .build_recovery_payment(
            &initial.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(
                view.address_at(2u32, Scope::Internal),
                199,
            )],
            initial.tree().root(),
        )
        .unwrap();
    let ordinary = (0..2)
        .map(|i| {
            crypto
                .build_payment(
                    &initial.payment_context(),
                    &[spend(i)],
                    &[PaymentOutput::new(
                        view.address_at(10 + i as u32, Scope::Internal),
                        99,
                    )],
                    initial.tree().root(),
                )
                .unwrap()
        })
        .collect::<Vec<_>>();
    // These exact ordinary final receipts exist before the permanent fence.
    let ordinary_entries = ordinary
        .iter()
        .map(|p| ordinary_entry(&initial, p))
        .collect::<Vec<_>>();
    let seal = Seal {
        context: initial.context(),
        payment: recovery.clone(),
    };
    let seal_id = seal.id().unwrap();
    let seal_entry = seal.encode_entry().unwrap();
    assert_eq!(initial.entry_id(&seal_entry).unwrap(), seal_id);
    assert!(initial.validate_entry(&crypto, &seal_entry).is_err());
    let checked = initial
        .validate_checkpoint_entry(&crypto, &seal_entry)
        .unwrap();
    assert!(checked.payments().is_empty());
    assert!(matches!(checked.control(), Some(Control::Seal(_))));
    let staged = initial.prepare(&crypto, 1, &[seal_entry.clone()]).unwrap();
    assert!(initial.recovery_seal(&seal_id).is_none()); // staging has no authority
    assert_eq!(staged.tree_size(), initial.tree_size());
    assert_eq!(staged.burned(), 0);
    assert_ne!(
        staged.state_hash(),
        initial.prepare(&crypto, 1, &[]).unwrap().state_hash()
    );
    let mut sealed = initial.clone();
    sealed.activate(&staged).unwrap();
    let record = sealed.recovery_seal(&seal_id).unwrap();
    assert_eq!(record.first_height(), 1);
    assert!(!record.resolve_applied());
    assert!(record.scope().iter().all(|nf| sealed.is_sealed(nf)));
    assert!(sealed.prepare(&crypto, 2, &[seal_entry.clone()]).is_err());
    let mut candidates = ordinary
        .iter()
        .map(|p| Candidate {
            id: cec_crypto::transaction_id(p),
            payment: p.clone(),
            reserve: cert(&sealed, p, Phase::Reserve),
        })
        .collect::<Vec<_>>();
    candidates.sort_by_key(|c| c.id);
    let rs = reports(&sealed, seal_id, &candidates, &[0, 1, 2]);
    sealed
        .validate_recovery_report(&crypto, &seal_id, &rs[0], &candidates)
        .unwrap();
    assert!(
        sealed
            .validate_recovery_report(&crypto, &seal_id, &rs[0], &candidates[..1])
            .is_err()
    );
    let resolve = sealed
        .build_recovery_resolve(&crypto, &seal_id, rs, candidates.clone())
        .unwrap();
    assert_eq!(resolve.disposition, Disposition::OrdinarySelected);
    assert_eq!(resolve.selected.len(), 2);
    let entry = resolve.encode_entry().unwrap();
    let prepared = sealed.prepare(&crypto, 2, &[entry.clone()]).unwrap();
    assert_eq!(prepared.payments().len(), 2);
    assert_eq!(prepared.tree_size(), sealed.tree_size() + 4);
    assert_eq!(prepared.burned(), 2);
    assert_eq!(prepared.delta().ordinary_outcome_count(), 2);
    assert_eq!(
        prepared.delta().recovery_seals()[0].selected(),
        resolve.selected
    );
    let mut finished = sealed.clone();
    finished.activate(&prepared).unwrap();
    assert!(finished.recovery_seal(&seal_id).unwrap().resolve_applied());
    assert_eq!(finished.applied()[&resolve.selected[0]], (2, 0));
    assert_eq!(finished.applied()[&resolve.selected[1]], (2, 1));
    assert_eq!(finished.recovery_controls()[&resolve.id().unwrap()], (2, 0));
    // Payment rows follow applied-payment order: one Resolve native entry emits
    // two complete payment rows; the preceding Seal emits none.
    let paged_dir = std::env::temp_dir().join(format!("cec-phase3-resolve-{}", std::process::id()));
    std::fs::create_dir(&paged_dir).unwrap();
    let mut paged = crate::paged_state::PagedLedger::import_genesis(&paged_dir, &initial).unwrap();
    let seal_page = paged.prepare(&crypto, 1, &[seal_entry.clone()]).unwrap();
    assert!(seal_page.payments().is_empty());
    paged.activate(&seal_page).unwrap();
    let resolve_page = paged.prepare(&crypto, 2, &[entry.clone()]).unwrap();
    assert_eq!(resolve_page.payments().len(), 2);
    assert_eq!(resolve_page.state_hash(), prepared.state_hash());
    paged.activate(&resolve_page).unwrap();
    for i in 0..2 {
        let row = paged.payment(i).unwrap();
        assert_eq!((row.height, row.index), (2, i as u32));
        assert_eq!(row.tx, resolve.selected[i as usize]);
        assert_eq!(row.payment, prepared.payments()[i as usize].bytes());
        assert_eq!(row.first_position, initial.tree_size() + 2 * i);
    }
    let mut straddling: serde_json::Value =
        serde_json::from_slice(&paged.descriptor().encode().unwrap()).unwrap();
    straddling["payment_binary_from"] = json!(1);
    let target =
        crate::paged_state::PagedStateDescriptor::decode(&cj::encode(&straddling).unwrap())
            .unwrap();
    let straddle_dir = paged_dir.join("straddle");
    std::fs::create_dir(&straddle_dir).unwrap();
    let mut straddle = crate::paged_state::PagedLedger::import_genesis_reconstructing_target(
        &straddle_dir,
        &initial,
        None,
        None,
        crate::page_store::ReadAccess::SharedReadOnly,
        &target,
    )
    .unwrap();
    assert_eq!(straddle.descriptor().payment_binary_from(), None);
    let seal_page = straddle.prepare(&crypto, 1, &[seal_entry.clone()]).unwrap();
    straddle.activate(&seal_page).unwrap();
    assert!(straddle.prepare(&crypto, 2, &[entry.clone()]).is_err());
    assert_eq!(straddle.height(), 1);
    drop(straddle);
    drop(paged);
    std::fs::remove_dir_all(&paged_dir).unwrap();

    assert!(finished.prepare(&crypto, 3, &[entry.clone()]).is_err());
    let mut replay = initial.clone();
    apply(&mut replay, &crypto, vec![seal_entry.clone()]);
    apply(&mut replay, &crypto, vec![entry]);
    assert_eq!(replay.state_hash(), finished.state_hash());
    assert_eq!(
        replay.recovery_state_digest(),
        finished.recovery_state_digest()
    );
    // A final ordinary receipt remains admissible through a seal. Consuming
    // one input invalidates R, but does not close access to the first Resolve.
    let mut survivor = sealed.clone();
    let p = ordinary_entries[0].clone();
    apply(&mut survivor, &crypto, vec![p]);
    assert!(!survivor.recovery_candidate_live(survivor.recovery_seal(&seal_id).unwrap()));
    assert!(!survivor.recovery_seal(&seal_id).unwrap().resolve_applied());
    let rs = reports(&survivor, seal_id, &candidates, &[0, 1, 2]);
    survivor
        .validate_recovery_report(&crypto, &seal_id, &rs[0], &candidates)
        .unwrap();
    let selected = survivor
        .build_recovery_resolve(&crypto, &seal_id, rs, candidates)
        .unwrap();
    assert_eq!(selected.disposition, Disposition::OrdinarySelected);
    assert_eq!(
        selected.selected,
        vec![cec_crypto::transaction_id(&ordinary[1])]
    );
    let done = apply(
        &mut survivor,
        &crypto,
        vec![selected.encode_entry().unwrap()],
    );
    assert_eq!(done.payments().len(), 1);
    assert_eq!(survivor.ordinary_outcome_count(), 2);
    // Different complete proofs for an already-invalid R can have zero money;
    // the whole-block work fold still rejects two first decisions for one Seal.
    let mut invalid = sealed.clone();
    let p = ordinary_entries[0].clone();
    apply(&mut invalid, &crypto, vec![p]);
    let r1 = invalid
        .build_recovery_resolve(
            &crypto,
            &seal_id,
            reports(&invalid, seal_id, &[], &[0, 1, 2]),
            vec![],
        )
        .unwrap();
    let r2 = invalid
        .build_recovery_resolve(
            &crypto,
            &seal_id,
            reports(&invalid, seal_id, &[], &[1, 2, 3]),
            vec![],
        )
        .unwrap();
    assert_eq!(r1.disposition, Disposition::Superseded);
    assert_ne!(r1.id().unwrap(), r2.id().unwrap());
    let duplicate_work = sorted(
        &invalid,
        vec![r1.encode_entry().unwrap(), r2.encode_entry().unwrap()],
    );
    assert!(matches!(
        invalid.prepare(&crypto, 3, &duplicate_work),
        Err(LedgerError::Spent)
    ));
    let mut invalid_final = invalid.clone();
    let closed = apply(
        &mut invalid_final,
        &crypto,
        vec![r1.encode_entry().unwrap()],
    );
    assert!(closed.payments().is_empty());
    assert_eq!(closed.burned(), 1);
    assert!(
        invalid_final
            .recovery_seal(&seal_id)
            .unwrap()
            .resolve_applied()
    );
    assert!(
        invalid_final
            .recovery_seal(&seal_id)
            .unwrap()
            .scope()
            .iter()
            .any(|nf| !invalid_final.spends().contains_key(nf))
    );
    // No ordinary candidate: genuine recovery is checkpoint-only, with exactly
    // one fixed fee and no old Recover certificate granting monetary authority.
    let r = sealed
        .build_recovery_resolve(
            &crypto,
            &seal_id,
            reports(&sealed, seal_id, &[], &[0, 1, 2]),
            vec![],
        )
        .unwrap();
    assert_eq!(r.disposition, Disposition::RecoverySelected);
    let mut recovery_done = sealed.clone();
    let final_r = apply(&mut recovery_done, &crypto, vec![r.encode_entry().unwrap()]);
    assert_eq!(final_r.payments()[0].kind(), PaymentKind::Recovery);
    assert_eq!(final_r.burned(), 1);
    assert_eq!(recovery_done.ordinary_outcome_count(), 0);
    let recover_cert = cert(&sealed, &recovery, Phase::Recover);
    let mut legacy = Vec::new();
    put_bytes(
        &mut legacy,
        &Receipt::encode_recovery(&recovery, &recover_cert).unwrap(),
    )
    .unwrap();
    assert!(sealed.validate_checkpoint_entry(&crypto, &legacy).is_err());
    // Seal and protected ordinary money may coexist; the folded public spend
    // invalidates R without removing the permanent seal or closing first work.
    let mut same_block = initial.clone();
    let old = ordinary_entries[0].clone();
    apply(&mut same_block, &crypto, vec![seal_entry, old]);
    let retained = same_block.recovery_seal(&seal_id).unwrap();
    assert!(!same_block.recovery_candidate_live(retained));
    assert!(!retained.resolve_applied());
    assert!(retained.scope().iter().all(|nf| same_block.is_sealed(nf)));
}

/// Expensive genuine history-width qualification, intentionally separate from
/// model/hash accounting. Generates 2050 independent native recovery proofs;
/// runs only when explicitly selected, and never modifies signing histories.
#[test]
#[ignore = "2050 genuine native proofs and indexed terminal decisions; expensive explicit qualification"]
fn genuine_more_than_2048_indexed_terminal_decisions() {
    const DECISIONS: usize = 2050;
    let crypto = NativeCrypto::checked_new().unwrap();
    let raw = descriptor(4);
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let key = generate_spending_key();
    let view = FullViewingKey::from(&key);
    let artifacts = generate_genesis(
        &crypto,
        &d,
        &[
            PaymentOutput::new(view.address_at(0u32, Scope::External), 100),
            PaymentOutput::new(view.address_at(1u32, Scope::External), 100),
        ],
    )
    .unwrap();
    let mut ledger =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let original = ledger.clone();
    let notes = original.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
    assert_eq!(notes.len(), 2);
    let spend = |i: usize| SpendInput {
        spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
        note: notes[i].note.clone(),
        path: original
            .tree()
            .witness(notes[i].action_index as u64)
            .unwrap(),
    };
    let ordinary = crypto
        .build_payment(
            &original.payment_context(),
            &[spend(0), spend(1)],
            &[PaymentOutput::new(
                view.address_at(3000u32, Scope::Internal),
                199,
            )],
            original.tree().root(),
        )
        .unwrap();
    let ordinary_final = ordinary_entry(&original, &ordinary);
    let mut seal_ids = Vec::with_capacity(DECISIONS);
    let mut batch = Vec::new();
    for i in 0..DECISIONS {
        let payment = crypto
            .build_recovery_payment(
                &original.payment_context(),
                &[spend(0), spend(1)],
                &[PaymentOutput::new(
                    view.address_at(10 + i as u32, Scope::Internal),
                    199,
                )],
                original.tree().root(),
            )
            .unwrap();
        let seal = Seal {
            context: original.context(),
            payment,
        };
        seal_ids.push(seal.id().unwrap());
        batch.push(seal.encode_entry().unwrap());
        if batch.len() == 64 || i + 1 == DECISIONS {
            apply(&mut ledger, &crypto, std::mem::take(&mut batch));
        }
    }
    assert_eq!(ledger.recovery_seals().len(), DECISIONS);
    assert_eq!(ledger.sealed_nullifiers().len(), 2);
    assert_eq!(ledger.tree_size(), original.tree_size());
    assert_eq!(ledger.burned(), 0);
    apply(&mut ledger, &crypto, vec![ordinary_final]);
    assert_eq!(ledger.ordinary_outcome_count(), 1);
    let mut replay_transcript = Vec::new();
    for (i, id) in seal_ids.iter().enumerate() {
        let resolve = ledger
            .build_recovery_resolve(&crypto, id, reports(&ledger, *id, &[], &[0, 1, 2]), vec![])
            .unwrap();
        assert_eq!(resolve.disposition, Disposition::AlreadyConsumed);
        assert!(resolve.selected.is_empty());
        batch.push(resolve.encode_entry().unwrap());
        if batch.len() == 64 || i + 1 == DECISIONS {
            let prepared = apply(&mut ledger, &crypto, std::mem::take(&mut batch));
            assert!(prepared.payments().is_empty());
            replay_transcript.push(prepared.entries().to_vec());
        }
    }
    assert_eq!(
        ledger
            .recovery_seals()
            .values()
            .filter(|s| s.resolve_applied())
            .count(),
        DECISIONS
    );
    assert_eq!(ledger.recovery_controls().len(), 2 * DECISIONS);
    assert_eq!(ledger.ordinary_outcome_count(), 1);
    assert_eq!(ledger.burned(), 1);
    assert_eq!(ledger.tree_size(), original.tree_size() + 2);
    // Every completed work key, not just a length field, refuses another proof.
    for id in seal_ids {
        assert!(
            ledger
                .build_recovery_resolve(&crypto, &id, reports(&ledger, id, &[], &[0, 1, 2]), vec![])
                .is_err()
        );
    }
    assert!(!replay_transcript.is_empty());
}
