use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, Scope, SpendInput, generate_spending_key,
};
use cec_ledger::{Ledger, LedgerError, Mode, NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::json;

fn descriptor(mode: Mode) -> Vec<u8> {
    let members=(0..4u8).map(|i|json!({
        "cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),
        "comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+5;32]).verifying_key().to_bytes()),
        "transport_peer_id":Keypair::ed25519_from_bytes([i+21;32]).unwrap().public().to_peer_id().to_string(),
    })).collect::<Vec<_>>();
    cj::encode(&json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
      "network_nonce_hex":hex::encode([9;32]),"mode":if mode==Mode::Cec {"cec"}else{"bft-control"},
      "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,"fixed_fee_atomic":"1",
      "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap()
}
fn entry(ledger: &Ledger, payment: &[u8], variant: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if ledger.descriptor().mode() == Mode::BftControl {
        put_bytes(&mut out, payment).unwrap();
        return out;
    }
    let tx = cec_crypto::transaction_id(payment);
    let cert = |phase, indices: &[u8]| {
        let votes = indices
            .iter()
            .map(|&i| Vote {
                phase,
                tx,
                signer: u32::from(i),
                signature: SigningKey::from_bytes(&[i + 1; 32])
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
    };
    let rc = cert(
        Phase::Reserve,
        if variant { &[1, 2, 3] } else { &[0, 1, 2] },
    );
    let pc = cert(Phase::Publish, &[0, 2, 3]);
    put_bytes(&mut out, &Receipt::encode(payment, &rc, &pc).unwrap()).unwrap();
    out
}

#[test]
fn descriptor_exactness_identity_separation_and_limits() {
    let raw = descriptor(Mode::Cec);
    let d = NetworkDescriptor::parse(&raw).unwrap();
    assert_eq!(d.roster().quorum(), 3);
    let mutate = |f: fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        f(&mut v);
        assert!(NetworkDescriptor::parse(&cj::encode(&v).unwrap()).is_err());
    };
    mutate(|v| v["n"] = json!(4));
    mutate(|v| v["epoch"] = json!(1));
    mutate(|v| v["mode"] = json!("bft_control"));
    mutate(|v| v["fixed_fee_atomic"] = json!("01"));
    mutate(|v| v["fixed_fee_atomic"] = json!("9223372036854775808"));
    mutate(|v| v["profile_id_hex"] = json!(hex::encode([0; 32])));
    mutate(|v| v["roster"][1] = v["roster"][0].clone());
    mutate(|v| {
        v["roster"][0]["comet_public_key_hex"] = v["roster"][0]["cec_public_key_hex"].clone()
    });
    mutate(|v| v["roster"][0]["transport_peer_id"] = json!("invalid"));
    mutate(|v| v["consensus_limits"]["max_frame_bytes"] = json!(10));
    mutate(|v| v["consensus_limits"]["max_checkpoint_bytes"] = json!(10));
    let mut whitespace = raw.clone();
    whitespace.push(b'\n');
    assert!(NetworkDescriptor::parse(&whitespace).is_err());
    let control = NetworkDescriptor::parse(&descriptor(Mode::BftControl)).unwrap();
    assert_ne!(d.boot_id(), control.boot_id());
}

#[test]
fn production_descriptor_refuses_pndr_even_when_compiled() {
    let mut value: serde_json::Value = serde_json::from_slice(&descriptor(Mode::Cec)).unwrap();
    value["schema_version"] = json!("cec-network-descriptor-pndr-public-v1");
    value["base_profile_id_hex"] = json!(hex::encode(cec_crypto::reference_profile_id()));
    let vector: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/pndr-public-v1/vector-1.json"
    ))
    .unwrap();
    value["profile_id_hex"] = vector["profile_hex"].clone();
    value["consensus_limits"]["max_transaction_bytes"] = json!(7936);
    let bytes = cj::encode(&value).unwrap();
    assert!(NetworkDescriptor::parse(&bytes).is_err());
    #[cfg(feature = "pndr-ledger-candidate")]
    assert!(NetworkDescriptor::parse_pndr_evaluation(&bytes).is_ok());
}

#[test]
fn recovery_descriptor_is_explicit_bound_and_legacy_cannot_opt_in_silently() {
    let raw = descriptor(Mode::Cec);
    let legacy = NetworkDescriptor::parse(&raw).unwrap();
    assert!(!legacy.recovery_enabled());
    let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    v["recovery_contract"] = json!(cec_ledger::RECOVERY_CONTRACT);
    assert!(NetworkDescriptor::parse(&cj::encode(&v).unwrap()).is_err());
    v["schema_version"] = json!("cec-network-descriptor-v1");
    let recovery = NetworkDescriptor::parse(&cj::encode(&v).unwrap()).unwrap();
    assert!(recovery.recovery_enabled());
    // An amendment changes the genesis/config ancestry, even with the same
    // nonce. Fresh native networks separately supply fresh nonces and keys.
    assert_ne!(recovery.boot_id(), legacy.boot_id());
    assert_eq!(recovery.network_id(), legacy.network_id());
    for (key, value) in [
        ("recovery_contract", json!("unknown-recovery")),
        ("epoch", json!(1)),
        ("protocol_version", json!(1)),
        ("mode", json!("bft-control")),
        ("schema_version", json!("cec-network-descriptor-v2")),
    ] {
        let mut changed = v.clone();
        changed[key] = value;
        assert!(NetworkDescriptor::parse(&cj::encode(&changed).unwrap()).is_err());
    }
    v.as_object_mut().unwrap().remove("recovery_contract");
    assert!(NetworkDescriptor::parse(&cj::encode(&v).unwrap()).is_err());
}

// Reuse the real fixture without changing its descriptor, proof context or
// exported vectors. Exact-limit malformed batches establish passage to entry
// decoding, not acceptance of a full block of valid payments.
fn proposal_limit_boundaries(crypto: &NativeCrypto, base: &Ledger, genuine: &[u8]) {
    base.validate_entry(crypto, genuine).unwrap();
    let before = base.clone();
    let unchanged = || {
        assert_eq!(base.height(), before.height());
        assert_eq!(base.state_hash(), before.state_hash());
        assert_eq!(base.history(), before.history());
        assert_eq!(base.root(), before.root());
        assert_eq!(base.tree_size(), before.tree_size());
        assert_eq!(base.commitments(), before.commitments());
        assert_eq!(base.accepted_roots(), before.accepted_roots());
        assert_eq!(base.spends(), before.spends());
        assert_eq!(base.applied(), before.applied());
        assert_eq!(base.issued(), before.issued());
        assert_eq!(base.burned(), before.burned());
        assert_eq!(
            base.committed_payments().len(),
            before.committed_payments().len()
        );
    };
    let limits = base.descriptor().limits();
    assert_eq!(limits.max_checkpoint_transactions, 64);
    assert_eq!(limits.max_checkpoint_bytes, 1_048_576);

    // With unchanged total bytes, one extra empty entry crosses only the
    // aggregate count limit. At the exact limit, the first genuine entry is
    // verified and the next empty entry lacks its u32 frame length.
    let mut by_count = vec![Vec::new(); limits.max_checkpoint_transactions];
    by_count[0] = genuine.to_vec();
    assert!(genuine.len() < limits.max_checkpoint_bytes);
    assert!(matches!(
        base.prepare(crypto, 1, &by_count),
        Err(LedgerError::Core(cec_core::Error::Malformed))
    ));
    unchanged();
    by_count.push(Vec::new());
    assert_eq!(by_count.len(), limits.max_checkpoint_transactions + 1);
    assert!(matches!(
        base.prepare(crypto, 1, &by_count),
        Err(LedgerError::Core(cec_core::Error::LimitExceeded))
    ));
    unchanged();

    // Each entry stays strictly below the byte limit; only their sum reaches
    // it. The all-zero suffix declares an empty outer frame but has trailing
    // bytes: entry_payment's outer Reader::finish rejects it before receipt
    // or native payment decoding in BOTH modes. Appending one byte must instead
    // hit the aggregate limit, never an individual entry/frame-size limit.
    let suffix_len = limits
        .max_checkpoint_bytes
        .checked_sub(genuine.len())
        .unwrap();
    assert!(suffix_len > 4);
    let mut by_bytes = vec![genuine.to_vec(), vec![0; suffix_len]];
    assert_eq!(
        by_bytes.iter().map(Vec::len).sum::<usize>(),
        limits.max_checkpoint_bytes
    );
    assert!(
        by_bytes
            .iter()
            .all(|e| e.len() < limits.max_checkpoint_bytes)
    );
    assert!(matches!(
        base.validate_entry(crypto, &by_bytes[1]),
        Err(LedgerError::Core(cec_core::Error::Malformed))
    ));
    assert!(matches!(
        base.prepare(crypto, 1, &by_bytes),
        Err(LedgerError::Core(cec_core::Error::Malformed))
    ));
    unchanged();
    by_bytes[1].push(0);
    assert_eq!(
        by_bytes.iter().map(Vec::len).sum::<usize>(),
        limits.max_checkpoint_bytes + 1
    );
    assert!(
        by_bytes
            .iter()
            .all(|e| e.len() < limits.max_checkpoint_bytes)
    );
    assert!(matches!(
        base.prepare(crypto, 1, &by_bytes),
        Err(LedgerError::Core(cec_core::Error::LimitExceeded))
    ));
    unchanged();
}

#[test]
#[ignore = "real native proving and genesis verification; run release with include-ignored"]
fn genuine_genesis_receipts_historical_roots_respend_and_replay() {
    let crypto = NativeCrypto::checked_new().unwrap();
    for mode in [Mode::Cec, Mode::BftControl] {
        let raw = descriptor(mode);
        let d = NetworkDescriptor::parse(&raw).unwrap();
        let alice = generate_spending_key();
        let bob = generate_spending_key();
        let recipient = generate_spending_key();
        let af = FullViewingKey::from(&alice);
        let bf = FullViewingKey::from(&bob);
        let rf = FullViewingKey::from(&recipient);
        let genesis = generate_genesis(
            &crypto,
            &d,
            &[
                PaymentOutput::new(af.address_at(0u32, Scope::External), 100),
                PaymentOutput::new(bf.address_at(0u32, Scope::External), 100),
            ],
        )
        .unwrap();
        let base = Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        assert_eq!(
            (
                base.height(),
                base.tree_size(),
                base.spends().len(),
                base.issued(),
                base.burned()
            ),
            (0, 2, 2, 200, 0)
        );
        let an = base.genesis_entries()[0]
            .trial_decrypt(&af.to_ivk(Scope::External))
            .remove(0);
        let bn = base.genesis_entries()[0]
            .trial_decrypt(&bf.to_ivk(Scope::External))
            .remove(0);
        let t1 = crypto
            .build_payment(
                &base.payment_context(),
                &[SpendInput {
                    spending_key: alice,
                    note: an.note,
                    path: base.tree().witness(an.action_index as u64).unwrap(),
                }],
                &[
                    PaymentOutput::new(rf.address_at(0u32, Scope::External), 60),
                    PaymentOutput::new(af.address_at(1u32, Scope::External), 39),
                ],
                base.tree().root(),
            )
            .unwrap();
        let t2 = crypto
            .build_payment(
                &base.payment_context(),
                &[SpendInput {
                    spending_key: bob,
                    note: bn.note,
                    path: base.tree().witness(bn.action_index as u64).unwrap(),
                }],
                &[
                    PaymentOutput::new(rf.address_at(0u32, Scope::External), 20),
                    PaymentOutput::new(bf.address_at(1u32, Scope::External), 79),
                ],
                base.tree().root(),
            )
            .unwrap();
        let e1 = entry(&base, &t1, false);
        let e2 = entry(&base, &t2, false);
        assert!(base.prepare(&crypto, 1, &[e1.clone(), e1.clone()]).is_err());
        let mut both = vec![e1.clone(), e2.clone()];
        both.sort_by_key(|e| base.entry_id(e).unwrap());
        let ordered = base.prepare(&crypto, 1, &both).unwrap();
        let validated = base.validate_entries(&crypto, &both);
        assert!(validated.iter().all(Result::is_ok));
        for (checked, payment) in validated.into_iter().zip(ordered.payments()) {
            assert_eq!(checked.unwrap().tx_id(), payment.tx_id());
        }
        let expected_commitments: Vec<_> = ordered
            .payments()
            .iter()
            .flat_map(|payment| payment.commitments().iter().copied())
            .collect();
        assert_eq!(ordered.delta().commitments(), expected_commitments);
        assert_eq!(
            ordered.delta().first_commitment_position(),
            base.tree_size()
        );
        assert_eq!(
            ordered.delta().root_history_index(),
            base.accepted_roots().len()
        );
        let mut expected_applied: Vec<_> = ordered
            .payments()
            .iter()
            .enumerate()
            .map(|(i, payment)| (*payment.tx_id(), (1, i as u32)))
            .collect();
        expected_applied.sort_by_key(|(tx, _)| *tx);
        assert_eq!(ordered.delta().applied(), expected_applied);
        // This remains the genuine two-entry acceptance control, separate
        // from exact-limit passage to a deliberately malformed suffix.
        proposal_limit_boundaries(&crypto, &base, &e1);
        both.reverse();
        assert!(matches!(
            base.prepare(&crypto, 1, &both),
            Err(LedgerError::Order)
        ));
        let mut reversed_with_late_malformed = both.clone();
        reversed_with_late_malformed.push(vec![0]);
        assert!(matches!(
            base.prepare(&crypto, 1, &reversed_with_late_malformed),
            Err(LedgerError::Order)
        ));
        assert_eq!(ordered.tree_size(), 6);
        let mut bad = e1.clone();
        bad.push(0);
        assert!(base.validate_entry(&crypto, &bad).is_err());
        let mut issuance = Vec::new();
        put_bytes(&mut issuance, base.genesis_entries()[0].bytes()).unwrap();
        assert!(base.validate_entry(&crypto, &issuance).is_err());
        let one = base.prepare(&crypto, 1, std::slice::from_ref(&e1)).unwrap();
        let variant = base
            .prepare(&crypto, 1, &[entry(&base, &t1, true)])
            .unwrap();
        assert_eq!(one.state_hash(), variant.state_hash());
        if mode == Mode::Cec {
            assert_ne!(one.input_hash(), variant.input_hash());
        }
        assert_eq!(base.tree_size(), 2); // Staging never exposes an eligible new root.
        let mut committed = base.clone();
        committed.activate(&one).unwrap();
        assert!(committed.activate(&one).is_err());
        assert!(committed.validate_entry(&crypto, &e1).is_err());
        let received = one.payments()[0]
            .legacy()
            .unwrap()
            .trial_decrypt(&rf.to_ivk(Scope::External))
            .remove(0);
        assert_eq!(received.note.value().inner(), 60);
        let t3 = crypto
            .build_payment(
                &committed.payment_context(),
                &[SpendInput {
                    spending_key: recipient,
                    note: received.note,
                    path: committed
                        .tree()
                        .witness(2 + received.action_index as u64)
                        .unwrap(),
                }],
                &[PaymentOutput::new(bf.address_at(2u32, Scope::External), 59)],
                committed.tree().root(),
            )
            .unwrap();
        let e3 = entry(&committed, &t3, false);
        assert!(matches!(
            base.validate_entry(&crypto, &e3),
            Err(LedgerError::Crypto(cec_crypto::CryptoError::UnknownAnchor))
        ));
        assert!(base.prepare(&crypto, 1, &[e1.clone(), e3.clone()]).is_err());
        // t2 still uses the historical genesis root after height one.
        committed.validate_entry(&crypto, &e2).unwrap();
        let mut second = vec![e2, e3];
        second.sort_by_key(|e| committed.entry_id(e).unwrap());
        let two = committed.prepare(&crypto, 2, &second).unwrap();
        committed.activate(&two).unwrap();
        assert_eq!(
            (
                committed.tree_size(),
                committed.spends().len(),
                committed.burned()
            ),
            (8, 8, 3)
        );
        let mut observer =
            Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        let first_replayed = observer
            .prepare(&crypto, 1, std::slice::from_ref(&e1))
            .unwrap();
        observer.activate(&first_replayed).unwrap();
        let second_replayed = observer.prepare(&crypto, 2, &second).unwrap();
        observer.activate(&second_replayed).unwrap();
        assert_eq!(observer.state_hash(), committed.state_hash());
        assert_eq!(observer.commitments(), committed.commitments());
        assert_eq!(observer.spends(), committed.spends());
        assert_eq!(observer.chain_id().len(), 45);
        let mut wrong: serde_json::Value = serde_json::from_slice(&genesis.metadata).unwrap();
        wrong["issued_total_atomic"] = json!("201");
        assert!(
            Ledger::initialize(
                &crypto,
                &raw,
                &cj::encode(&wrong).unwrap(),
                &genesis.bundles
            )
            .is_err()
        );
        let mut extra = genesis.bundles.clone();
        extra.push(0);
        assert!(Ledger::initialize(&crypto, &raw, &genesis.metadata, &extra).is_err());
        if mode == Mode::Cec
            && let Some(path) = std::env::var_os("CEC_LEDGER_VECTOR_DIR")
        {
            let path = std::path::PathBuf::from(path);
            std::fs::create_dir_all(&path).unwrap();
            for (name, bytes) in [
                ("network-descriptor.json", raw.clone()),
                ("genesis-metadata.json", genesis.metadata.clone()),
                ("genesis-bundles.bin", genesis.bundles.clone()),
                ("checkpoint-entry.bin", e1.clone()),
            ] {
                std::fs::write(path.join(name), bytes).unwrap();
            }
            let snapshot = |l: &Ledger| json!({"height":l.height(),"root_hex":hex::encode(l.root()),"tree_size":l.tree_size(),"spent_count":l.spends().len(),"issued_atomic":l.issued().to_string(),"burned_atomic":l.burned().to_string(),"history_hex":hex::encode(l.history()),"state_hash_hex":hex::encode(l.state_hash())});
            let mut first = base.clone();
            first.activate(&one).unwrap();
            std::fs::write(path.join("checkpoint-state.json"),serde_json::to_vec_pretty(&json!({"classification":"public native conformance vectors; synthetic validator identities; private wallet keys not exported; ledger verification only, no signed engine block", "config_hash_hex":hex::encode(base.context().config),"genesis_hash_hex":hex::encode(base.genesis_hash()),"tx_ids":[hex::encode(one.payments()[0].tx_id())],"genesis":snapshot(&base),"height_one":snapshot(&first)})).unwrap()).unwrap();
        }
    }
}

#[test]
#[ignore = "genuine distinct payments sharing a real nullifier; bounded worker and warm-cache regression"]
fn distinct_valid_spends_conflict_after_parallel_checks_and_warm_cache() {
    for workers in [1, 2, 4] {
        let mut crypto = NativeCrypto::checked_new().unwrap();
        crypto.configure_verification(workers, 64).unwrap();
        let raw = descriptor(Mode::Cec);
        let descriptor = NetworkDescriptor::parse(&raw).unwrap();
        let sender = generate_spending_key();
        let recipient = generate_spending_key();
        let viewing = FullViewingKey::from(&sender);
        let receiving = FullViewingKey::from(&recipient);
        let genesis = generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                viewing.address_at(0u32, Scope::External),
                100,
            )],
        )
        .unwrap();
        let base = Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        let note = base.genesis_entries()[0]
            .trial_decrypt(&viewing.to_ivk(Scope::External))
            .remove(0);
        let mut entries = (1..=2u32)
            .map(|index| {
                let payment = crypto
                    .build_payment(
                        &base.payment_context(),
                        &[SpendInput {
                            spending_key: sender.clone(),
                            note: note.note,
                            path: base.tree().witness(note.action_index as u64).unwrap(),
                        }],
                        &[PaymentOutput::new(
                            receiving.address_at(index, Scope::External),
                            99,
                        )],
                        base.tree().root(),
                    )
                    .unwrap();
                entry(&base, &payment, false)
            })
            .collect::<Vec<_>>();
        entries.sort_by_key(|entry| base.entry_id(entry).unwrap());
        let checked = base.validate_entries(&crypto, &entries);
        let first = checked[0].as_ref().unwrap();
        let second = checked[1].as_ref().unwrap();
        assert_ne!(first.tx_id(), second.tx_id());
        assert!(
            first
                .nullifiers()
                .iter()
                .any(|nf| second.nullifiers().contains(nf))
        );
        let before = crypto.verification_stats();
        assert!(matches!(
            base.prepare(&crypto, 1, &entries),
            Err(LedgerError::Spent)
        ));
        assert_eq!(
            crypto.verification_stats().proof_checks,
            before.proof_checks
        );
        assert!(crypto.verification_stats().hits >= before.hits + 2);
        assert_eq!(base.height(), 0);
        assert_eq!(base.burned(), 0);
        let prepared = base.prepare(&crypto, 1, &entries[..1]).unwrap();
        let mut committed = base.clone();
        committed.activate(&prepared).unwrap();
        let after = crypto.verification_stats();
        assert!(matches!(
            committed.validate_entry(&crypto, &entries[1]),
            Err(LedgerError::Spent)
        ));
        assert_eq!(crypto.verification_stats().proof_checks, after.proof_checks);
        assert!(crypto.verification_stats().hits > after.hits);
        assert_eq!(committed.burned(), 1);
        println!("P1_DISTINCT_VALID_SHARED_NULLIFIER workers={workers} PASS");
    }
}
