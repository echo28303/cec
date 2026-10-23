//! Genuine native component qualification; no network launch or financial operation.
use super::*;
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    recovery_v2::{Candidate, Report},
    swap::Control,
    wire::Phase,
};
use cec_crypto::swap::{SwapBranch, SwapPublicTerms};
use cec_crypto::{FullViewingKey, Scope, SpendInput, SpendingKey, generate_spending_key};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
#[path = "swap_capacity_tests.rs"]
mod capacity;
fn descriptor() -> Vec<u8> {
    let members=(0..4u8).map(|i|json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+60;32]).verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes([i+120;32]).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    cj::encode(&json!({"schema_version":"cec-network-descriptor-v3","protocol_version":0,"epoch":0,"recovery_contract":RECOVERY_V2_CONTRACT,"swap_contract":descriptor::SWAP_CONTRACT,"swap_fee_policy_id_hex":hex::encode([9;32]),"network_nonce_hex":hex::encode([84;32]),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap()
}
fn block(height: u64, seconds: i64, nanos: u32) -> BlockContext {
    BlockContext {
        height,
        time: Some(ConsensusTime { seconds, nanos }),
    }
}
fn certificate(l: &Ledger, p: &[u8], phase: Phase) -> Certificate {
    let tx = cec_crypto::transaction_id(p);
    let votes = (0..l.descriptor().roster().quorum())
        .map(|i| Vote {
            phase,
            tx,
            signer: i as u32,
            signature: SigningKey::from_bytes(&[i as u8 + 1; 32])
                .sign(&l.context().statement(phase, tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    Certificate::collect(&l.context(), l.descriptor().roster(), phase, tx, &votes).unwrap()
}
fn entry(l: &Ledger, p: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(
        &mut out,
        &Receipt::encode(
            p,
            &certificate(l, p, Phase::Reserve),
            &certificate(l, p, Phase::Publish),
        )
        .unwrap(),
    )
    .unwrap();
    out
}
// Authentic consensus report transcripts. Honest durable writer completeness is
// separately covered by store/node tests, not manufactured by this component.
fn reports(l: &Ledger, seal: Id, candidates: &[Candidate]) -> Vec<Report> {
    let r = l.swap_record(&seal).unwrap();
    (0..l.descriptor().roster().quorum())
        .map(|i| {
            let mut report = Report {
                context: l.context(),
                seal_id: seal,
                seal_height: r.first_height,
                scope: r.scope,
                signer: i as u32,
                candidates: if i == 0 {
                    candidates.iter().map(|c| c.id).collect()
                } else {
                    vec![]
                },
                signature: [0; 64],
            };
            report.signature = SigningKey::from_bytes(&[i as u8 + 1; 32])
                .sign(&report.statement().unwrap())
                .to_bytes();
            report
        })
        .collect()
}
fn apply(
    l: &mut Ledger,
    c: &NativeCrypto,
    b: BlockContext,
    entries: &[Vec<u8>],
) -> PreparedCheckpoint {
    let p = l.prepare_with_context(c, b, entries).unwrap();
    let reused = l
        .proposal_candidates_with_context(c, b, entries.to_vec())
        .prepare_selected(&(0..entries.len()).collect::<Vec<_>>())
        .unwrap();
    crate::efficiency_02_tests::assert_equivalent(l, &p, &reused);
    l.activate(&p).unwrap();
    p
}
#[test]
fn descriptor_activation_and_seconds_nanoseconds_boundaries() {
    let raw = descriptor();
    let d = NetworkDescriptor::parse(&raw).unwrap();
    assert!(d.swaps_enabled());
    assert_eq!(d.roster().quorum(), 3);
    let mut old: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    old["schema_version"] = json!("cec-network-descriptor-v2");
    old.as_object_mut().unwrap().remove("swap_contract");
    old.as_object_mut()
        .unwrap()
        .remove("swap_fee_policy_id_hex");
    assert!(
        !NetworkDescriptor::parse(&cj::encode(&old).unwrap())
            .unwrap()
            .swaps_enabled()
    );
    assert!(
        ConsensusTime {
            seconds: -1,
            nanos: 0
        }
        .validate()
        .is_err()
    );
    assert!(
        ConsensusTime {
            seconds: 1,
            nanos: 1_000_000_000
        }
        .validate()
        .is_err()
    );
    assert!(
        ConsensusTime {
            seconds: 199,
            nanos: 999_999_999
        }
        .before_second(200)
    );
    assert!(
        !ConsensusTime {
            seconds: 200,
            nanos: 0
        }
        .before_second(200)
    );
    assert!(
        !ConsensusTime {
            seconds: 150,
            nanos: 1
        }
        .at_or_before_second(150)
    );
    let max = cec_core::block_context::MAX_CONSENSUS_SECONDS;
    assert!(
        ConsensusTime {
            seconds: max as i64,
            nanos: 999_999_999
        }
        .validate()
        .is_ok()
    );
    assert!(
        ConsensusTime {
            seconds: max as i64 + 1,
            nanos: 0
        }
        .validate()
        .is_err()
    );
    assert!(
        !ConsensusTime {
            seconds: max as i64,
            nanos: 0
        }
        .before_second(max)
    );
    assert_eq!(max, cec_crypto::swap::MAX_SWAP_DEADLINE_UNIX_SECONDS);
}
#[test]
#[ignore = "genuine proofs, escrow release and ordinary re-spend; optimized component slot"]
fn genuine_swap_fencing_claim_refund_paged_replay_and_respend() {
    let c = NativeCrypto::new();
    let raw = descriptor();
    let d = NetworkDescriptor::parse(&raw).unwrap();
    let key = generate_spending_key();
    let fvk = FullViewingKey::from(&key);
    let ivk = fvk.to_ivk(Scope::External);
    let artifacts = generate_genesis(
        &c,
        &d,
        &[
            PaymentOutput::new(fvk.address_at(0u32, Scope::External), 100),
            PaymentOutput::new(fvk.address_at(1u32, Scope::External), 100),
        ],
    )
    .unwrap();
    let initial = Ledger::initialize(&c, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    let notes = initial.genesis_entries()[0].trial_decrypt(&ivk);
    let inputs = || {
        notes
            .iter()
            .map(|n| SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                note: n.note.clone(),
                path: initial.tree().witness(n.action_index as u64).unwrap(),
            })
            .collect::<Vec<_>>()
    };
    let terms = SwapPublicTerms {
        context: initial.payment_context(),
        genesis_hash: initial.genesis_hash(),
        capability_version: 1,
        nonce: [5; 32],
        secret_hash: cec_crypto::swap::secret_hash(&[7; 32]),
        expiry_unix_seconds: 200,
        activation_cutoff_unix_seconds: 150,
        minimum_remaining_seconds: 50,
        fee_policy_id: [9; 32],
        private_terms_commitment: [6; 32],
    };
    let mut unreachable = terms.clone();
    unreachable.expiry_unix_seconds = u64::MAX;
    unreachable.activation_cutoff_unix_seconds = u64::MAX - 50;
    assert!(unreachable.encode().is_err());
    let mut boundary = terms.clone();
    boundary.expiry_unix_seconds = cec_core::block_context::MAX_CONSENSUS_SECONDS;
    boundary.activation_cutoff_unix_seconds = boundary.expiry_unix_seconds - 50;
    assert!(boundary.encode().is_ok());
    let bytes = c
        .build_swap_lock(
            &terms,
            &inputs(),
            &[
                PaymentOutput::new(fvk.address_at(2u32, Scope::External), 99),
                PaymentOutput::new(fvk.address_at(3u32, Scope::External), 100),
            ],
            &[
                PaymentOutput::new(fvk.address_at(4u32, Scope::External), 120),
                PaymentOutput::new(fvk.address_at(5u32, Scope::External), 79),
            ],
            initial.tree().root(),
        )
        .unwrap();
    let verified = c
        .verify_swap_lock(
            &bytes,
            &initial.payment_context(),
            &initial.genesis_hash(),
            initial.accepted_roots(),
        )
        .unwrap();
    let seal = Control::Seal { lock: bytes };
    let seal_id = seal.id().unwrap();
    let lock_id = *verified.lock_id();
    assert!(initial.prepare(&c, 1, &[]).is_err());
    let ordinary = c
        .build_payment(
            &initial.payment_context(),
            &inputs(),
            &[PaymentOutput::new(
                fvk.address_at(7u32, Scope::External),
                199,
            )],
            initial.tree().root(),
        )
        .unwrap();
    let recovery = c
        .build_recovery_payment(
            &initial.payment_context(),
            &inputs(),
            &[PaymentOutput::new(
                fvk.address_at(8u32, Scope::External),
                199,
            )],
            initial.tree().root(),
        )
        .unwrap();
    let mut recovery_entry = Vec::new();
    put_bytes(
        &mut recovery_entry,
        &Receipt::encode_recovery(&recovery, &certificate(&initial, &recovery, Phase::Recover))
            .unwrap(),
    )
    .unwrap();
    let hidden_complete_receipt = entry(&initial, &ordinary);
    let mut earlier_recovery = initial.clone();
    let recovery_seal = cec_core::recovery_v2::Control::Seal(cec_core::recovery_v2::Seal {
        context: initial.context(),
        payment: recovery.clone(),
    });
    let recovery_seal_raw = match recovery_seal {
        cec_core::recovery_v2::Control::Seal(s) => s.encode_entry().unwrap(),
        _ => unreachable!(),
    };
    apply(
        &mut earlier_recovery,
        &c,
        block(1, 90, 0),
        &[recovery_seal_raw],
    );
    apply(
        &mut earlier_recovery,
        &c,
        block(2, 100, 0),
        &[seal.encode_entry().unwrap()],
    );
    let guarded = earlier_recovery
        .build_swap_funding(
            &c,
            block(3, 120, 0),
            seal_id,
            reports(&earlier_recovery, seal_id, &[]),
            vec![],
        )
        .unwrap();
    apply(
        &mut earlier_recovery,
        &c,
        block(3, 120, 0),
        &[guarded.encode_entry().unwrap()],
    );
    assert_eq!(
        earlier_recovery.swap_record(&lock_id).unwrap().status,
        SwapStatus::Guarded
    );
    assert_eq!(earlier_recovery.burned(), 0);

    assert!(
        initial
            .prepare_with_context(&c, block(1, 150, 1), &[seal.encode_entry().unwrap()])
            .is_err()
    );
    for branch in [SwapBranch::Claim, SwapBranch::Refund] {
        let path = std::env::temp_dir().join(format!(
            "cec-swap-ledger-{}-{}",
            std::process::id(),
            branch as u8
        ));
        std::fs::create_dir_all(&path).unwrap();
        let mut paged = paged_state::PagedLedger::import_genesis(&path, &initial).unwrap();
        let mut l = initial.clone();
        let apply_both = |l: &mut Ledger,
                          paged: &mut paged_state::PagedLedger,
                          b: BlockContext,
                          entries: &[Vec<u8>]| {
            let p = l.prepare_with_context(&c, b, entries).unwrap();
            let q = paged.prepare_with_context(&c, b, entries).unwrap();
            assert_eq!(p.state_hash(), q.state_hash());
            assert_eq!(p.input_hash(), q.input_hash());
            l.activate(&p).unwrap();
            paged.activate(&q).unwrap();
            let head = paged.descriptor();
            let encoded = head.encode().unwrap();
            let decoded = paged_state::PagedStateDescriptor::decode(&encoded).unwrap();
            *paged = paged_state::PagedLedger::open(&path, &raw, &decoded).unwrap();
            p
        };
        apply_both(
            &mut l,
            &mut paged,
            block(1, 100, 0),
            &[seal.encode_entry().unwrap()],
        );
        assert_eq!(l.tree_size(), initial.tree_size());
        assert_eq!(l.burned(), 0);
        let mut expired = l.clone();
        let expired_funding = expired
            .build_swap_funding(
                &c,
                block(2, 150, 1),
                seal_id,
                reports(&expired, seal_id, &[]),
                vec![],
            )
            .unwrap();
        apply(
            &mut expired,
            &c,
            block(2, 150, 1),
            &[expired_funding.encode_entry().unwrap()],
        );
        assert_eq!(
            expired.swap_record(&lock_id).unwrap().status,
            SwapStatus::Guarded
        );
        assert_eq!(expired.burned(), 0);
        assert_eq!(expired.reserved_swap_leaves(), 0);
        let fund = l
            .build_swap_funding(
                &c,
                block(2, 120, 0),
                seal_id,
                reports(&l, seal_id, &[]),
                vec![],
            )
            .unwrap();
        let fund_raw = fund.encode_entry().unwrap();
        let mut conflicting = vec![fund_raw.clone(), hidden_complete_receipt.clone()];
        conflicting.sort_by_key(|raw| l.entry_id(raw).unwrap());
        assert!(
            l.validate_checkpoint_entry_with_context(&c, block(2, 120, 0), &fund_raw)
                .is_ok()
        );
        assert!(
            l.validate_checkpoint_entry_with_context(
                &c,
                block(2, 120, 0),
                &hidden_complete_receipt
            )
            .is_ok()
        );
        assert!(matches!(
            l.prepare_with_context(&c, block(2, 120, 0), &conflicting),
            Err(LedgerError::Spent)
        ));
        let ordinary_headroom =
            2 * crate::recovery_v2::ordinary_limit(initial.tree_size(), l.descriptor().roster())
                .unwrap();
        let max_locks = ((TREE_CAPACITY - l.tree_size() - ordinary_headroom) / 2) as usize;
        assert!(
            l.checkpoint_capacity_with_swap_locks(0, 0, false, max_locks)
                .is_ok()
        );
        assert!(matches!(
            l.checkpoint_capacity_with_swap_locks(0, 0, false, max_locks + 1),
            Err(LedgerError::Capacity)
        ));
        assert!(matches!(
            l.checkpoint_capacity_with_swap_locks(1, 0, true, max_locks),
            Err(LedgerError::Capacity)
        ));
        let checked_fund = l
            .validate_checkpoint_entry_with_context(&c, block(2, 120, 0), &fund_raw)
            .unwrap();
        assert_eq!(checked_fund.seal_id(), Some(seal_id));
        // A different valid quorum changes the control bytes, but never the
        // escrow work identity or the one-time spend/fee effect.
        let mut alternate_fund = match fund.clone() {
            Control::Fund { resolution } => resolution,
            _ => unreachable!(),
        };
        for report in &mut alternate_fund.reports {
            report.signer += 1;
            report.signature = SigningKey::from_bytes(&[report.signer as u8 + 1; 32])
                .sign(&report.statement().unwrap())
                .to_bytes();
        }
        let alternate_fund = Control::Fund {
            resolution: alternate_fund,
        }
        .encode_entry()
        .unwrap();
        let alternate_checked = l
            .validate_checkpoint_entry_with_context(&c, block(2, 120, 0), &alternate_fund)
            .unwrap();
        assert_ne!(alternate_checked.entry_id(), checked_fund.entry_id());
        assert_eq!(alternate_checked.seal_id(), Some(seal_id));
        let mut duplicate_funds = vec![fund_raw.clone(), alternate_fund];
        duplicate_funds.sort_by_key(|raw| l.entry_id(raw).unwrap());
        assert!(matches!(
            l.prepare_with_context(&c, block(2, 120, 0), &duplicate_funds),
            Err(LedgerError::Spent)
        ));
        assert!(matches!(
            paged.prepare_with_context(&c, block(2, 120, 0), &duplicate_funds),
            Err(LedgerError::Spent)
        ));
        assert_eq!(paged.state_hash(), l.state_hash());
        assert_eq!(l.burned(), 0);
        // Query aliases do not grant Fund authority or a second work identity.
        let mut alias_fund = match fund.clone() {
            Control::Fund { resolution } => resolution,
            _ => unreachable!(),
        };
        alias_fund.seal_id = lock_id;
        for report in &mut alias_fund.reports {
            report.seal_id = lock_id;
            report.signature = SigningKey::from_bytes(&[report.signer as u8 + 1; 32])
                .sign(&report.statement().unwrap())
                .to_bytes();
        }
        let alias_fund = Control::Fund {
            resolution: alias_fund,
        }
        .encode_entry()
        .unwrap();
        assert!(
            l.validate_checkpoint_entry_with_context(&c, block(2, 120, 0), &alias_fund)
                .is_err()
        );
        assert!(
            paged
                .prepare_with_context(&c, block(2, 120, 0), &[alias_fund])
                .is_err()
        );
        assert!(
            l.build_swap_funding(
                &c,
                block(2, 120, 0),
                lock_id,
                reports(&l, seal_id, &[]),
                vec![]
            )
            .is_err()
        );
        apply_both(&mut l, &mut paged, block(2, 120, 0), &[fund_raw]);
        assert_eq!(l.burned(), 1);
        assert_eq!(l.reserved_swap_leaves(), 2);
        assert_eq!(l.tree_size(), initial.tree_size());
        for nf in verified.nullifiers() {
            assert_eq!(l.spends().get(nf), Some(&lock_id));
        }
        assert!(l.validate_entry(&c, &entry(&l, &ordinary)).is_err());
        assert!(l.validate_entry(&c, &recovery_entry).is_err());
        let mut corrupt = l.clone();
        let mut record = corrupt.swap_record(&lock_id).unwrap().clone();
        record.lock[500] ^= 1;
        corrupt.state.swaps.insert(record.seal_id, record);
        assert!(
            corrupt
                .prepare_with_context(
                    &c,
                    block(3, 200, 0),
                    &[Control::Refund { lock_id }.encode_entry().unwrap()]
                )
                .is_err()
        );
        let claim = Control::Claim {
            lock_id,
            secret: [7; 32],
        };
        let refund = Control::Refund { lock_id };
        assert_ne!(lock_id, seal_id);
        // Only an explicitly typed query accepts both identities. Terminal
        // authority is the exact lock ID, and all controls share one seal work key.
        assert_eq!(
            l.swap_record(&lock_id).unwrap().seal_id,
            l.swap_record(&seal_id).unwrap().seal_id
        );
        let alias_claim = Control::Claim {
            lock_id: seal_id,
            secret: [7; 32],
        };
        let alias_refund = Control::Refund { lock_id: seal_id };
        for (control, time) in [
            (&claim, block(3, 199, 999_999_999)),
            (&refund, block(3, 200, 0)),
        ] {
            let checked = l
                .validate_checkpoint_entry_with_context(&c, time, &control.encode_entry().unwrap())
                .unwrap();
            assert_eq!(checked.seal_id(), Some(seal_id));
            // The fold itself also refuses repeated escrow mutation even if
            // an internal caller skips the checkpoint work-set check.
            let entry = control.encode_entry().unwrap();
            let mut view = state_view::MemoryView { ledger: &l };
            let mut evaluator = state_view::Evaluator::new(&mut view, &d, initial.context())
                .with_block_context(time);
            let checked = evaluator.validate_checkpoint_entry(&c, &entry).unwrap();
            let mut effects = state_view::Overlay::default();
            evaluator.fold(&mut effects, &checked, 3, 0).unwrap();
            assert!(matches!(
                evaluator.fold(&mut effects, &checked, 3, 1),
                Err(LedgerError::Spent)
            ));
            assert_eq!(effects.commitments.len(), 2);
            let mut evaluator = state_view::Evaluator::new(&mut paged, &d, initial.context())
                .with_block_context(time);
            let checked = evaluator.validate_checkpoint_entry(&c, &entry).unwrap();
            let mut effects = state_view::Overlay::default();
            evaluator.fold(&mut effects, &checked, 3, 0).unwrap();
            assert!(matches!(
                evaluator.fold(&mut effects, &checked, 3, 1),
                Err(LedgerError::Spent)
            ));
            assert_eq!(effects.commitments.len(), 2);
        }
        for (control, time) in [
            (&alias_claim, block(3, 199, 999_999_999)),
            (&alias_refund, block(3, 200, 0)),
        ] {
            let entry = control.encode_entry().unwrap();
            assert!(matches!(
                l.validate_checkpoint_entry_with_context(&c, time, &entry),
                Err(LedgerError::Core(cec_core::Error::InvalidState))
            ));
            let mut evaluator = state_view::Evaluator::new(&mut paged, &d, initial.context())
                .with_block_context(time);
            assert!(matches!(
                evaluator.validate_checkpoint_entry(&c, &entry),
                Err(LedgerError::Core(cec_core::Error::InvalidState))
            ));
        }
        for (controls, time) in [
            ([&claim, &alias_claim], block(3, 199, 999_999_999)),
            ([&refund, &alias_refund], block(3, 200, 0)),
            ([&claim, &alias_refund], block(3, 199, 999_999_999)),
            ([&alias_claim, &refund], block(3, 200, 0)),
            ([&claim, &refund], block(3, 200, 0)),
            ([&claim, &claim], block(3, 199, 999_999_999)),
            ([&refund, &refund], block(3, 200, 0)),
        ] {
            let mut entries = controls
                .iter()
                .map(|c| c.encode_entry().unwrap())
                .collect::<Vec<_>>();
            entries.sort_by_key(|raw| l.entry_id(raw).unwrap());
            assert!(l.prepare_with_context(&c, time, &entries).is_err());
            assert!(paged.prepare_with_context(&c, time, &entries).is_err());
            assert_eq!(l.tree_size(), initial.tree_size());
            assert_eq!(paged.tree_size(), initial.tree_size());
            assert_eq!(paged.state_hash(), l.state_hash());
            assert_eq!(l.swap_record(&lock_id).unwrap().status, SwapStatus::Active);
            assert_eq!(paged.swap_release_count(), 0);
        }
        assert!(
            l.prepare_with_context(&c, block(3, 200, 0), &[claim.encode_entry().unwrap()])
                .is_err()
        );
        assert!(
            l.prepare_with_context(
                &c,
                block(3, 199, 999_999_999),
                &[refund.encode_entry().unwrap()]
            )
            .is_err()
        );
        assert!(l.prepare_with_context(&c, block(3, 119, 0), &[]).is_err());
        let a = l.prepare_with_context(&c, block(3, 180, 0), &[]).unwrap();
        let b = l.prepare_with_context(&c, block(3, 181, 0), &[]).unwrap();
        assert_ne!(a.input_hash(), b.input_hash());
        assert_ne!(a.state_hash(), b.state_hash());
        let (resolution, time) = if branch == SwapBranch::Claim {
            (claim, block(3, 199, 999_999_999))
        } else {
            (refund, block(3, 200, 0))
        };
        apply_both(
            &mut l,
            &mut paged,
            time,
            &[resolution.encode_entry().unwrap()],
        );
        assert_eq!(l.burned(), 1);
        assert_eq!(l.reserved_swap_leaves(), 0);
        assert_eq!(l.tree_size(), initial.tree_size() + 2);
        for cm in verified.commitments(branch) {
            assert!(l.commitments().iter().any(|x| *x == cm));
        }
        let other = if branch == SwapBranch::Claim {
            SwapBranch::Refund
        } else {
            SwapBranch::Claim
        };
        for cm in verified.commitments(other) {
            assert!(!l.commitments().iter().any(|x| *x == cm));
        }
        assert!(
            l.prepare_with_context(&c, block(4, 201, 0), &[resolution.encode_entry().unwrap()])
                .is_err()
        );
        let first = l.swap_record(&lock_id).unwrap().first_position.unwrap();
        let received = verified.trial_decrypt(branch, &ivk);
        assert_eq!(received.len(), 2);
        let spends = received
            .iter()
            .map(|n| SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                note: n.note.clone(),
                path: l.tree().witness(first + n.action_index as u64).unwrap(),
            })
            .collect::<Vec<_>>();
        let payment = c
            .build_payment(
                &l.payment_context(),
                &spends,
                &[PaymentOutput::new(
                    fvk.address_at(6u32, Scope::External),
                    198,
                )],
                l.tree().root(),
            )
            .unwrap();
        let out = entry(&l, &payment);
        apply_both(&mut l, &mut paged, block(4, 201, 0), &[out]);
        assert_eq!(l.burned(), 2);
        assert_eq!(l.tree_size(), initial.tree_size() + 4);
        assert_eq!(paged.swap_release_count(), 1);
        let release = paged.swap_release(0).unwrap();
        assert_eq!(release.lock_id, lock_id);
        assert_eq!(release.seal_id, seal_id);
        assert_eq!(release.height, 3);
        assert_eq!(release.index, 0);
        assert_eq!(release.first_position, initial.tree_size());
        assert_eq!(release.branch, branch);
        assert_eq!(release.lock, verified.bytes());
        assert!(paged.swap_release(1).is_err());
        assert_eq!(l.swap_record(&lock_id).unwrap().resolution_index, Some(0));
        drop(paged);
        std::fs::remove_dir_all(&path).unwrap();
    }
    // A protected partial durable Publish intent carries the genuine Reserve
    // candidate, even when no final receipt has been assembled/delivered.
    let candidate = Candidate {
        id: cec_crypto::transaction_id(&ordinary),
        payment: ordinary.clone(),
        reserve: certificate(&initial, &ordinary, Phase::Reserve),
    };
    let mut protected = initial.clone();
    apply(
        &mut protected,
        &c,
        block(1, 100, 0),
        &[seal.encode_entry().unwrap()],
    );
    let rs = reports(&protected, seal_id, &[candidate.clone()]);
    let funding = protected
        .build_swap_funding(&c, block(2, 120, 0), seal_id, rs, vec![candidate])
        .unwrap();
    apply(
        &mut protected,
        &c,
        block(2, 120, 0),
        &[funding.encode_entry().unwrap()],
    );
    assert_eq!(
        protected.swap_record(&lock_id).unwrap().status,
        SwapStatus::OrdinarySelected
    );
    assert_eq!(protected.reserved_swap_leaves(), 0);
    assert_eq!(protected.burned(), 1);
    assert_eq!(protected.tree_size(), initial.tree_size() + 2);
    let mut delayed = initial.clone();
    apply(
        &mut delayed,
        &c,
        block(1, 100, 0),
        &[seal.encode_entry().unwrap()],
    );
    apply(
        &mut delayed,
        &c,
        block(2, 110, 0),
        &[hidden_complete_receipt],
    );
    let candidate = Candidate {
        id: cec_crypto::transaction_id(&ordinary),
        payment: ordinary.clone(),
        reserve: certificate(&initial, &ordinary, Phase::Reserve),
    };
    let funding = delayed
        .build_swap_funding(
            &c,
            block(3, 120, 0),
            seal_id,
            reports(&delayed, seal_id, &[candidate.clone()]),
            vec![candidate],
        )
        .unwrap();
    apply(
        &mut delayed,
        &c,
        block(3, 120, 0),
        &[funding.encode_entry().unwrap()],
    );
    assert_eq!(
        delayed.swap_record(&lock_id).unwrap().status,
        SwapStatus::Guarded
    );
    assert_eq!(delayed.burned(), 1);
    assert_eq!(delayed.reserved_swap_leaves(), 0);
}

#[test]
#[ignore = "M01 genuine 1/2/4 simultaneously open escrows; sequential proof construction; explicit measurement slot"]
fn genuine_open_swap_concurrency_measurement() {
    use std::{
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        time::Instant,
    };
    fn storage(path: &std::path::Path) -> (u64, u64) {
        let mut totals = (0, 0);
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let m = std::fs::symlink_metadata(entry.path()).unwrap();
            assert!(!m.file_type().is_symlink());
            let bytes = if m.is_dir() {
                storage(&entry.path())
            } else {
                (m.len(), m.blocks() * 512)
            };
            totals.0 += bytes.0;
            totals.1 += bytes.1;
        }
        totals
    }
    fn retain(path: &std::path::Path, bytes: &[u8]) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
    }
    let started = Instant::now();
    let c = NativeCrypto::checked_new().unwrap();
    let startup_seconds = started.elapsed().as_secs_f64();
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/swap-s2-measure");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .unwrap();
    let root = root.join(format!(
        "m01-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let root = root.canonicalize().unwrap();
    println!(
        "M01_SCOPE simultaneous_open_escrows=1,2,4 proving=sequential native_startup_seconds={startup_seconds:.6} storage=paged_public_indices root={}",
        root.display()
    );
    for count in [1usize, 2, 4] {
        let mut value: serde_json::Value = serde_json::from_slice(&descriptor()).unwrap();
        use sha2::Digest;
        let nonce: [u8; 32] =
            sha2::Sha256::digest(Keypair::generate_ed25519().public().encode_protobuf()).into();
        value["network_nonce_hex"] = json!(hex::encode(nonce));
        // Each measured signing experiment has fresh validator keys as well
        // as fresh native wallet/network/genesis identities.
        let signers = (0..4)
            .map(|_| SigningKey::from_bytes(&generate_spending_key().to_bytes()))
            .collect::<Vec<_>>();
        for (row, signer) in value["roster"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(&signers)
        {
            row["cec_public_key_hex"] = json!(hex::encode(signer.verifying_key().to_bytes()));
            row["comet_public_key_hex"] = json!(hex::encode(
                SigningKey::from_bytes(&generate_spending_key().to_bytes())
                    .verifying_key()
                    .to_bytes()
            ));
            row["transport_peer_id"] = json!(
                Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
                    .to_string()
            );
        }
        let raw = cj::encode(&value).unwrap();
        let d = NetworkDescriptor::parse(&raw).unwrap();
        let key = generate_spending_key();
        let fvk = FullViewingKey::from(&key);
        let before = Instant::now();
        let genesis = generate_genesis(
            &c,
            &d,
            &(0..2 * count as u32)
                .map(|i| PaymentOutput::new(fvk.address_at(i, Scope::External), 100))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut l = Ledger::initialize(&c, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        let genesis_spent_count = l.spends().len();
        let genesis_seconds = before.elapsed().as_secs_f64();
        let notes = l
            .genesis_entries()
            .iter()
            .enumerate()
            .flat_map(|(bundle, entry)| {
                entry
                    .trial_decrypt(&fvk.to_ivk(Scope::External))
                    .into_iter()
                    .map(move |n| (bundle as u64 * 2 + n.action_index as u64, n))
            })
            .collect::<Vec<_>>();
        assert_eq!(notes.len(), 2 * count);
        let directory = root.join(count.to_string());
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let pages = directory.join("pages");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&pages)
            .unwrap();
        let public = directory.join("public-inputs");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&public)
            .unwrap();
        retain(&public.join("descriptor.json"), &raw);
        retain(&public.join("genesis.json"), &genesis.metadata);
        retain(&public.join("genesis.bin"), &genesis.bundles);
        let mut paged = paged_state::PagedLedger::import_genesis(&pages, &l).unwrap();
        retain(
            &public.join("head-0.json"),
            &paged.descriptor().encode().unwrap(),
        );
        let initial_storage = storage(&pages);
        let before = Instant::now();
        let mut locks = Vec::new();
        for i in 0..count {
            let terms = SwapPublicTerms {
                context: l.payment_context(),
                genesis_hash: l.genesis_hash(),
                capability_version: 1,
                nonce: [i as u8 + 1; 32],
                secret_hash: cec_crypto::swap::secret_hash(&[i as u8 + 7; 32]),
                expiry_unix_seconds: 200,
                activation_cutoff_unix_seconds: 150,
                minimum_remaining_seconds: 50,
                fee_policy_id: [9; 32],
                private_terms_commitment: [i as u8 + 20; 32],
            };
            let inputs = notes[i * 2..i * 2 + 2]
                .iter()
                .map(|(position, n)| SpendInput {
                    spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                    note: n.note.clone(),
                    path: l.tree().witness(*position).unwrap(),
                })
                .collect::<Vec<_>>();
            let output = |offset, amount| {
                PaymentOutput::new(
                    fvk.address_at(100 + i as u32 * 4 + offset, Scope::External),
                    amount,
                )
            };
            locks.push(
                c.build_swap_lock(
                    &terms,
                    &inputs,
                    &[output(0, 99), output(1, 100)],
                    &[output(2, 120), output(3, 79)],
                    l.tree().root(),
                )
                .unwrap(),
            );
        }
        let proving_seconds = before.elapsed().as_secs_f64();
        let lock_bytes = locks.iter().map(Vec::len).sum::<usize>();
        assert_eq!(lock_bytes, count * cec_crypto::swap::SWAP_LOCK_BYTES);
        for (i, lock) in locks.iter().enumerate() {
            retain(&public.join(format!("lock-{i}.bin")), lock);
        }
        let verifier_process = m01_verifier_process(&public, count);
        let before = Instant::now();
        let verified = locks
            .iter()
            .map(|bytes| {
                c.verify_swap_lock(
                    bytes,
                    &l.payment_context(),
                    &l.genesis_hash(),
                    l.accepted_roots(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let direct_verification_seconds = before.elapsed().as_secs_f64();
        let seals = locks
            .into_iter()
            .map(|lock| Control::Seal { lock })
            .collect::<Vec<_>>();
        let mut stages = Vec::new();
        let mut batch_settlement = serde_json::Value::Null;
        for height in 1..=3 {
            let context = block(height, [100, 120, 180][height as usize - 1], 0);
            let before = Instant::now();
            let mut entries = match height {
                1 => seals
                    .iter()
                    .map(|s| s.encode_entry().unwrap())
                    .collect::<Vec<_>>(),
                2 => seals
                    .iter()
                    .map(|s| {
                        let id = s.id().unwrap();
                        let record = l.swap_record(&id).unwrap();
                        let reports = signers
                            .iter()
                            .take(d.roster().quorum())
                            .enumerate()
                            .map(|(i, key)| {
                                let mut r = Report {
                                    context: l.context(),
                                    seal_id: id,
                                    seal_height: record.first_height,
                                    scope: record.scope,
                                    signer: i as u32,
                                    candidates: vec![],
                                    signature: [0; 64],
                                };
                                r.signature = key.sign(&r.statement().unwrap()).to_bytes();
                                r
                            })
                            .collect();
                        l.build_swap_funding(&c, context, id, reports, vec![])
                            .unwrap()
                            .encode_entry()
                            .unwrap()
                    })
                    .collect(),
                _ => verified
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        Control::Claim {
                            lock_id: *v.lock_id(),
                            secret: [i as u8 + 7; 32],
                        }
                        .encode_entry()
                        .unwrap()
                    })
                    .collect(),
            };
            entries.sort_by_key(|e| l.entry_id(e).unwrap());
            let entry_assembly_seconds = before.elapsed().as_secs_f64();
            let mut encoded_entries = Vec::new();
            for entry in &entries {
                put_bytes(&mut encoded_entries, entry).unwrap();
            }
            retain(
                &public.join(format!("entries-{height}.bin")),
                &encoded_entries,
            );
            let before = Instant::now();
            let p = l.prepare_with_context(&c, context, &entries).unwrap();
            let memory_prepare_seconds = before.elapsed().as_secs_f64();
            let before = Instant::now();
            let q = paged.prepare_with_context(&c, context, &entries).unwrap();
            let paged_prepare_seconds = before.elapsed().as_secs_f64();
            assert_eq!(p.state_hash(), q.state_hash());
            assert_eq!(p.input_hash(), q.input_hash());
            let before = Instant::now();
            l.activate(&p).unwrap();
            let memory_activate_seconds = before.elapsed().as_secs_f64();
            let before = Instant::now();
            paged.activate(&q).unwrap();
            let head = paged.descriptor();
            paged = paged_state::PagedLedger::open(&pages, &raw, &head).unwrap();
            let paged_activate_reopen_seconds = before.elapsed().as_secs_f64();
            retain(
                &public.join(format!("head-{height}.json")),
                &head.encode().unwrap(),
            );
            assert_eq!(paged.state_hash(), l.state_hash());
            assert_eq!(
                l.tree_size(),
                if height == 3 {
                    4 * count as u64
                } else {
                    2 * count as u64
                }
            );
            assert_eq!(
                l.reserved_swap_leaves(),
                if height == 2 { 2 * count as u64 } else { 0 }
            );
            assert_eq!(l.burned(), if height == 1 { 0 } else { count as u128 });
            assert_eq!(
                l.spends().len() - genesis_spent_count,
                if height == 1 { 0 } else { 2 * count }
            );
            for v in &verified {
                if height >= 2 {
                    for nf in v.nullifiers() {
                        assert_eq!(l.spends().get(nf), Some(v.lock_id()));
                    }
                }
            }
            if height == 3 {
                let memory_seconds = memory_prepare_seconds + memory_activate_seconds;
                let paged_seconds = paged_prepare_seconds + paged_activate_reopen_seconds;
                assert!(memory_seconds > 0.0 && paged_seconds > 0.0);
                assert_eq!(entries.len(), count);
                assert_eq!(l.swap_records().len(), count);
                assert!(
                    l.swap_records()
                        .values()
                        .all(|r| r.status == SwapStatus::Claimed)
                );
                batch_settlement = json!({
                    "scope":"native ledger terminal batch; controls queued together; excludes assembly, setup/proving, RPC and chain waiting",
                    "resolved_escrows":count,
                    "memory_prepare_activate_seconds":memory_seconds,
                    "memory_resolved_escrows_per_second":count as f64 / memory_seconds,
                    "paged_prepare_activate_reopen_seconds":paged_seconds,
                    "paged_resolved_escrows_per_second":count as f64 / paged_seconds,
                    "sampler_or_worker_overlaps_terminal_batch":false,
                    "production_or_end_to_end_throughput":false
                });
            }
            let current = storage(&pages);
            stages.push(json!({"height":height,"entry_bytes":entries.iter().map(Vec::len).sum::<usize>(),"entry_assembly_seconds":entry_assembly_seconds,"spent_nullifier_growth":l.spends().len()-genesis_spent_count,
                "memory_prepare_seconds":memory_prepare_seconds,"paged_prepare_seconds":paged_prepare_seconds,
                "memory_activate_seconds":memory_activate_seconds,"paged_activate_reopen_seconds":paged_activate_reopen_seconds,
                "logical_storage_bytes":current.0,"allocated_storage_bytes":current.1,
                "swap_record_bytes":l.swap_records().values().map(|r|r.encode().unwrap().len()).sum::<usize>()}));
        }
        assert_eq!(l.committed_swap_releases().count(), count);
        assert_eq!(paged.swap_release_count(), count as u64);
        for i in 0..count {
            assert!(paged.swap_release(i as u64).is_ok());
        }
        assert!(paged.swap_release(count as u64).is_err());
        for v in &verified {
            for cm in v.commitments(SwapBranch::Refund) {
                assert!(!l.commitments().iter().any(|c| *c == cm));
            }
        }
        let retry = Control::Claim {
            lock_id: *verified[0].lock_id(),
            secret: [7; 32],
        }
        .encode_entry()
        .unwrap();
        assert!(
            l.prepare_with_context(&c, block(4, 181, 0), &[retry.clone()])
                .is_err()
        );
        assert!(
            paged
                .prepare_with_context(&c, block(4, 181, 0), &[retry])
                .is_err()
        );
        println!(
            "M01_RESULT {}",
            json!({"open_swaps":count,"branch_proofs":2*count,"genesis_seconds":genesis_seconds,
            "proving_seconds":proving_seconds,"direct_verification_seconds":direct_verification_seconds,"lock_bytes":lock_bytes,
            "initial_logical_storage_bytes":initial_storage.0,"initial_allocated_storage_bytes":initial_storage.1,
            "stages":stages,"batch_settlement":batch_settlement,"verifier_process":verifier_process,
            "proving_concurrency":1,"verification":"direct native swap verifier; no warmed swap token cache"})
        );
    }
}

#[test]
#[ignore = "CEC21 retained genuine public fixture; explicit legacy capability component"]
fn legacy_disabled_controls_reject_all_swap_variants() {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let crypto = NativeCrypto::checked_new().unwrap();
    let public =
        std::path::PathBuf::from(std::env::var_os("CEC_S2_LEGACY_PUBLIC_FIXTURE_ROOT").unwrap());
    let native = Ledger::initialize(
        &crypto,
        &std::fs::read(public.join("descriptor.json")).unwrap(),
        &std::fs::read(public.join("genesis.json")).unwrap(),
        &std::fs::read(public.join("genesis.bin")).unwrap(),
    )
    .unwrap();
    let source_seal = std::fs::read(public.join("seal-active.bin")).unwrap();
    let Control::Seal { lock } = Control::decode_entry(
        &source_seal,
        &native.context(),
        native.descriptor().roster(),
        10000,
        1048576,
        cec_crypto::swap::SWAP_LOCK_BYTES,
    )
    .unwrap() else {
        panic!("retained genuine seal required");
    };
    let verified = crypto
        .verify_swap_lock(
            &lock,
            &native.payment_context(),
            &native.genesis_hash(),
            &[native.tree().root().to_bytes()],
        )
        .unwrap();
    let lock_id = *verified.lock_id();
    let scope = *verified.nullifiers();
    let parent =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/swap-legacy-tests");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "legacy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let root = root.canonicalize().unwrap();
    for version in 0..=2 {
        let mut value: serde_json::Value = serde_json::from_slice(&descriptor()).unwrap();
        value["schema_version"] = json!(format!("cec-network-descriptor-v{version}"));
        value.as_object_mut().unwrap().remove("swap_contract");
        value
            .as_object_mut()
            .unwrap()
            .remove("swap_fee_policy_id_hex");
        match version {
            0 => {
                value.as_object_mut().unwrap().remove("recovery_contract");
            }
            1 => {
                value["recovery_contract"] = json!(descriptor::RECOVERY_CONTRACT);
            }
            _ => {
                value["recovery_contract"] = json!(descriptor::RECOVERY_V2_CONTRACT);
            }
        }
        // Fresh test identities sign only structural adversarial reports. They
        // do not assert honest Publish completeness or native monetary authority.
        let signers = (0..4)
            .map(|_| SigningKey::from_bytes(&generate_spending_key().to_bytes()))
            .collect::<Vec<_>>();
        for (row, signer) in value["roster"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(&signers)
        {
            row["cec_public_key_hex"] = json!(hex::encode(signer.verifying_key().to_bytes()));
            row["comet_public_key_hex"] = json!(hex::encode(
                SigningKey::from_bytes(&generate_spending_key().to_bytes())
                    .verifying_key()
                    .to_bytes()
            ));
            row["transport_peer_id"] = json!(
                Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
                    .to_string()
            );
        }
        value["network_nonce_hex"] = json!(hex::encode(sha2::Sha256::digest(
            Keypair::generate_ed25519().public().encode_protobuf()
        )));
        let raw = cj::encode(&value).unwrap();
        let d = NetworkDescriptor::parse(&raw).unwrap();
        assert!(!d.swaps_enabled());
        let genesis = generate_genesis(&crypto, &d, &[]).unwrap();
        assert_eq!(genesis.bundles, 0u32.to_le_bytes()); // No new proof construction.
        let mut legacy =
            Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        let reports = signers[..d.roster().quorum()]
            .iter()
            .enumerate()
            .map(|(i, signer)| {
                let mut report = Report {
                    context: legacy.context(),
                    seal_id: seal_id(&source_seal),
                    seal_height: 1,
                    scope,
                    signer: i as u32,
                    candidates: vec![],
                    signature: [0; 64],
                };
                report.signature = signer.sign(&report.statement().unwrap()).to_bytes();
                report
            })
            .collect();
        let fund = Control::Fund {
            resolution: cec_core::recovery_v2::Resolve {
                context: legacy.context(),
                seal_id: seal_id(&source_seal),
                reports,
                candidates: vec![],
                selected: vec![lock_id],
                disposition: cec_core::recovery_v2::Disposition::RecoverySelected,
            },
        };
        let controls = [
            Control::Seal { lock: lock.clone() },
            fund,
            Control::Claim {
                lock_id,
                secret: [7; 32],
            },
            Control::Refund { lock_id },
        ];
        let entries = controls
            .iter()
            .map(|control| control.encode_entry().unwrap())
            .collect::<Vec<_>>();
        for (control, entry) in controls.iter().zip(&entries) {
            assert_eq!(
                &Control::decode_entry(
                    entry,
                    &legacy.context(),
                    d.roster(),
                    10000,
                    1048576,
                    cec_crypto::swap::SWAP_LOCK_BYTES
                )
                .unwrap(),
                control
            );
        }
        let directory = root.join(format!("v{version}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        for (name, bytes) in [
            ("descriptor.json", raw.as_slice()),
            ("genesis.json", genesis.metadata.as_slice()),
        ] {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(directory.join(name))
                .unwrap();
            f.write_all(bytes).unwrap();
            f.sync_all().unwrap();
        }
        let pages = directory.join("pages");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&pages)
            .unwrap();
        let mut paged = paged_state::PagedLedger::import_genesis(&pages, &legacy).unwrap();
        let mut replay = legacy.clone();
        for height in 1..=2 {
            let original_hash = legacy.state_hash();
            let original_head = paged.descriptor().encode().unwrap();
            for entry in &entries {
                assert!(matches!(
                    legacy.validate_checkpoint_entry_with_context(
                        &crypto,
                        BlockContext::legacy(height),
                        entry
                    ),
                    Err(LedgerError::Core(cec_core::Error::InvalidState))
                ));
                assert!(matches!(
                    legacy.prepare(&crypto, height, &[entry.clone()]),
                    Err(LedgerError::Core(cec_core::Error::InvalidState))
                ));
                assert!(matches!(
                    paged.validate_checkpoint_entry(&crypto, entry),
                    Err(LedgerError::Core(cec_core::Error::InvalidState))
                ));
                assert!(matches!(
                    paged.prepare(&crypto, height, &[entry.clone()]),
                    Err(LedgerError::Core(cec_core::Error::InvalidState))
                ));
                assert_eq!(legacy.state_hash(), original_hash);
                assert_eq!(paged.descriptor().encode().unwrap(), original_head);
                assert_eq!(legacy.burned(), 0);
                assert_eq!(legacy.tree_size(), 0);
                assert!(legacy.spends().is_empty());
                assert!(legacy.swap_records().is_empty());
                assert_eq!(legacy.reserved_swap_leaves(), 0);
                assert_eq!(paged.swap_release_count(), 0);
            }
            let ordinary = legacy.prepare(&crypto, height, &[]).unwrap();
            let ordinary_paged = paged.prepare(&crypto, height, &[]).unwrap();
            let ordinary_replay = replay.prepare(&crypto, height, &[]).unwrap();
            assert_eq!(ordinary.block_context(), BlockContext::legacy(height));
            assert_eq!(ordinary.state_hash(), ordinary_paged.state_hash());
            assert_eq!(ordinary.state_hash(), ordinary_replay.state_hash());
            assert_eq!(ordinary.input_hash(), ordinary_paged.input_hash());
            legacy.activate(&ordinary).unwrap();
            paged.activate(&ordinary_paged).unwrap();
            replay.activate(&ordinary_replay).unwrap();
            let head =
                paged_state::PagedStateDescriptor::decode(&paged.descriptor().encode().unwrap())
                    .unwrap();
            paged = paged_state::PagedLedger::open(&pages, &raw, &head).unwrap();
            assert_eq!(paged.state_hash(), legacy.state_hash());
            assert_eq!(replay.state_hash(), legacy.state_hash());
        }
    }
    println!(
        "CEC21_COMPONENT_PASS legacy_schemas=3 decoded_control_types=4 decoded_controls=12 admission_prepare_refusals=96 valid_legacy_checkpoints=6 fresh_proofs=0 root={}",
        root.display()
    );
    fn seal_id(raw: &[u8]) -> Id {
        cec_core::wire::hash("SWAP-CONTROL-v1", &[raw]).unwrap()
    }
}

// M01 resource worker uses only retained public genesis/lock bytes. Its profile
// initialization and genesis validation are separately timed loading work; it
// constructs no fixture genesis or swap branch proofs and runs no network.
fn m01_verifier_process(public: &std::path::Path, count: usize) -> serde_json::Value {
    use std::{
        os::unix::fs::OpenOptionsExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    assert!(matches!(count, 1 | 2 | 4));
    let log = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(public.join("verifier-worker.log"))
        .unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "swap_tests::genuine_m01_verifier_resource_worker",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_M01_VERIFY_PUBLIC", public)
        .env("CEC_M01_VERIFY_COUNT", count.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success(),
                "M01 verifier worker failed; retained worker log"
            );
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("M01 verifier worker deadline; retained worker log");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    serde_json::from_slice(&std::fs::read(public.join("verifier-memory.json")).unwrap()).unwrap()
}

#[test]
#[ignore = "M01 bounded retained-public verifier worker; only invoked by explicit measurement parent"]
fn genuine_m01_verifier_resource_worker() {
    use std::{
        io::Write,
        os::unix::fs::OpenOptionsExt,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    fn memory() -> (u64, u64) {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let value = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        (value("VmRSS:"), value("VmHWM:"))
    }
    let public = std::path::PathBuf::from(std::env::var_os("CEC_M01_VERIFY_PUBLIC").unwrap());
    let count = std::env::var("CEC_M01_VERIFY_COUNT")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!(matches!(count, 1 | 2 | 4));
    let started = Instant::now();
    let c = NativeCrypto::checked_new().unwrap();
    let initialization_seconds = started.elapsed().as_secs_f64();
    let before = Instant::now();
    let l = Ledger::initialize(
        &c,
        &std::fs::read(public.join("descriptor.json")).unwrap(),
        &std::fs::read(public.join("genesis.json")).unwrap(),
        &std::fs::read(public.join("genesis.bin")).unwrap(),
    )
    .unwrap();
    let locks = (0..count)
        .map(|i| std::fs::read(public.join(format!("lock-{i}.bin"))).unwrap())
        .collect::<Vec<_>>();
    assert!(
        locks
            .iter()
            .all(|b| b.len() == cec_crypto::swap::SWAP_LOCK_BYTES)
    );
    let loading_genesis_validation_seconds = before.elapsed().as_secs_f64();
    let baseline = memory();
    let stop = Arc::new(AtomicBool::new(false));
    let done = stop.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let sampler = std::thread::spawn(move || {
        let mut maximum = memory().0;
        let mut samples = 1u64;
        ready_tx.send(()).unwrap();
        while !done.load(Ordering::Acquire) {
            maximum = maximum.max(memory().0);
            samples += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        (maximum.max(memory().0), samples + 1)
    });
    ready_rx.recv().unwrap();
    let before = Instant::now();
    let verified = locks
        .iter()
        .map(|bytes| {
            c.verify_swap_lock(
                bytes,
                &l.payment_context(),
                &l.genesis_hash(),
                l.accepted_roots(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let verification_seconds = before.elapsed().as_secs_f64();
    assert_eq!(verified.len(), count);
    stop.store(true, Ordering::Release);
    let (sampled_maximum, samples) = sampler.join().unwrap();
    let after = memory();
    let result = json!({"scope":"isolated verifier process; profile startup and genesis validation/loading precede sampled direct-swap-verification phase; profile initialization may include required cryptographic self-tests",
        "locks":count,"branch_proofs_verified":2*count,"initialization_seconds":initialization_seconds,
        "loading_genesis_validation_seconds":loading_genesis_validation_seconds,"verification_seconds":verification_seconds,
        "rss_unit":"KiB","verification_baseline_rss_kib":baseline.0,"verification_sampled_max_rss_kib":sampled_maximum,
        "verification_sampled_increment_kib":sampled_maximum.saturating_sub(baseline.0),
        "requested_sampling_interval_ms":1,"sampling_interval_is_requested_not_guaranteed":true,"samples":samples,"verification_end_rss_kib":after.0,
        "process_hwm_before_verification_kib":baseline.1,"process_hwm_after_verification_kib":after.1,
        "sampled_max_is_exact_allocator_peak":false,"process_hwm_includes_initialization_and_loading":true,
        "phase_window_includes_sampler_start_stop_overhead":true,"native_swap_token_cache":false});
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(public.join("verifier-memory.json"))
        .unwrap();
    file.write_all(&serde_json::to_vec_pretty(&result).unwrap())
        .unwrap();
    file.sync_all().unwrap();
    println!("M01_VERIFIER_RESULT {}", result);
}
