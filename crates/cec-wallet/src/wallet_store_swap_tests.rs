// Storage-only fault/restart tests. Native proofs and public-history acceptance
// belong to the actor integration scenarios; these DTO fixtures grant neither.
mod swap_domain_tests {
    use super::*;
    #[test]
    fn actor_native_queue_json_is_bounded_key_bound_and_durable() {
        let root = fixture();
        let mut store = create(&root, 1, 1);
        let changes = (1u8..=35)
            .map(|n| {
                let id = [n; 32];
                let mut key = b"native-active/".to_vec();
                key.extend(id);
                (key, Some(Zeroizing::new(serde_json::to_vec(&id).unwrap())))
            })
            .collect::<Vec<_>>();
        store.runtime_commit(&changes).unwrap();
        assert_eq!(
            store.native_queue_ids(None).unwrap(),
            (1u8..=32).map(|n| [n; 32]).collect::<Vec<_>>()
        );
        drop(store);
        let mut store = reopen(&root);
        assert_eq!(
            store.native_queue_ids(Some(&[32; 32])).unwrap(),
            (33u8..=35).map(|n| [n; 32]).collect::<Vec<_>>()
        );
        assert!(store.native_queue_ids(Some(&[35; 32])).unwrap().is_empty());
        let mut key = b"native-active/".to_vec();
        key.extend([1; 32]);
        store
            .runtime_commit(&[(
                key.clone(),
                Some(Zeroizing::new(serde_json::to_vec(&[99u8; 32]).unwrap())),
            )])
            .unwrap();
        assert!(matches!(
            store.native_queue_ids(None),
            Err(WalletError::Artifact)
        ));
        store
            .runtime_commit(&[(key, Some(encode(&[1u8; 32]).unwrap()))])
            .unwrap();
        assert!(matches!(
            store.native_queue_ids(None),
            Err(WalletError::Artifact)
        ));
    }
    fn control_identity() -> NativeControlIdentity {
        NativeControlIdentity {
            id: [91; 32],
            agreement: [92; 32],
            payload: [93; 32],
            lock_id: [94; 32],
            action: 1,
        }
    }
    #[test]
    fn native_watch_control_draws_survive_restart_and_abandoned_results() {
        let root = fixture();
        let mut store = create(&root, 1, 1);
        let id = control_identity();
        let unit = native_commit_unit().unwrap();
        store
            .native_control_commit(&id, NativeControlPhase::Queue, &[])
            .unwrap();
        assert_eq!(store.metadata().unwrap().swap_count, 0);
        assert_eq!(store.metadata().unwrap().native_control_count, 1);
        assert_eq!(store.metadata().unwrap().native_control_objects, unit.0 * 3);
        let g = store.generation();
        store
            .native_control_commit(&id, NativeControlPhase::Queue, &[])
            .unwrap();
        assert_eq!(store.generation(), g);
        store
            .native_control_commit(&id, NativeControlPhase::Select { generation: 1 }, &[])
            .unwrap();
        assert_eq!(store.metadata().unwrap().native_control_objects, unit.0 * 2);
        drop(store);
        let mut store = reopen(&root);
        // A lost result is still reserved. A fresh attempt allocates new credit,
        // rather than replenishing/reusing the selection that survived restart.
        store
            .native_control_commit(&id, NativeControlPhase::Select { generation: 2 }, &[])
            .unwrap();
        assert_eq!(store.metadata().unwrap().native_control_objects, unit.0 * 3);
        let g = store.generation();
        assert!(matches!(
            store.native_control_commit(&id, NativeControlPhase::Result { generation: 1 }, &[]),
            Err(WalletError::Artifact)
        ));
        assert_eq!(store.generation(), g);
        store
            .native_control_commit(&id, NativeControlPhase::Result { generation: 2 }, &[])
            .unwrap();
        assert_eq!(store.metadata().unwrap().native_control_objects, unit.0 * 2);
        store
            .native_control_commit(&id, NativeControlPhase::Terminal, &[])
            .unwrap();
        // One abandoned result's credit stays behind the immutable tombstone.
        assert_eq!(store.metadata().unwrap().native_control_objects, unit.0);
        audit_native_control_backing(&mut store.engine, &store.metadata).unwrap();
        drop(store);
        let mut store = reopen(&root);
        audit_native_control_backing(&mut store.engine, &store.metadata).unwrap();
        assert!(
            store
                .native_control_commit(&id, NativeControlPhase::Select { generation: 3 }, &[])
                .is_err()
        );
    }
    #[test]
    fn native_control_retry_limit_keeps_terminal_credit_and_exact_binding() {
        let root = fixture();
        let mut store = create(&root, 1, 1);
        let id = control_identity();
        let unit = native_commit_unit().unwrap();
        store
            .native_control_commit(&id, NativeControlPhase::Queue, &[])
            .unwrap();
        for generation in 1..=u64::from(NATIVE_DISPATCH_LIMIT) {
            store
                .native_control_commit(&id, NativeControlPhase::Select { generation }, &[])
                .unwrap();
            store
                .native_control_commit(&id, NativeControlPhase::Result { generation }, &[])
                .unwrap();
        }
        assert_eq!(store.metadata().unwrap().native_control_objects, unit.0);
        let g = store.generation();
        assert!(matches!(
            store.native_control_commit(&id, NativeControlPhase::Select { generation: 129 }, &[]),
            Err(WalletError::Limit)
        ));
        let mut conflict = id.clone();
        conflict.lock_id = [95; 32];
        assert!(matches!(
            store.native_control_commit(&conflict, NativeControlPhase::Queue, &[]),
            Err(WalletError::Artifact)
        ));
        assert_eq!(store.generation(), g);
        store
            .native_control_commit(&id, NativeControlPhase::Terminal, &[])
            .unwrap();
        assert_eq!(store.metadata().unwrap().native_control_objects, 0);
        audit_native_control_backing(&mut store.engine, &store.metadata).unwrap();
    }
    #[test]
    fn native_existing_queue_is_upgraded_before_first_control_selection() {
        let root = fixture();
        let mut store = create(&root, 1, 1);
        let id = control_identity();
        let mut row = b"native-active/".to_vec();
        row.extend(id.id);
        store
            .runtime_commit(&[(
                row.clone(),
                Some(Zeroizing::new(serde_json::to_vec(&id.id).unwrap())),
            )])
            .unwrap();
        drop(store);
        let mut store = reopen(&root);
        assert_eq!(store.metadata().unwrap().native_control_count, 0);
        store
            .native_control_commit(&id, NativeControlPhase::Select { generation: 1 }, &[])
            .unwrap();
        assert_eq!(store.metadata().unwrap().native_control_count, 1);
        assert_eq!(
            store.metadata().unwrap().native_control_objects,
            native_commit_unit().unwrap().0 * 2
        );
        assert_eq!(store.native_queue_ids(None).unwrap(), vec![id.id]);
        audit_native_control_backing(&mut store.engine, &store.metadata).unwrap();
        assert!(store.runtime_record(&row).unwrap().is_some());
    }
    #[test]
    fn funded_control_reserves_refund_capacity_at_full_funding_limit() {
        // Full128 credits intentionally need more conservative inode margin
        // than this workstation's root filesystem. Keep this one fixture on
        // the existing ignored artifact filesystem; no admission rule bypass.
        let mut random = [0; 16];
        OsRng.try_fill_bytes(&mut random).unwrap();
        let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local");
        let root = parent.join(format!("native-control-capacity-{}", hex::encode(random)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut store = create(&root, 1, 1);
        let mut original = control_identity();
        original.action = 0;
        for n in 0..NATIVE_CONTROL_CATEGORY_LIMIT {
            let mut fund = original.clone();
            fund.id = [0; 32];
            fund.id[..2].copy_from_slice(&n.to_be_bytes());
            fund.lock_id = [0; 32];
            fund.lock_id[..2].copy_from_slice(&n.to_be_bytes());
            store
                .native_control_commit(&fund, NativeControlPhase::Queue, &[])
                .unwrap();
            if n == 0 {
                original = fund;
            }
        }
        assert_eq!(
            store.metadata().unwrap().native_control_counts,
            [128, 0, 128, 0]
        );
        let generation = store.generation();
        let mut excess = original.clone();
        excess.id = [99; 32];
        excess.lock_id = [99; 32];
        assert!(matches!(
            store.native_control_commit(&excess, NativeControlPhase::Queue, &[]),
            Err(WalletError::Limit)
        ));
        assert_eq!(store.generation(), generation);
        let refund = future_refund_identity(&original).unwrap();
        let before = store.metadata().unwrap().native_control_objects;
        store
            .native_control_commit(&refund, NativeControlPhase::Queue, &[])
            .unwrap();
        assert_eq!(
            store.metadata().unwrap().native_control_counts,
            [128, 0, 128, 0]
        );
        assert_eq!(
            store.metadata().unwrap().native_control_objects,
            before - native_commit_unit().unwrap().0
        );
        // Max reserved refund history includes Reserve, Queue, both phases for
        // all128 attempts, then terminal:259 immutable events, not258.
        for generation in 1..=u64::from(NATIVE_DISPATCH_LIMIT) {
            store
                .native_control_commit(&refund, NativeControlPhase::Select { generation }, &[])
                .unwrap();
            store
                .native_control_commit(&refund, NativeControlPhase::Result { generation }, &[])
                .unwrap();
        }
        store
            .native_control_commit(&refund, NativeControlPhase::Terminal, &[])
            .unwrap();
        let budget: NativeControlBudget = store
            .required(
                current_key(b"native-control-budget/", &refund.id)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
        assert_eq!(budget.sequence, NATIVE_CONTROL_EVENT_LIMIT);
        assert_eq!(budget.assigned, budget.drawn);
        audit_native_control_backing(&mut store.engine, &store.metadata).unwrap();
        drop(store);
        let mut store = reopen(&root);
        audit_native_control_backing(&mut store.engine, &store.metadata).unwrap();
    }
    fn fixture_intent(store: &mut WalletStore) -> SwapIntentData {
        let mut first = note();
        first.nullifier = [71; 32];
        first.value = 40;
        first.position = Some(0);
        let mut second = first.clone();
        second.action = 1;
        second.nullifier = [72; 32];
        second.commitment = [73; 32];
        second.position = Some(1);
        store.retain_note_data(first).unwrap();
        store.retain_note_data(second).unwrap();
        SwapIntentData {
            id: [74; 32],
            request_digest: [75; 32],
            terms: vec![0; cec_crypto::swap::SWAP_TERMS_BYTES],
            claim_receiver: vec![76; 43],
            refund_receiver: vec![77; 43],
            amount: 60,
            inputs: [[71; 32], [72; 32]],
            witnesses: vec![
                WitnessData {
                    position: 0,
                    siblings: vec![[78; 32]; 32],
                },
                WitnessData {
                    position: 1,
                    siblings: vec![[78; 32]; 32],
                },
            ],
            anchor: [79; 32],
            snapshot: CursorData {
                height: 0,
                state_hash: [80; 32],
            },
            selection_hash: [81; 32],
            change: 13,
            change_index: [0; 11],
        }
    }
    fn exact_outbox(intent: &SwapIntentData) -> SwapOutboxData {
        SwapOutboxData {
            id: intent.id,
            request_digest: intent.request_digest,
            lock_id: [82; 32],
            inputs: intent.inputs,
            bytes: vec![83; cec_crypto::swap::SWAP_LOCK_BYTES],
        }
    }
    #[test]
    fn separate_native_reservation_and_exact_outbox_survive_restart() {
        let root = fixture();
        let mut store = create(&root, 2, 1);
        let input = fixture_intent(&mut store);
        let intent = store.reserve_swap(input.clone()).unwrap();
        assert!(store.intent_state(&intent.id).unwrap().is_none());
        assert!(store.intent_data(&intent.id).is_err());
        assert_eq!(store.pending_swaps(None, 32).unwrap(), vec![intent.id]);
        let change = store.metadata().unwrap().next_change;
        drop(store);
        let mut store = reopen(&root);
        assert_eq!(store.pending_swaps(None, 32).unwrap(), vec![intent.id]);
        for nf in &intent.inputs {
            assert_eq!(store.lock_data(nf).unwrap().unwrap().original, intent.id);
        }
        assert!(store.reserve_swap(input).is_err());
        assert_eq!(store.metadata().unwrap().next_change, change);
        let outbox = exact_outbox(&intent);
        store.finish_swap(&outbox).unwrap();
        store.finish_swap(&outbox).unwrap();
        assert!(store.pending_swaps(None, 32).unwrap().is_empty());
        assert_eq!(store.metadata().unwrap().next_change, change);
        let mut conflicting = outbox.clone();
        conflicting.bytes[0] ^= 1;
        assert!(store.finish_swap(&conflicting).is_err());
        drop(store);
        let mut store = reopen(&root);
        assert_eq!(
            store.swap_outbox(&intent.id).unwrap().unwrap().bytes,
            outbox.bytes
        );
        for nf in &intent.inputs {
            assert!(store.lock_data(nf).unwrap().is_some());
        }
        assert!(store.metadata().unwrap().swap_credit_objects > 0);
        assert!(store.metadata().unwrap().swap_credit_heads > 0);
        store.audit().unwrap();
    }
    #[test]
    fn restored_frozen_preparation_without_queue_blocks_native_funding() {
        let root = fixture();
        let mut store = create(&root, 2, 1);
        let request = fixture_intent(&mut store);
        let request = store.reserve_swap(request).unwrap();
        store.finish_swap(&exact_outbox(&request)).unwrap();
        assert!(store.native_queue_ids(None).unwrap().is_empty());
        assert!(crate::runtime_backend::mark_restored_native_funding_uncertain(&mut store).is_ok());
        drop(store);
        let mut store = reopen(&root);
        assert!(
            store
                .runtime_record(b"native-restored-funding-guard")
                .unwrap()
                .is_some()
        );
        assert!(store.swap_outbox(&request.id).unwrap().is_some());
        for nf in &request.inputs {
            assert_eq!(store.lock_data(nf).unwrap().unwrap().original, request.id);
        }
        assert!(store.native_queue_ids(None).unwrap().is_empty());
        store.audit().unwrap();
    }
    #[test]
    fn native_backing_audit_rejects_missing_count_or_underfunded_metadata() {
        let root = fixture();
        let mut store = create(&root, 2, 1);
        let request = fixture_intent(&mut store);
        store.reserve_swap(request).unwrap();
        store.audit().unwrap();
        let mut metadata = store.metadata().unwrap().clone();
        metadata.swap_count = 0;
        assert!(audit_native_swap_backing(&mut store.engine, &metadata).is_err());
        metadata = store.metadata().unwrap().clone();
        metadata.swap_credit_objects -= 1;
        assert!(audit_native_swap_backing(&mut store.engine, &metadata).is_err());
    }
    #[test]
    fn reservation_faults_never_publish_only_one_input_lock() {
        for point in [
            indexed_store::Failpoint::ObjectWrite,
            indexed_store::Failpoint::ObjectSync,
            indexed_store::Failpoint::ObjectDurable,
            indexed_store::Failpoint::ManifestDurable,
            indexed_store::Failpoint::HeadRename,
            indexed_store::Failpoint::HeadSync,
            indexed_store::Failpoint::HeadDurable,
        ] {
            let root = fixture();
            let mut store = create(&root, 2, 1);
            let request = fixture_intent(&mut store);
            store.engine.fail_once(point);
            let _ = store.reserve_swap(request.clone());
            drop(store);
            let mut store = reopen(&root);
            let selected = store.swap_intent(&request.id).unwrap().is_some();
            for nf in &request.inputs {
                assert_eq!(store.lock_data(nf).unwrap().is_some(), selected);
            }
            assert_eq!(
                store.pending_swaps(None, 32).unwrap().len(),
                usize::from(selected)
            );
            assert_eq!(store.metadata().unwrap().swap_count, u16::from(selected));
            assert_eq!(store.metadata().unwrap().next_change[0], u8::from(selected));
        }
    }
    #[test]
    fn publication_faults_keep_exact_native_intent_and_original_locks() {
        for point in [
            indexed_store::Failpoint::ObjectDurable,
            indexed_store::Failpoint::ManifestDurable,
            indexed_store::Failpoint::HeadRename,
            indexed_store::Failpoint::HeadSync,
            indexed_store::Failpoint::HeadDurable,
        ] {
            let root = fixture();
            let mut store = create(&root, 2, 1);
            let request = fixture_intent(&mut store);
            let request = store.reserve_swap(request).unwrap();
            let outbox = exact_outbox(&request);
            store.engine.fail_once(point);
            let _ = store.finish_swap(&outbox);
            drop(store);
            let mut store = reopen(&root);
            assert!(store.swap_intent(&request.id).unwrap().is_some());
            for nf in &request.inputs {
                assert_eq!(store.lock_data(nf).unwrap().unwrap().original, request.id);
            }
            if let Some(saved) = store.swap_outbox(&request.id).unwrap() {
                assert_eq!(saved.bytes, outbox.bytes);
                assert!(store.pending_swaps(None, 32).unwrap().is_empty());
            } else {
                assert_eq!(store.pending_swaps(None, 32).unwrap(), vec![request.id]);
            }
            store.finish_swap(&outbox).unwrap();
            assert_eq!(
                store.swap_outbox(&request.id).unwrap().unwrap().bytes,
                outbox.bytes
            );
            assert_eq!(store.metadata().unwrap().next_change[0], 1);
        }
    }
}
