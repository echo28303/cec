use super::*;

#[test]
fn layout_policy_rejects_straddles_and_keeps_future_cutoff_ephemeral() {
    let p = PaymentWritePolicy::ReconstructTargetLayout(Some(2));
    assert_eq!(p.successor(None, 0, 1).unwrap(), None);
    assert_eq!(p.successor(None, 1, 2).unwrap(), Some(2));
    assert_eq!(p.successor(Some(2), 2, 3).unwrap(), Some(2));
    assert!(p.successor(None, 1, 3).is_err());
    assert!(p.successor(Some(1), 2, 3).is_err());
    assert_eq!(
        PaymentWritePolicy::NormalLazy
            .successor(None, 7, 7)
            .unwrap(),
        Some(7)
    );
    assert_eq!(
        PaymentWritePolicy::NormalLazy
            .successor(Some(4), 7, 8)
            .unwrap(),
        Some(4)
    );
    assert_eq!(
        PaymentWritePolicy::ReconstructTargetLayout(None)
            .successor(None, 2, 3)
            .unwrap(),
        None
    );
    assert!(
        PaymentWritePolicy::ReconstructTargetLayout(None)
            .successor(Some(0), 2, 3)
            .is_err()
    );
}

#[test]
#[ignore = "genuine public genesis and payment; bounded release component"]
fn genuine_descriptor_layouts_lazy_empty_successor_and_exact_rows() {
    let (crypto, mut memory, entry) = fixture();
    let fresh_dir = Directory::new();
    let mut fresh = PagedLedger::import_genesis(&fresh_dir.0, &memory).unwrap();
    let genesis = fresh.descriptor();
    assert_eq!(genesis.payment_binary_from(), Some(0));
    let mut legacy_genesis = genesis.clone();
    legacy_genesis.payment_binary_from = None;
    let legacy_raw = legacy_genesis.encode().unwrap();
    assert_eq!(
        decode(&legacy_raw, 128 * 1024).unwrap()["schema"],
        "cec-paged-ledger-v1"
    );
    assert_eq!(
        PagedStateDescriptor::decode(&legacy_raw)
            .unwrap()
            .encode()
            .unwrap(),
        legacy_raw
    );
    let legacy_dir = Directory::new();
    let mut legacy = PagedLedger::import_genesis_reconstructing_target(
        &legacy_dir.0,
        &memory,
        None,
        None,
        page_store::ReadAccess::SharedReadOnly,
        &legacy_genesis,
    )
    .unwrap();
    assert_eq!(legacy.descriptor().encode().unwrap(), legacy_raw);
    // Exact legacy swap shape as DATA; opening it under an ordinary network fails.
    let mut swap = legacy_genesis.clone();
    swap.swap_root = Some(swap.roots[SPENDS].clone());
    swap.swap_digest = Some([0; 32]);
    let v2 = swap.encode().unwrap();
    assert_eq!(
        decode(&v2, 128 * 1024).unwrap()["schema"],
        "cec-paged-ledger-v2"
    );
    assert_eq!(
        PagedStateDescriptor::decode(&v2).unwrap().encode().unwrap(),
        v2
    );
    assert!(PagedLedger::open(&legacy_dir.0, memory.descriptor().bytes(), &swap).is_err());
    for shape in [genesis.clone(), {
        swap.payment_binary_from = Some(0);
        swap.clone()
    }] {
        let raw = shape.encode().unwrap();
        assert_eq!(
            PagedStateDescriptor::decode(&raw)
                .unwrap()
                .encode()
                .unwrap(),
            raw
        );
        let value = decode(&raw, 128 * 1024).unwrap();
        assert_eq!(value["schema"], "cec-paged-ledger-v3");
        for field in [
            "swap_root",
            "swap_digest",
            "block_context",
            "swap_release_count",
        ] {
            let mut bad = value.clone();
            if shape.swap_root.is_some() {
                bad.as_object_mut().unwrap().remove(field);
            } else {
                bad[field] = Value::Null;
            }
            assert!(PagedStateDescriptor::decode(&encode(&bad).unwrap()).is_err());
        }
        for cutoff in [Value::Null, json!(1)] {
            let mut bad = value.clone();
            bad["payment_binary_from"] = cutoff;
            assert!(PagedStateDescriptor::decode(&encode(&bad).unwrap()).is_err());
        }
        let mut missing = value;
        missing
            .as_object_mut()
            .unwrap()
            .remove("payment_binary_from");
        assert!(PagedStateDescriptor::decode(&encode(&missing).unwrap()).is_err());
    }
    let entries = [entry];
    let m = memory.prepare(&crypto, 1, &entries).unwrap();
    let a = fresh.prepare(&crypto, 1, &entries).unwrap();
    let b = legacy.prepare(&crypto, 1, &entries).unwrap();
    assert_eq!(a.state_hash(), m.state_hash());
    assert_eq!(b.state_hash(), m.state_hash());
    assert_eq!(a.root(), b.root());
    assert!(fresh.activate(&b).is_err());
    assert!(legacy.activate(&a).is_err());
    assert_ne!(
        a.next.roots[PAYMENTS].encode(),
        b.next.roots[PAYMENTS].encode()
    );
    memory.activate(&m).unwrap();
    fresh.activate(&a).unwrap();
    legacy.activate(&b).unwrap();
    let binary = fresh.lookup(PAYMENTS, &key_u64(0)).unwrap().unwrap();
    let json = legacy.lookup(PAYMENTS, &key_u64(0)).unwrap().unwrap();
    assert!(binary.starts_with(b"CECPAY02"));
    assert!(json.starts_with(b"{"));
    let expected = &memory.committed_payments()[0];
    for ledger in [&mut fresh, &mut legacy] {
        let row = ledger.payment(0).unwrap();
        assert_eq!(row.payment, expected.payment().bytes());
        assert_eq!(row.tx, *expected.payment().tx_id());
        assert_eq!(row.first_position, expected.first_position());
        assert_eq!((row.height, row.index), (1, 0));
    }
    fn object_size(dir: &Path, row: &[u8]) -> usize {
        let wanted = hex::encode(row);
        std::fs::read_dir(dir.join("payments/objects"))
            .unwrap()
            .find_map(|e| {
                let raw = std::fs::read(e.unwrap().path()).unwrap();
                let v: Value = serde_json::from_slice(&raw).unwrap();
                (v["body"]["value"] == wanted).then_some(raw.len())
            })
            .expect("actual outer record object")
    }
    println!(
        "PAYMENT_ROW_BYTES legacy={} binary={} payment={} OUTER_OBJECT_BYTES legacy={} binary={}",
        json.len(),
        binary.len(),
        expected.payment().bytes().len(),
        object_size(&legacy_dir.0, &json),
        object_size(&fresh_dir.0, &binary)
    );
    for offset in [8, 16, 20, 28] {
        let mut damaged = binary.clone();
        damaged[offset] ^= 1;
        let saved = fresh.head.clone();
        let mut changed = saved.roots[PAYMENTS].clone();
        PagedLedger::apply_chunks(
            &mut fresh.stores[PAYMENTS],
            &mut changed,
            vec![Change::Put(key_u64(0), damaged)],
        )
        .unwrap();
        fresh.head.roots[PAYMENTS] = changed;
        assert!(fresh.payment(0).is_err());
        fresh.head = saved;
    }
    let retained = legacy.descriptor();
    let retained_raw = retained.encode().unwrap();
    drop(legacy);
    let mut ordinary =
        PagedLedger::open(&legacy_dir.0, memory.descriptor().bytes(), &retained).unwrap();
    assert_eq!(ordinary.descriptor().encode().unwrap(), retained_raw);
    assert!(ordinary.prepare(&crypto, 1, &[]).is_err());
    let empty = ordinary.prepare(&crypto, 2, &[]).unwrap();
    assert_eq!(empty.next.payment_binary_from(), Some(1));
    ordinary.activate(&empty).unwrap();
    let next = ordinary.prepare(&crypto, 3, &[]).unwrap();
    assert_eq!(next.next.payment_binary_from(), Some(1));
    ordinary.activate(&next).unwrap();
    assert_eq!(
        ordinary.lookup(PAYMENTS, &key_u64(0)).unwrap().unwrap(),
        json
    );
    assert!(ordinary.payment(0).is_ok());
    assert!(ordinary.reconstruct_target_layout(&retained).is_err());
    let old = PagedLedger::open(&legacy_dir.0, memory.descriptor().bytes(), &retained).unwrap();
    assert_eq!(old.descriptor().encode().unwrap(), retained_raw);
    let mut wrong = fresh.descriptor();
    wrong.payment_binary_from = Some(1);
    let mut wrong = PagedLedger::open(&fresh_dir.0, memory.descriptor().bytes(), &wrong).unwrap();
    assert!(wrong.payment(0).is_err());
    let mut wrong = retained.clone();
    wrong.payment_binary_from = Some(0);
    let mut wrong = PagedLedger::open(&legacy_dir.0, memory.descriptor().bytes(), &wrong).unwrap();
    assert!(wrong.payment(0).is_err());
}
