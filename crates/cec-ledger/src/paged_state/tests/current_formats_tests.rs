use super::*;

#[test]
#[ignore = "genuine public genesis and payment; bounded component"]
fn genuine_v4_descriptor_empty_successor_and_exact_rows() {
    let (crypto, mut memory, entry) = fixture();
    let directory = Directory::new();
    let mut paged = PagedLedger::import_genesis(&directory.0, &memory).unwrap();
    let genesis = paged.descriptor();
    // Complete current swap shape as DATA; an ordinary network cannot open it.
    let mut swap = genesis.clone();
    swap.swap_root = Some(swap.roots[SPENDS].clone());
    swap.swap_digest = Some([0; 32]);
    assert!(PagedLedger::open(&directory.0, memory.descriptor().bytes(), &swap).is_err());
    for shape in [genesis.clone(), swap] {
        let raw = shape.encode().unwrap();
        assert_eq!(
            PagedStateDescriptor::decode(&raw)
                .unwrap()
                .encode()
                .unwrap(),
            raw
        );
        let value = decode(&raw, 128 * 1024).unwrap();
        assert_eq!(value["schema"], "cec-paged-ledger-v4");
        for schema in [
            "cec-paged-ledger-v1",
            "cec-paged-ledger-v2",
            "cec-paged-ledger-v3",
            "unknown",
        ] {
            let mut bad = value.clone();
            bad["schema"] = json!(schema);
            assert!(PagedStateDescriptor::decode(&encode(&bad).unwrap()).is_err());
        }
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
        for cutoff in [Value::Null, json!(0), json!(1)] {
            let mut bad = value.clone();
            bad["payment_binary_from"] = cutoff;
            assert!(PagedStateDescriptor::decode(&encode(&bad).unwrap()).is_err());
        }
        let mut noncanonical = vec![b' '];
        noncanonical.extend(&raw);
        assert!(PagedStateDescriptor::decode(&noncanonical).is_err());
    }
    let entries = [entry];
    let expected = memory.prepare(&crypto, 1, &entries).unwrap();
    let candidate = paged.prepare(&crypto, 1, &entries).unwrap();
    assert_eq!(candidate.state_hash(), expected.state_hash());
    assert_eq!(candidate.root(), expected.root());
    memory.activate(&expected).unwrap();
    paged.activate(&candidate).unwrap();
    let binary = paged.lookup(PAYMENTS, &key_u64(0)).unwrap().unwrap();
    assert!(binary.starts_with(b"CECPAY02"));
    let expected = &memory.committed_payments()[0];
    assert_eq!(binary.len(), 60 + expected.payment().bytes().len());
    let row = paged.payment(0).unwrap();
    assert_eq!(row.payment, expected.payment().bytes());
    assert_eq!(row.tx, *expected.payment().tx_id());
    assert_eq!(row.first_position, expected.first_position());
    assert_eq!((row.height, row.index), (1, 0));
    let wanted = hex::encode(&binary);
    let outer_size = std::fs::read_dir(directory.0.join("payments/objects"))
        .unwrap()
        .find_map(|e| {
            let raw = std::fs::read(e.unwrap().path()).unwrap();
            let v: Value = serde_json::from_slice(&raw).unwrap();
            (v["body"]["value"] == wanted).then_some(raw.len())
        })
        .expect("actual unchanged outer record object");
    println!(
        "CURRENT_PAYMENT_ROW_BYTES={} payment={} OUTER_OBJECT_BYTES={}",
        binary.len(),
        expected.payment().bytes().len(),
        outer_size
    );
    // Re-hashed storage objects still undergo the shared semantic row check.
    for offset in [8, 16, 20, 28] {
        let mut damaged = binary.clone();
        damaged[offset] ^= 1;
        let saved = paged.head.clone();
        let mut changed = saved.roots[PAYMENTS].clone();
        PagedLedger::apply_chunks(
            &mut paged.stores[PAYMENTS],
            &mut changed,
            vec![Change::Put(key_u64(0), damaged)],
        )
        .unwrap();
        paged.head.roots[PAYMENTS] = changed;
        assert!(paged.payment(0).is_err());
        paged.head = saved;
    }
    let retained = paged.descriptor();
    let retained_raw = retained.encode().unwrap();
    assert!(genesis.check_reconstruction_target(&retained).is_ok());
    assert!(retained.check_reconstruction_target(&retained).is_err());
    let mut foreign = retained.clone();
    foreign.context.config[0] ^= 1;
    assert!(genesis.check_reconstruction_target(&foreign).is_err());
    foreign = retained.clone();
    foreign.genesis[0] ^= 1;
    assert!(genesis.check_reconstruction_target(&foreign).is_err());
    drop(paged);
    let mut reopened =
        PagedLedger::open(&directory.0, memory.descriptor().bytes(), &retained).unwrap();
    assert_eq!(reopened.descriptor().encode().unwrap(), retained_raw);
    assert!(reopened.prepare(&crypto, 1, &[]).is_err());
    for height in [2, 3] {
        let empty = reopened.prepare(&crypto, height, &[]).unwrap();
        reopened.activate(&empty).unwrap();
        assert_eq!(
            reopened.lookup(PAYMENTS, &key_u64(0)).unwrap().unwrap(),
            binary
        );
        assert!(reopened.payment(0).is_ok());
    }
    let old = PagedLedger::open(&directory.0, memory.descriptor().bytes(), &retained).unwrap();
    assert_eq!(old.descriptor().encode().unwrap(), retained_raw);
}
