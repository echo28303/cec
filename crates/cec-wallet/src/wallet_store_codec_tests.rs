//! Deterministic codec/domain qualification using synthetic DATA only.
//! No signing, native service, replay capability, ownership or monetary claim.
//! Corpus: four named seeds x64 cases, each one valid and one malformed record;
//! each seed covers all16 fault classes exactly four times. Additional named
//! framing/record/cursor/audit cases below are finite. Parser loops contain no
//! retries, sleeps or fuzz-duration extensions; budget is256 iterations.
use super::*;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

const CODEC_SEEDS: [(&str, u64); 4] = [
    ("zero-origin", 0),
    ("dense-bits", u64::MAX),
    ("carry-boundary", 0x7fff_ffff_ffff_ffff),
    ("alternating", 0xa55a_5aa5_a55a_5aa5),
];
const CASES_PER_SEED: usize = 64;
const CORPUS_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

// Deterministic corpus generator only. Wrapping is never wallet counter math.
fn next_case(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn synthetic_metadata(state: &mut u64) -> Metadata {
    let used = next_case(state) % 4096;
    let remaining = next_case(state) % 4096;
    let future_drawn = next_case(state) % 4096;
    let future_released = next_case(state) % 4096;
    let future_remaining = next_case(state) % 4096;
    let mut completion = CompletionBudget::default();
    completion.object_remaining = remaining;
    completion.head_remaining = remaining;
    completion.object_consumed_highwater = used;
    completion.head_consumed_highwater = used;
    completion.object_assigned_highwater = used + remaining;
    completion.head_assigned_highwater = used + remaining;
    completion.future_object_remaining = future_remaining;
    completion.future_head_remaining = future_remaining;
    completion.future_object_drawn_highwater = future_drawn;
    completion.future_head_drawn_highwater = future_drawn;
    completion.future_object_released_highwater = future_released;
    completion.future_head_released_highwater = future_released;
    completion.future_object_assigned_highwater = future_drawn + future_released + future_remaining;
    completion.future_head_assigned_highwater = future_drawn + future_released + future_remaining;
    // This scalar is preserved DATA, not proof that legacy debt was completed.
    completion.legacy_obligation_highwater = next_case(state) % 4096;
    Metadata {
        schema: DOMAIN.into(),
        seed: [0; 32],
        network: [1; 32],
        profile: [2; 32],
        binding: Some(BindingData {
            config: [3; 32],
            genesis: [4; 32],
            fee: 7,
        }),
        recovery_v2: true,
        next_receiver: [0; 11],
        next_change: [0; 11],
        seed_only_guard: true,
        contradiction_guard: false,
        contradiction: None,
        observed_floor: Some(CursorData {
            height: 7,
            state_hash: [5; 32],
        }),
        private_floor: Some(CursorData {
            height: 7,
            state_hash: [5; 32],
        }),
        operation_count: 0,
        receipt_count: 0,
        event_count: 0,
        intent_count: 0,
        resolution_cursor: 0,
        public_scan_count: 0,
        swap_scan_count: 0,
        swap_credit_objects: 0,
        swap_credit_heads: 0,
        swap_count: 0,
        native_control_count: 0,
        native_control_objects: 0,
        native_control_heads: 0,
        native_control_counts: [0; 4],
        active_ordinary: 0,
        active_recovery: 0,
        admission: Admission {
            ordinary_active: 4,
            recovery_reserve: 2,
        },
        completion,
    }
}

fn envelope_value(metadata: &Metadata) -> Value {
    serde_json::from_slice(&encode(metadata).unwrap()).unwrap()
}
fn metadata_accepted(raw: &[u8]) -> bool {
    decode::<Metadata>(raw).is_ok_and(|m| m.validate().is_ok())
}
fn fault(value: &mut Value, class: usize) {
    match class {
        0 => value["schema"] = json!("cec-private-wallet-indexed-unknown-version"),
        1 => value["unexpected-envelope-field"] = json!(0),
        2 => value["data"]["schema"] = json!("cec-private-wallet-indexed-v1"),
        3 => value["data"]["unknown-authority-flag"] = json!(true),
        4 => {
            value["data"].as_object_mut().unwrap().remove("seed");
        }
        5 => {
            value["data"]["completion"]
                .as_object_mut()
                .unwrap()
                .remove("future_object_assigned_highwater");
        }
        6 => value["data"]["completion"]["future_object_remaining"] = json!(u64::MAX),
        7 => value["data"]["completion"]["future_head_drawn_highwater"] = json!(u64::MAX),
        8 => value["data"]["completion"]["object_consumed_highwater"] = json!(u64::MAX),
        9 => value["data"]["completion"]["ordinary_open"] = json!(1),
        10 => value["data"]["admission"]["ordinary_active"] = json!(0),
        11 => value["data"]["admission"]["recovery_reserve"] = json!(1025),
        12 => value["data"]["contradiction_guard"] = json!(true),
        13 => value["data"]["private_floor"]["height"] = json!(8),
        14 => value["data"]["private_floor"]["state_hash"] = json!([6u8; 32].to_vec()),
        15 => value["data"]["network"] = json!([1u8; 31].to_vec()),
        _ => unreachable!(),
    }
}

#[test]
fn declared_metadata_codec_property_corpus_4_seeds_64_cases() {
    let started = std::time::Instant::now();
    let mut executed = 0usize;
    let mut classes = [0usize; 16];
    for (name, seed) in CODEC_SEEDS {
        let mut state = seed;
        for case in 0..CASES_PER_SEED {
            assert!(
                started.elapsed() < CORPUS_TIME_LIMIT,
                "deterministic codec time budget exhausted"
            );
            let metadata = synthetic_metadata(&mut state);
            let raw = encode(&metadata).unwrap();
            assert!(
                metadata_accepted(&raw),
                "valid DATA rejected: {name}/{case}"
            );
            assert!(
                maintenance_space_requirement(&raw).is_ok(),
                "valid numeric DATA rejected: {name}/{case}"
            );
            let decoded: Metadata = decode(&raw).unwrap();
            // Preserve exact counters/guards/debt across the real record codec;
            // a round trip must not replace missing obligations with defaults.
            assert!(
                encode(&decoded).unwrap().as_slice() == raw.as_slice(),
                "record DATA lost: {name}/{case}"
            );
            let mut malformed = envelope_value(&metadata);
            let class = case % 16;
            fault(&mut malformed, class);
            let malformed = serde_json::to_vec(&malformed).unwrap();
            assert!(
                !metadata_accepted(&malformed),
                "fault accepted: {name}/{case}, class {class}"
            );
            assert!(
                maintenance_space_requirement(&malformed).is_err(),
                "invalid reserve DATA used: {name}/{case}, class {class}"
            );
            classes[class] += 1;
            executed += 1;
        }
    }
    assert_eq!(executed, 256);
    assert_eq!(classes, [16; 16]);
}

#[test]
fn strict_framing_duplicates_missing_legacy_fields_and_arithmetic_boundaries() {
    let metadata = synthetic_metadata(&mut 0);
    let raw = encode(&metadata).unwrap();
    let text = std::str::from_utf8(&raw).unwrap();
    let duplicate_schema = text.replacen(
        "{\"schema\":",
        &format!("{{\"schema\":\"{DOMAIN}\",\"schema\":"),
        1,
    );
    let duplicate_active = text.replacen(
        "\"active_ordinary\":0",
        "\"active_ordinary\":0,\"active_ordinary\":0",
        1,
    );
    let duplicate_debt = text.replacen(
        "\"legacy_obligation_highwater\":",
        "\"legacy_obligation_highwater\":0,\"legacy_obligation_highwater\":",
        1,
    );
    for malformed in [&duplicate_schema, &duplicate_active, &duplicate_debt] {
        assert!(!metadata_accepted(malformed.as_bytes()));
        assert!(maintenance_space_requirement(malformed.as_bytes()).is_err());
    }
    for cut in [0, 1, raw.len() / 4, raw.len() / 2, raw.len() - 1] {
        assert!(!metadata_accepted(&raw[..cut]));
    }
    let mut trailing = raw.to_vec();
    trailing.extend_from_slice(b" null");
    assert!(!metadata_accepted(&trailing));
    assert!(maintenance_space_requirement(&vec![b' '; indexed_store::MAX_METADATA + 1]).is_err());
    let mut missing = envelope_value(&metadata);
    missing["data"]["completion"]
        .as_object_mut()
        .unwrap()
        .remove("legacy_obligation_highwater");
    assert!(maintenance_space_requirement(&serde_json::to_vec(&missing).unwrap()).is_err());
    let mut overflow = synthetic_metadata(&mut 1);
    overflow.completion.object_remaining = u64::MAX;
    overflow.completion.object_assigned_highwater = u64::MAX;
    overflow.completion.object_consumed_highwater = 0;
    assert!(overflow.validate().is_ok());
    assert!(matches!(
        maintenance_space_requirement(&encode(&overflow).unwrap()),
        Err(WalletError::Arithmetic)
    ));
    let mut overflow = synthetic_metadata(&mut 2);
    overflow.completion.future_object_remaining = u64::MAX;
    overflow.completion.future_object_assigned_highwater = u64::MAX;
    overflow.completion.future_object_drawn_highwater = 0;
    overflow.completion.future_object_released_highwater = 0;
    assert!(overflow.validate().is_ok());
    assert!(matches!(
        maintenance_space_requirement(&encode(&overflow).unwrap()),
        Err(WalletError::Arithmetic)
    ));
}

#[test]
fn cursor_floor_event_and_state_codecs_refuse_malformed_data_without_authority() {
    let floor = CursorData {
        height: u64::MAX,
        state_hash: [9; 32],
    };
    let raw = encode(&floor).unwrap();
    let restored: CursorData = decode(&raw).unwrap();
    assert!(restored == floor);
    for malformed in [
        json!({"schema":DOMAIN,"data":{"height":-1,"state_hash":vec![9u8;32]}}),
        json!({"schema":DOMAIN,"data":{"height":0,"state_hash":vec![9u8;31]}}),
        json!({"schema":DOMAIN,"data":{"height":0,"state_hash":vec![9u8;32],"verified":true}}),
        json!({"schema":DOMAIN,"data":{"state_hash":vec![9u8;32]}}),
    ] {
        assert!(decode::<CursorData>(&serde_json::to_vec(&malformed).unwrap()).is_err());
    }
    let overflow = format!(
        "{{\"schema\":\"{DOMAIN}\",\"data\":{{\"height\":18446744073709551616,\"state_hash\":{}}}}}",
        serde_json::to_string(&[9u8; 32].to_vec()).unwrap()
    );
    assert!(decode::<CursorData>(overflow.as_bytes()).is_err());
    let duplicate =
        std::str::from_utf8(&raw)
            .unwrap()
            .replacen("\"height\":", "\"height\":0,\"height\":", 1);
    assert!(decode::<CursorData>(duplicate.as_bytes()).is_err());
    for state in [
        CurrentState::Pending,
        CurrentState::Final,
        CurrentState::Conflicted,
        CurrentState::Guarded,
        CurrentState::Checkpointed,
        CurrentState::Recovered,
    ] {
        let raw = encode(&StateData {
            state,
            latest_event: 1,
        })
        .unwrap();
        assert!(decode::<StateData>(&raw).unwrap().state == state);
    }
    let unknown = json!({"schema":DOMAIN,"data":{"state":"TimeoutUnlocked","latest_event":1}});
    assert!(decode::<StateData>(&serde_json::to_vec(&unknown).unwrap()).is_err());
    let event = EventRecord {
        sequence: 1,
        data: EventData::Counter {
            internal: false,
            used: [0; 11],
        },
    };
    let mut unknown: Value = serde_json::from_slice(&encode(&event).unwrap()).unwrap();
    unknown["data"]["data"]["kind"] = json!("AuthorityGranted");
    assert!(decode::<EventRecord>(&serde_json::to_vec(&unknown).unwrap()).is_err());
    let mut missing: Value = serde_json::from_slice(&encode(&event).unwrap()).unwrap();
    missing["data"].as_object_mut().unwrap().remove("sequence");
    assert!(decode::<EventRecord>(&serde_json::to_vec(&missing).unwrap()).is_err());
}

#[test]
fn recovery_budget_record_codec_checks_finite_count_and_multiplication_bounds() {
    let baseline = RecoveryBudget {
        root: [22; 32],
        unit_objects: 17,
        unit_heads: 23,
        assigned: 3,
        drawn: 1,
        closed: false,
        legacy: true,
    };
    let raw = encode(&baseline).unwrap();
    let decoded: RecoveryBudget = decode(&raw).unwrap();
    assert!(decoded.remaining().is_ok());
    let mut missing: Value = serde_json::from_slice(&raw).unwrap();
    missing["data"]
        .as_object_mut()
        .unwrap()
        .remove("unit_objects");
    assert!(decode::<RecoveryBudget>(&serde_json::to_vec(&missing).unwrap()).is_err());
    let mut unknown: Value = serde_json::from_slice(&raw).unwrap();
    unknown["data"]["timer_refilled"] = json!(true);
    assert!(decode::<RecoveryBudget>(&serde_json::to_vec(&unknown).unwrap()).is_err());
    let duplicate = std::str::from_utf8(&raw).unwrap().replacen(
        "\"assigned\":3",
        "\"assigned\":3,\"assigned\":3",
        1,
    );
    assert!(decode::<RecoveryBudget>(duplicate.as_bytes()).is_err());
    for class in 0..5 {
        let mut malformed = baseline.clone();
        match class {
            0 => malformed.assigned = 0,
            1 => malformed.assigned = 257,
            2 => malformed.drawn = 4,
            3 => malformed.unit_objects = 0,
            4 => malformed.unit_heads = 0,
            _ => unreachable!(),
        }
        let decoded: RecoveryBudget = decode(&encode(&malformed).unwrap()).unwrap();
        assert!(decoded.remaining().is_err());
    }
    let mut overflow = baseline;
    overflow.unit_objects = u64::MAX;
    let decoded: RecoveryBudget = decode(&encode(&overflow).unwrap()).unwrap();
    assert!(matches!(decoded.remaining(), Err(WalletError::Arithmetic)));
}

fn isolated_directory() -> PathBuf {
    let mut nonce = [0; 16];
    OsRng.try_fill_bytes(&mut nonce).unwrap();
    let root = std::env::temp_dir().join(format!("cec-llwr-codec-{}", hex::encode(nonce)));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}
fn isolated_store(root: &Path, network: Id, profile: Id) -> WalletStore {
    WalletStore::create(
        &root.join("wallet"),
        &root.join("keyring"),
        [0; 32],
        network,
        profile,
        Some(BindingData {
            config: [3; 32],
            genesis: [4; 32],
            fee: 7,
        }),
        true,
        Admission {
            ordinary_active: 4,
            recovery_reserve: 2,
        },
    )
    .unwrap()
}
fn blob(length: u64) -> BlobRef {
    BlobRef {
        id: [40; 32],
        length,
        chunks: length.div_ceil(CHUNK as u64) as u32,
        digest: [41; 32],
    }
}

#[test]
fn selected_operation_receipt_points_and_history_refuse_domain_substitution_omission() {
    let root = isolated_directory();
    let mut store = isolated_store(&root, [1; 32], [2; 32]);
    // Direct encrypted DATA fault injection; this does not construct native
    // authorized operations/receipts or a verified replay capability.
    let mut batch = store.batch();
    batch.metadata.operation_count = 16;
    batch.metadata.receipt_count = 16;
    let mut expected = Vec::new();
    for case in 0..16u8 {
        let tx = [60 + case; 32];
        let scope = [[80; 32], [81; 32]];
        let mut op = OperationRecord {
            tx,
            bytes: blob(cec_crypto::PAYMENT_BYTES as u64),
            owned_real_inputs: vec![scope[0]],
            candidate_scope: scope,
            original: None,
            sequence: 1,
        };
        match case {
            0 => {}
            1 => op.tx = [200; 32],
            2 => op.sequence = 0,
            3 => op.sequence = 17,
            4 => op.owned_real_inputs.clear(),
            5 => op.owned_real_inputs = vec![scope[0], scope[0]],
            6 => op.owned_real_inputs = vec![scope[0], scope[1], [82; 32]],
            7 => op.owned_real_inputs = vec![[82; 32]],
            8 => op.candidate_scope = [scope[0]; 2],
            9 => op.original = Some(tx),
            10 => op.bytes.length = 0,
            11 => op.bytes.length = MAX_BLOB + 1,
            12 => op.bytes.chunks = 0,
            13 => op.bytes.length -= 1,
            14 => op.bytes.chunks += 1,
            15 => op.bytes.length = u64::MAX,
            _ => unreachable!(),
        }
        batch.retained(key(b"p/op/", &tx), &op).unwrap();
        expected.push((tx, case == 0));
    }
    for case in 0..8u8 {
        let tx = [100 + case; 32];
        let mut receipt = ReceiptRecord {
            tx,
            bytes: blob(1),
            candidate_scope: [[80; 32], [81; 32]],
            sequence: 1,
        };
        match case {
            0 => {}
            1 => receipt.tx = [200; 32],
            2 => receipt.sequence = 0,
            3 => receipt.sequence = 17,
            4 => receipt.bytes.length = 0,
            5 => receipt.bytes.length = MAX_BLOB + 1,
            6 => receipt.bytes.chunks = 2,
            7 => receipt.candidate_scope = [[80; 32]; 2],
            _ => unreachable!(),
        }
        batch.retained(key(b"p/receipt/", &tx), &receipt).unwrap();
    }
    // Selected sequence points to an omitted required record. An absent point
    // alone is DATA absence; enumerating declared history must fail closed.
    batch
        .retained(sequence_key(OP_SEQUENCE, 1), &[180u8; 32])
        .unwrap();
    store.commit(batch).unwrap();
    for (tx, valid) in expected {
        assert_eq!(store.operation(&tx).is_ok(), valid);
    }
    for case in 0..8u8 {
        assert_eq!(store.receipt(&[100 + case; 32]).is_ok(), case == 0);
    }
    assert!(store.operation(&[180; 32]).unwrap().is_none());
    assert!(store.history(HistoryKind::Operations, None, 1).is_err());
    let mut output = Vec::new();
    assert!(store.stream_blob(&blob(1), &mut output).is_err());
    assert!(output.is_empty());
    assert!(store.audit().is_err());
}

#[test]
fn opaque_history_cursor_refuses_foreign_store_range_and_changed_selection() {
    let aroot = isolated_directory();
    let broot = isolated_directory();
    let mut a = isolated_store(&aroot, [1; 32], [2; 32]);
    let mut b = isolated_store(&broot, [1; 32], [2; 32]);
    for _ in 0..3 {
        a.consume_counter(false).unwrap();
        b.consume_counter(false).unwrap();
    }
    assert_eq!(a.generation(), b.generation());
    let first = a.history(HistoryKind::Events, None, 1).unwrap();
    let cursor = first.next.unwrap();
    assert!(a.history(HistoryKind::Events, Some(&cursor), 1).is_ok());
    assert!(b.history(HistoryKind::Events, Some(&cursor), 1).is_err());
    assert!(a.history(HistoryKind::Receipts, Some(&cursor), 1).is_err());
    a.consume_counter(false).unwrap();
    assert!(a.history(HistoryKind::Events, Some(&cursor), 1).is_err());
}

#[test]
fn selected_metadata_context_substitution_and_legacy_future_debt_reset_are_rejected() {
    let root = isolated_directory();
    let mut store = isolated_store(&root, [1; 32], [2; 32]);
    // Genuine encrypted storage, synthetic ledger-only legacy obligation. No
    // migration/monetary authority is inferred from this test-only DATA credit.
    let mut credit = completion_credit([210; 32], false, 1024, true).unwrap();
    credit.done = 1;
    let mut batch = store.batch();
    store.install_credit(&mut batch, credit).unwrap();
    batch.metadata.active_ordinary = 1;
    store.commit(batch).unwrap();
    let metadata = store.metadata.clone();
    audit_credit_engine(&mut store.engine, &metadata).unwrap();
    let mut erased_legacy = metadata.clone();
    erased_legacy.completion.legacy_obligation_highwater = 0;
    assert!(erased_legacy.validate().is_ok());
    assert!(audit_credit_engine(&mut store.engine, &erased_legacy).is_err());
    let mut erased_future = metadata.clone();
    erased_future.completion.future_object_remaining = 0;
    erased_future.completion.future_head_remaining = 0;
    erased_future.completion.future_object_assigned_highwater = 0;
    erased_future.completion.future_head_assigned_highwater = 0;
    // Zero scalar totals alone cannot authenticate removal of retained debt;
    // the actual anchored-record audit rejects the intact nonzero assignment.
    assert!(erased_future.validate().is_ok());
    assert!(audit_credit_engine(&mut store.engine, &erased_future).is_err());
    let mut foreign = metadata;
    foreign.network = [250; 32];
    let mut transaction = store.engine.transaction().unwrap();
    transaction
        .set_metadata(&encode(&foreign).unwrap())
        .unwrap();
    transaction.commit().unwrap();
    drop(store);
    assert!(matches!(
        WalletStore::open(
            &root.join("wallet"),
            &root.join("keyring"),
            [1; 32],
            [2; 32]
        ),
        Err(WalletError::Network)
    ));
}
