//! Actual callbacks over a fresh genuine public fixture from the store test.
//! Adversarial ordinary certificate is cryptographically real, intentionally
//! independent of the honest durable history tested by the store component.
use super::*;
use cec_core::swap::Control;
use std::{fs, path::PathBuf};
fn block(height: u64, seconds: i64) -> BlockContext {
    BlockContext {
        height,
        time: Some(ConsensusTime {
            seconds,
            nanos: 123,
        }),
    }
}
fn apply(l: &mut Ledger, c: &cec_crypto::NativeCrypto, b: BlockContext, entries: &[Vec<u8>]) {
    let p = l.prepare_with_context(c, b, entries).unwrap();
    l.activate(&p).unwrap();
}
fn app(genesis: &Ledger, snapshot: Ledger, c: Arc<cec_crypto::NativeCrypto>) -> CecApplication {
    CecApplication::from_public_snapshot_for_test(
        Arc::new(ApplicationGenesis::from_verified_ledger_for_test(
            genesis.clone(),
            c.clone(),
        )),
        snapshot,
        c,
        (genesis.context(), genesis.genesis_hash()),
    )
    .unwrap()
}
fn proposal(
    app: &CecApplication,
    height: u64,
    seconds: i64,
    txs: Vec<Vec<u8>>,
    bound: usize,
) -> Vec<Vec<u8>> {
    app.prepare_proposal(RequestPrepareProposal {
        height: height as i64,
        time: Some(tendermint_proto::google::protobuf::Timestamp {
            seconds,
            nanos: 123,
        }),
        max_tx_bytes: bound as i64,
        txs: txs.into_iter().map(Into::into).collect(),
        ..Default::default()
    })
    .txs
    .into_iter()
    .map(|x| x.to_vec())
    .collect()
}
#[test]
#[ignore = "requires exact freshly generated public S2 store fixture, genuine crypto, no signer access"]
fn genuine_swap_prepare_proposal_scope_capacity_and_completion_priority() {
    let root = PathBuf::from(
        std::env::var_os("CEC_S2_PUBLIC_FIXTURE_ROOT").expect("exact public fixture root"),
    );
    assert!(root.is_absolute());
    let c = Arc::new(cec_crypto::NativeCrypto::checked_new().unwrap());
    let read = |name: &str| {
        let path = root.join(name);
        let m = fs::symlink_metadata(&path).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink() && m.len() <= 64 * 1024 * 1024);
        fs::read(path).unwrap()
    };
    let genesis = Ledger::initialize(
        &c,
        &read("descriptor.json"),
        &read("genesis.json"),
        &read("genesis.bin"),
    )
    .unwrap();
    let seal = read("seal-active.bin");
    let fund = read("fund-active.bin");
    let ordinary = read("adversarial-ordinary.bin");
    let mut sealed = genesis.clone();
    apply(&mut sealed, &c, block(1, 100), &[seal]);
    for entry in [&fund, &ordinary] {
        assert!(
            sealed
                .validate_checkpoint_entry_with_context(&c, block(2, 130), entry)
                .is_ok()
        );
    }
    let application = app(&genesis, sealed.clone(), c.clone());
    for offered in [
        vec![fund.clone(), ordinary.clone()],
        vec![ordinary.clone(), fund.clone()],
    ] {
        let selected = proposal(&application, 2, 130, offered, 32 * 1024 * 1024);
        assert_eq!(selected.len(), 1);
        assert!(
            sealed
                .prepare_with_context(&c, block(2, 130), &selected)
                .is_ok()
        );
    }
    let selected = proposal(&application, 2, 130, vec![fund.clone()], 32 * 1024 * 1024);
    assert_eq!(selected, vec![fund.clone()]);
    let p = sealed
        .prepare_with_context(&c, block(2, 130), &selected)
        .unwrap();
    assert_eq!(p.payments().len(), 0);
    let mut active = sealed.clone();
    active.activate(&p).unwrap();
    assert_eq!(active.reserved_swap_leaves(), 2);
    assert_eq!(active.tree_size(), sealed.tree_size());
    assert_eq!(active.burned(), 1);
    let claim = read("claim.bin");
    let other = read("seal-other.bin");
    assert!(
        active
            .validate_checkpoint_entry_with_context(&c, block(3, 199), &other)
            .is_ok()
    );
    let bound = native_transaction_size(other.len()).unwrap();
    assert!(
        native_transaction_size(claim.len()).unwrap()
            + native_transaction_size(other.len()).unwrap()
            > bound
    );
    let window = active.descriptor().limits().max_checkpoint_transactions * 4;
    let mut offered = vec![other.clone(); window + 1];
    offered.push(claim.clone());
    let application = app(&genesis, active.clone(), c.clone());
    let selected = proposal(&application, 3, 199, offered, bound);
    assert_eq!(selected, vec![claim.clone()]);
    let p = active
        .prepare_with_context(&c, block(3, 199), &selected)
        .unwrap();
    active.activate(&p).unwrap();
    assert_eq!(active.reserved_swap_leaves(), 0);
    assert_eq!(active.tree_size(), genesis.tree_size() + 2);
    assert_eq!(active.burned(), 1);
    // Lock authority never accepts the seal alias as an alternative release ID.
    let record = active.committed_swap_releases().next().unwrap();
    let alias = Control::Claim {
        lock_id: record.seal_id,
        secret: [7; 32],
    }
    .encode_entry()
    .unwrap();
    assert!(
        active
            .prepare_with_context(&c, block(4, 200), &[alias])
            .is_err()
    );
    println!(
        "S2_PROPOSAL_COMPONENT_PASS individually_valid_conflict=2 aggregate_selected=1 reserved_leaves=2 completion_after_window={} genuine_claim=1",
        window + 1
    );
    // Export only public authenticated inputs, independently replayed at the
    // exact three native header timestamps the offline signer will construct.
    use std::{
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };
    let public = root.join("signed-public");
    fs::DirBuilder::new().mode(0o700).create(&public).unwrap();
    let store = |name: &str, bytes: &[u8]| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(public.join(name))
            .unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    };
    let state = crate::genesis::EngineAppState {
        network_descriptor: genesis.descriptor().bytes().to_vec(),
        crypto_profile_descriptor: cec_crypto::ProfileArtifacts::embedded()
            .profile
            .unwrap()
            .to_vec(),
        genesis_metadata: genesis.genesis_artifacts().metadata.clone(),
        genesis_bundles: genesis.genesis_artifacts().bundles.clone(),
        config_hash: genesis.context().config,
    };
    store("app-state.json", &state.encode().unwrap());
    let mut native = genesis.clone();
    let mut schedule = vec![];
    for (index, entry) in [read("seal-active.bin"), fund, claim]
        .into_iter()
        .enumerate()
    {
        let height = index as u64 + 1;
        let before = native.state_hash();
        apply(
            &mut native,
            &c,
            block(height, 99 + height as i64),
            &[entry.clone()],
        );
        let mut row=serde_json::to_vec(&serde_json::json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(before),"post_app_hash_hex":hex::encode(native.state_hash()),"entries_hex":[hex::encode(entry)]})).unwrap();
        row.push(b'\n');
        schedule.extend(row);
    }
    store("schedule.jsonl", &schedule);
    store("cec-fixture.json",&serde_json::to_vec(&serde_json::json!({"chain_id":genesis.chain_id(),"config_hash_hex":hex::encode(genesis.context().config),"genesis_app_hash_hex":hex::encode(genesis.state_hash()),"final_app_hash_hex":hex::encode(native.state_hash()),"heights":3})).unwrap());
    println!("S2_SIGNED_PUBLIC_ROOT {}", public.display());
}

#[test]
#[ignore = "requires exact retained public S2 store fixture, genuine crypto, no signer access"]
fn genuine_swap_check_tx_claim_bursts_deadline_and_cache_isolation() {
    let root = PathBuf::from(
        std::env::var_os("CEC_S2_PUBLIC_FIXTURE_ROOT").expect("exact public fixture root"),
    );
    assert!(root.is_absolute());
    let c = Arc::new(cec_crypto::NativeCrypto::checked_new().unwrap());
    let read = |name: &str| {
        let path = root.join(name);
        let m = fs::symlink_metadata(&path).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink() && m.len() <= 64 * 1024 * 1024);
        fs::read(path).unwrap()
    };
    let genesis = Ledger::initialize(
        &c,
        &read("descriptor.json"),
        &read("genesis.json"),
        &read("genesis.bin"),
    )
    .unwrap();
    let mut active = genesis.clone();
    apply(&mut active, &c, block(1, 100), &[read("seal-active.bin")]);
    apply(&mut active, &c, block(2, 130), &[read("fund-active.bin")]);
    let claim = read("claim.bin");
    let refund = read("refund.bin");
    let record = active
        .swap_records()
        .values()
        .find(|r| r.status == cec_ledger::SwapStatus::Active)
        .unwrap();
    let lock_id = record.lock_id;
    let context = |height, seconds, nanos| BlockContext {
        height,
        time: Some(ConsensusTime { seconds, nanos }),
    };
    let before = context(3, 299, 999_999_999);
    let deadline = context(3, 300, 0);
    assert!(
        active
            .prepare_with_context(&c, before, &[claim.clone()])
            .is_ok()
    );
    assert!(
        active
            .prepare_with_context(&c, deadline, &[claim.clone()])
            .is_err()
    );
    assert!(
        active
            .prepare_with_context(&c, deadline, &[refund.clone()])
            .is_ok()
    );
    let check = |application: &CecApplication, entry: &[u8], kind: CheckTxType| {
        application
            .check_tx(RequestCheckTx {
                tx: entry.to_vec().into(),
                r#type: kind as i32,
                ..Default::default()
            })
            .code
    };
    let process = |application: &CecApplication, time: BlockContext, entry: &[u8]| {
        application
            .process_proposal(RequestProcessProposal {
                height: time.height as i64,
                time: time
                    .time
                    .map(|t| tendermint_proto::google::protobuf::Timestamp {
                        seconds: t.seconds,
                        nanos: t.nanos as i32,
                    }),
                txs: vec![entry.to_vec().into()],
                ..Default::default()
            })
            .status
    };
    let accept = response_process_proposal::ProposalStatus::Accept as i32;
    let reject = response_process_proposal::ProposalStatus::Reject as i32;
    let application = app(&genesis, active.clone(), c.clone());
    // Prime the exact earlier-time candidate. CheckTx never admits through this
    // proposal cache; a later authenticated timestamp cannot reuse that result.
    assert_eq!(process(&application, before, &claim), accept);
    let cached = application
        .candidates
        .lock()
        .unwrap()
        .get_with_context(&active, before, &[claim.clone()])
        .unwrap();
    assert_eq!(cached.block_context(), before);
    let original_hash = active.state_hash();
    let mut wrong = Vec::new();
    for i in 0u8..16 {
        let mut secret = [0; 32];
        secret[0] = i;
        wrong.push(Control::Claim { lock_id, secret }.encode_entry().unwrap());
        let mut absent = lock_id;
        absent[0] ^= 128;
        absent[31] ^= i;
        wrong.push(
            Control::Claim {
                lock_id: absent,
                secret: [7; 32],
            }
            .encode_entry()
            .unwrap(),
        );
        let mut malformed = claim.clone();
        malformed.truncate(malformed.len() - 1 - i as usize);
        wrong.push(malformed);
    }
    for kind in [CheckTxType::New, CheckTxType::Recheck] {
        for entry in &wrong {
            assert_eq!(check(&application, entry, kind), 1);
        }
        assert_eq!(check(&application, &claim, kind), 0);
        assert_eq!(check(&application, &refund, kind), 1);
    }
    assert_eq!(application.snapshot().state_hash(), original_hash);
    assert_eq!(application.snapshot().reserved_swap_leaves(), 2);
    assert!(
        application
            .candidates
            .lock()
            .unwrap()
            .get_with_context(&active, before, &[claim.clone()])
            .is_some()
    );
    assert!(
        application
            .candidates
            .lock()
            .unwrap()
            .get_with_context(&active, deadline, &[claim.clone()])
            .is_none()
    );
    assert_eq!(process(&application, deadline, &claim), reject);
    assert_eq!(process(&application, deadline, &refund), accept);
    assert!(
        application
            .candidates
            .lock()
            .unwrap()
            .get_with_context(&active, deadline, &[claim.clone()])
            .is_none()
    );
    assert_eq!(process(&application, before, &claim), accept);
    // CheckTx's clock is the actual committed snapshot. Advance via verified
    // empty checkpoints; merely offering a future proposal cannot change it.
    let mut just_before = active.clone();
    apply(&mut just_before, &c, before, &[]);
    let before_app = app(&genesis, just_before, c.clone());
    for kind in [CheckTxType::New, CheckTxType::Recheck] {
        assert_eq!(check(&before_app, &claim, kind), 0);
        assert_eq!(check(&before_app, &refund, kind), 1);
    }
    let mut expired = active.clone();
    apply(&mut expired, &c, deadline, &[]);
    let expired_app = app(&genesis, expired.clone(), c.clone());
    for kind in [CheckTxType::New, CheckTxType::Recheck] {
        for _ in 0..16 {
            assert_eq!(check(&expired_app, &claim, kind), 1);
        }
        assert_eq!(check(&expired_app, &refund, kind), 0);
    }
    let selected = proposal(
        &expired_app,
        4,
        300,
        vec![claim.clone(), refund.clone()],
        32 * 1024 * 1024,
    );
    assert_eq!(selected, vec![refund.clone()]);
    assert_eq!(expired_app.snapshot().state_hash(), expired.state_hash());
    assert_eq!(expired_app.snapshot().reserved_swap_leaves(), 2);
    let prepared = expired
        .prepare_with_context(&c, block(4, 300), &selected)
        .unwrap();
    expired.activate(&prepared).unwrap();
    assert_eq!(
        expired.swap_record(&lock_id).unwrap().status,
        cec_ledger::SwapStatus::Refunded
    );
    assert_eq!(expired.reserved_swap_leaves(), 0);
    assert_eq!(expired.tree_size(), genesis.tree_size() + 2);
    println!(
        "CEC22_CHECKTX_COMPONENT_PASS invalid_new=48 invalid_recheck=48 expired_new=16 expired_recheck=16 before=299.999999999 deadline=300.0 valid_refund_selected=1 exact_time_cache_isolated=1 native_network=0"
    );
}
