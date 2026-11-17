//! Stopped Root06/H18 capacity diagnosis. No producer, native key, signature,
//! owner command, proof or financial effect is created by this selector.
use super::*;
use cec_core::pndr_dpos_b10_a6_binding as a6;

pub(super) fn run() {
    assert_eq!(std::env::var("CEC_B10_A6_V6_H18_QUOTE_AUDIT").unwrap(), "1");
    let root = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_AREA").unwrap());
    assert_eq!(root, Path::new(a6::OWNER_HISTORY_RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let deadline = Instant::now() + Duration::from_secs(300);
    WORK_END.set(deadline).unwrap();
    let helper = PathBuf::from(std::env::var_os("CEC_B10_A6_V6_HELPER").unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    assert!(blocks.join("block-19.json").is_file());
    assert!(!blocks.join("block-20.json").exists());
    let authorization = resume::private_file(&root.join("authorization.json"), 262144);
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root.join("proof-profile")).unwrap();
    let mut loaded = profile
        .load_application(
            &helper,
            &engine,
            id(&permit["engine_genesis_sha256"]),
            id(&permit["config_hash_hex"]),
            Some(&authorization),
            deadline,
        )
        .unwrap();
    let rpc = signed::PublicRpc::new(blocks.clone());
    loaded
        .bind_b10_local_rpc(&engine, id(&permit["engine_genesis_sha256"]), &rpc.url())
        .unwrap();
    let replay = loaded.ledger().replay_history_verifier(&blocks).unwrap();
    let genesis = Arc::new(loaded);
    let mut writers = Vec::new();
    for index in 0..4 {
        let writer = Arc::new(
            DurableWriter::open_nam_with_limits_and_replay_history(
                config(&root, index),
                genesis.ledger().clone(),
                limits(),
                &replay,
            )
            .unwrap(),
        );
        assert_eq!(writer.snapshot().unwrap().height(), 18);
        assert_eq!(
            writer
                .financial_handover_status()
                .unwrap()
                .lifetime_known_originals,
            1
        );
        writers.push(writer);
    }
    let api: SocketAddr = permit["nodes"][0]["api_address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let mut retained = owner_resume::open_stopped(
        &root,
        genesis.clone(),
        &helper,
        &engine,
        &writers,
        api,
        18,
        17,
    )
    .unwrap();
    let candidate_sha = hex::encode(Sha256::digest(&retained.raw));
    let mut quotes = Vec::new();
    for (index, writer) in writers.iter().enumerate() {
        let before = writer.status().unwrap();
        let before_financial = writer.financial_handover_status().unwrap();
        let before_state = writer.snapshot().unwrap().state_hash();
        let row = match writer.test_retained_claim_capacity_quote(&retained.raw) {
            Ok((future, padding, cap, refusal, fresh)) => {
                json!({"writer":index,"future":future,"padding":padding,"cap":cap,"refusal":refusal,"fresh":fresh})
            }
            Err(error) => json!({"writer":index,"quote_error":error.to_string()}),
        };
        assert_eq!(writer.status().unwrap(), before);
        assert_eq!(
            writer.financial_handover_status().unwrap(),
            before_financial
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), before_state);
        quotes.push(row);
    }
    retained.check_unchanged().unwrap();
    let record = json!({"status":"A6_H18_CAPACITY_QUOTE_DIAGNOSTIC_COMPLETE","root":root,
        "committed_height":18,"already_signed_cached_selector":19,"protected_owner_height":17,
        "candidate_sha256":candidate_sha,"quotes":quotes,"writer_sequence_ledger_and_financial_status_unchanged":true,
        "protected_owner":retained.audit_record(),"native_signatures":0,"new_owner_commands":0,
        "new_proofs":0,"private_native_signer_opens":0});
    retain_json(&root.join("h18-capacity-quote-audit.json"), &record);
    println!(
        "A6_H18_CAPACITY_QUOTE_DIAGNOSTIC {}",
        serde_json::to_string(&record).unwrap()
    );
    drop(retained);
    drop(writers);
    drop(genesis);
    drop(rpc);
}
