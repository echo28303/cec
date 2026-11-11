//! Retained-only F1/F2 observations: no initialization, provisioning or creation.
use super::s11_local_service_tests::{
    checkpoint_facts, ledger_facts, reopened_client_at, writer_facts,
};
use super::{NamProfileFiles, NodeOptions};
use crate::{
    genesis::ApplicationGenesis,
    observer::VerifiedReplay,
    s07_native_tests::{config, id, read, save},
};
use cec_crypto::NativeCrypto;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn initial_history(out: &Path) -> PathBuf {
    let history = std::env::var_os("CEC_S11_F2_HISTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| out.join("f2-history"));
    assert!(history.is_absolute());
    assert_eq!(history.canonicalize().unwrap(), history);
    history
}
fn options(root: &Path, out: &Path, helper: &Path, index: usize, later: bool) -> NodeOptions {
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    let mut args = vec!["--dpos-operational-entry".to_owned()];
    let history = if later {
        out.join("final-history")
    } else {
        initial_history(out)
    }
    .join(format!("slot-{index}"));
    for (key, value) in [
        (
            "--genesis",
            root.join(format!("v{index}/engine/config/genesis.json"))
                .display()
                .to_string(),
        ),
        (
            "--genesis-sha256",
            hex::encode(Sha256::digest(
                fs::read(root.join("engine-genesis.json")).unwrap(),
            )),
        ),
        (
            "--config-hash",
            public["config_hash_hex"].as_str().unwrap().to_owned(),
        ),
        ("--native-helper", helper.display().to_string()),
        ("--profile", root.join("profile").display().to_string()),
        (
            "--store",
            config(root, index).database.display().to_string(),
        ),
        (
            "--identity",
            config(root, index).identity.display().to_string(),
        ),
        (
            "--listen",
            network["nodes"][index]["abci"].as_str().unwrap().to_owned(),
        ),
        (
            "--engine-rpc",
            network["nodes"][index]["rpc"].as_str().unwrap().to_owned(),
        ),
        ("--reopen-native-history", history.display().to_string()),
    ] {
        args.extend([key.to_owned(), value]);
    }
    NodeOptions::parse(args.into_iter()).unwrap()
}
fn genesis(profile: &NamProfileFiles, opts: &NodeOptions) -> Arc<ApplicationGenesis> {
    opts.load_genesis(profile).unwrap()
}
fn hash(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}
fn stopped(root: &Path, out: &Path, helper: &Path, construct: bool) {
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let mut rows = Vec::new();
    for i in 0..3 {
        let opts = options(root, out, helper, i, false);
        let facts = if construct {
            let (app, writer, _, _) = opts.application().unwrap();
            let facts = writer_facts(root, i, &writer);
            drop(app);
            drop(writer);
            facts
        } else {
            let genesis = genesis(&profile, &opts);
            let writer = opts.load_writer(&genesis).unwrap();
            let facts = writer_facts(root, i, &writer);
            let snapshot = writer.snapshot().unwrap();
            let rpc = read(root.join("network.json"))["nodes"][i]["rpc"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(snapshot.evidence_rpc_matches(&rpc));
            assert!(
                !snapshot.evidence_history_matches(&initial_history(out).join(format!("slot-{i}")))
            );
            let native = writer
                .checkpoint_record(2)
                .unwrap()
                .unwrap()
                .native_input
                .unwrap();
            let mut context = snapshot.block_context();
            context.height = 3;
            context.engine_hash = Some([0x5a; 32]);
            if let Some(time) = context.time.as_mut() {
                time.seconds += 12;
            }
            let error = snapshot
                .prepare_with_native_context(&NativeCrypto::new(), context, &[], &native)
                .err()
                .unwrap();
            assert!(
                matches!(error, cec_ledger::LedgerError::NativeEvidence(_)),
                "live callback reached wrong refusal: {error:?}"
            );
            save(
                out.join(format!("live-isolation-{i}.json")),
                &json!({"live_rpc_retained":true,"new_callback_refusal":format!("{error:?}")}),
            );
            facts
        };
        if construct {
            save(out.join(format!("constructed-slot-{i}.json")), &facts);
        }
        assert_eq!(facts["ledger"]["height"], 2);
        rows.push(facts);
    }
    assert_eq!(rows[0]["ledger"], rows[1]["ledger"]);
    assert_eq!(rows[0]["ledger"], rows[2]["ledger"]);
    if construct {
        let before = read(out.join("stopped.json"));
        save(
            out.join("construction-comparison.json"),
            &json!({"stopped_facts_match":json!(rows)==before["writers"],"writers":rows}),
        );
        assert_eq!(json!(rows), before["writers"]);
    }
    save(
        out.join(if construct {
            "constructed.json"
        } else {
            "stopped.json"
        }),
        &json!({"writers":rows,"height":2}),
    );
}
fn refusals(root: &Path, out: &Path, helper: &Path, unfinished_only: bool) {
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let opts = options(root, out, helper, 0, false);
    let genesis = genesis(&profile, &opts);
    let baseline = hash(&config(root, 0).identity.join("cec-continuity.bin"));
    let mut results = Vec::new();
    let cases = [
        "missing-tip-commit",
        "corrupt-tip-commit",
        "wrong-chain",
        "wrong-parent",
        "wrong-authority",
        "altered-evidence",
    ];
    for case in cases {
        if unfinished_only && !matches!(case, "wrong-authority" | "altered-evidence") {
            continue;
        }
        let dir = out.join("refusals").join(case);
        fs::create_dir_all(&dir).unwrap();
        for p in fs::read_dir(initial_history(out).join("slot-0")).unwrap() {
            let p = p.unwrap().path();
            if p.is_file() {
                fs::copy(&p, dir.join(p.file_name().unwrap())).unwrap();
            }
        }
        match case {
            "missing-tip-commit" => fs::remove_file(dir.join("commit-2.json")).unwrap(),
            "corrupt-tip-commit" => fs::write(dir.join("commit-2.json"), b"{}").unwrap(),
            _ => {
                let name = "block-2.json";
                let mut data = read(dir.join(name));
                match case {
                    "wrong-chain" => {
                        data["result"]["block"]["header"]["chain_id"] = json!("crossed-chain")
                    }
                    "wrong-parent" => {
                        data["result"]["block"]["header"]["last_block_id"]["hash"] =
                            json!("00".repeat(32))
                    }
                    "wrong-authority" => {
                        data["result"]["block"]["header"]["validators_hash"] =
                            json!("00".repeat(32))
                    }
                    "altered-evidence" => {
                        data["result"]["block"]["evidence"]["evidence"] =
                            json!([{"type":"malformed-evidence"}])
                    }
                    _ => unreachable!(),
                }
                fs::write(dir.join(name), serde_json::to_vec(&data).unwrap()).unwrap();
            }
        }
        let mut bad = options(root, out, helper, 0, false);
        bad.values
            .insert("--reopen-native-history".into(), dir.display().to_string());
        let opened = bad.load_writer(&genesis);
        let error = opened.as_ref().err().map(ToString::to_string);
        drop(opened);
        let guard_unchanged =
            hash(&config(root, 0).identity.join("cec-continuity.bin")) == baseline;
        results.push(json!({"case":case,"refused":error.is_some(),"error":error,
            "guard_unchanged":guard_unchanged}));
        save(
            out.join(format!("refusal-{case}.json")),
            results.last().unwrap(),
        );
        assert!(error.is_some(), "{case} unexpectedly opened a writer");
        assert!(guard_unchanged, "{case} changed retained signing history");
    }
    if unfinished_only {
        save(
            out.join("refusals-f2.json"),
            &json!({"signed_closure_refusals":results,"reused_earlier_F1_refusals":true}),
        );
        return;
    }
    let mut no_history = options(root, out, helper, 0, false);
    no_history.values.remove("--reopen-native-history");
    assert!(no_history.load_writer(&genesis).is_err());
    save(
        out.join("refusals.json"),
        &json!({"signed_closure_refusals":results,"old_no_history_still_refuses":true}),
    );
}
fn empty_tail(history: &Path, out: &Path, index: usize) -> u64 {
    let mut heights = fs::read_dir(history)
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let name = name.to_str().unwrap();
            name.strip_prefix("block-")
                .and_then(|name| name.strip_suffix(".json"))
                .map(|height| height.parse::<u64>().unwrap())
        })
        .collect::<Vec<_>>();
    heights.sort_unstable();
    let tip = *heights.last().unwrap();
    assert!((4..=6).contains(&tip), "slot {index} final floor {tip}");
    assert_eq!(heights, (1..=tip).collect::<Vec<_>>());
    let mut checked = Vec::new();
    for height in heights {
        let block = read(history.join(format!("block-{height}.json")));
        let block = block.get("result").unwrap_or(&block);
        let txs = &block["block"]["data"]["txs"];
        let empty = txs.is_null() || txs.as_array().is_some_and(Vec::is_empty);
        checked.push(json!({"height":height,"empty_transactions":empty}));
        assert!(
            empty,
            "slot {index} captured transaction at height {height}"
        );
    }
    save(
        out.join(format!("empty-transactions-slot-{index}.json")),
        &json!({"index":index,"captured_tip":tip,"checked":checked}),
    );
    tip
}
fn final_replay(root: &Path, out: &Path, helper: &Path) {
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let public = read(root.join("public.json"));
    let native = root.join("engine-genesis.json");
    let history = out.join("final-history/slot-0");
    let genesis = ApplicationGenesis::load_operational_entry_component(
        helper,
        &native,
        &history,
        Sha256::digest(fs::read(&native).unwrap()).into(),
        id(&public["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(80);
    let s2 =
        VerifiedReplay::replay_until(&genesis, helper, &native, &history, 2, deadline).unwrap();
    let s3 =
        VerifiedReplay::replay_until(&genesis, helper, &native, &history, 3, deadline).unwrap();
    assert_eq!(
        s2.verify_follow_on_until(&genesis, helper, &native, &history, deadline)
            .unwrap()
            .height,
        3
    );
    assert_eq!(
        s3.verify_follow_on_until(&genesis, helper, &native, &history, deadline)
            .unwrap()
            .height,
        4
    );
    let stopped = read(out.join("stopped.json"));
    let expected2 = ledger_facts(s2.ledger());
    let expected3 = ledger_facts(s3.ledger());
    let initial = ledger_facts(genesis.ledger());
    for field in [
        "tree_size",
        "spends",
        "original_financial_slots_hex",
        "original_financial_keys_hex",
        "original_financial_associations",
    ] {
        assert_eq!(expected2[field], initial[field]);
        assert_eq!(expected3[field], initial[field]);
    }
    let mut rows = Vec::new();
    for i in 0..3 {
        let slot_history = out.join(format!("final-history/slot-{i}"));
        let captured_tip = empty_tail(&slot_history, out, i);
        let opts = options(root, out, helper, i, true);
        let live = opts.load_genesis(&profile).unwrap();
        let writer = opts.load_writer(&live).unwrap();
        let facts = writer_facts(root, i, &writer);
        save(out.join(format!("final-writer-slot-{i}.json")), &facts);
        assert_eq!(facts["ledger"]["height"], captured_tip);
        let before = &stopped["writers"][i];
        assert_eq!(before["ledger"], expected2);
        assert_eq!(
            checkpoint_facts(&writer.checkpoint_record(2).unwrap().unwrap()),
            before["checkpoint"]
        );
        let c = writer.checkpoint_record(3).unwrap().unwrap();
        assert_eq!(c.state_hash, s3.ledger().state_hash());
        assert_eq!(c.root, s3.ledger().root());
        assert_eq!(c.history, s3.ledger().history());
        assert_eq!(c.tree_size, s3.ledger().tree_size());
        assert_eq!(c.engine_block_hash, s3.blocks().last().unwrap().block_hash);
        let input = c.native_input.as_ref().unwrap();
        let staking = s3.ledger().staking().unwrap();
        for (actual, height) in [(&input.current, 3), (&input.next, 4)] {
            let mut expected = staking.authority_at(height).unwrap();
            expected.sort_by_key(|power| power.consensus);
            assert_eq!(actual.len(), expected.len());
            for (actual, expected) in actual.iter().zip(&expected) {
                assert_eq!(actual.consensus, expected.consensus);
                assert_eq!(actual.power, expected.power);
            }
        }
        for field in [
            "writer_public_key_hex",
            "signer_index",
            "guard_nonce_sha256",
            "guard_header_sha256",
        ] {
            assert_eq!(facts[field], before[field]);
        }
        let bytes = fs::read(config(root, i).identity.join("cec-continuity.bin")).unwrap();
        let n = usize::try_from(before["guard_bytes"].as_u64().unwrap()).unwrap();
        assert!(bytes.len() >= n);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes[..n])),
            before["guard_sha256"].as_str().unwrap()
        );
        rows.push(json!({"index":i,"captured_tip":captured_tip,"empty_transaction_heights":(1..=captured_tip).collect::<Vec<_>>(),
            "checkpoint_C3":checkpoint_facts(&c),"S3_joined_by_state_hash":expected3,
            "C3_native_authority_matches":true,"final_writer":facts,"prefix_preserved":true}));
    }
    save(
        out.join("replay.json"),
        &json!({"status":"PASS_STRICT_S2_S3","S2":expected2,"S3":expected3,"signed_headers":[3,4],"writers":rows,"empty_transactions":true}),
    );
}
#[test]
#[ignore = "authorized retained S11 F1/F2 phases only"]
fn retained_phase() {
    let root = PathBuf::from(std::env::var("CEC_S11_F1_ROOT").unwrap());
    let out = PathBuf::from(std::env::var("CEC_S11_F1_OUTPUT").unwrap());
    let helper = PathBuf::from(std::env::var("CEC_S11_F1_HELPER").unwrap());
    assert_eq!(root.canonicalize().unwrap(), root);
    assert_eq!(out.canonicalize().unwrap(), out);
    match std::env::var("CEC_S11_F1_PHASE").unwrap().as_str() {
        "stopped" => stopped(&root, &out, &helper, false),
        "constructed" => stopped(&root, &out, &helper, true),
        "query" => reopened_client_at(&root, &out.join("stopped.json"), &out.join("reopened.json")),
        "refusals" => refusals(&root, &out, &helper, false),
        "refusals-f2" => refusals(&root, &out, &helper, true),
        "final" => final_replay(&root, &out, &helper),
        _ => panic!("retained phase only"),
    }
}
