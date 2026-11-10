//! P8 time/pin vectors are DATA. The ignored integration reuses genuinely signed
//! public history through the native verifier and exact CLI handler. Its scripted
//! clock and independently configured fixture pin origin are COMPONENT assumptions,
//! not operational clock security or an independent checkpoint delivery service.
use super::*;
use crate::cli::{NamProfileFiles, NodeOptions};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

fn time(seconds: i64, nanos: u32) -> ConsensusTime {
    ConsensusTime { seconds, nanos }
}

struct ScriptClock(VecDeque<ConsensusTime>);
impl ScriptClock {
    fn new(times: impl IntoIterator<Item = ConsensusTime>) -> Self {
        Self(times.into_iter().collect())
    }
    fn fixed(now: ConsensusTime, reads: usize) -> Self {
        Self::new(std::iter::repeat_n(now, reads))
    }
}
impl ClientClock for ScriptClock {
    fn now(&mut self) -> Result<ConsensusTime> {
        self.0.pop_front().ok_or(ClientTrustError::Clock)
    }
}

/// Public evidence-shaped arithmetic DATA cannot instantiate ClientTrust. The
/// real authorization tests below obtain their replay and anchor inside bootstrap.
fn header_data(at: ConsensusTime) -> BlockEvidence {
    BlockEvidence {
        height: 2,
        consensus_time: Some(at),
        block_hash: [1; 32],
        block_file_sha256: [2; 32],
        commit_file_sha256: [3; 32],
        data_hash: [4; 32],
        validator_hash: [5; 32],
        result_hash: [6; 32],
        state_hash: [7; 32],
        resource_usage: [0; 7],
        fee_rates: vec![],
    }
}

#[test]
fn data_exact_expiry_future_and_invalid_clock_edges() {
    let anchor = Anchor::verified(&header_data(time(100, 123))).unwrap();
    assert_eq!(anchor.expires, time(432_100, 123));
    assert!(matches!(
        anchor.usable(time(100, 122)),
        Err(ClientTrustError::FutureAnchor)
    ));
    assert!(anchor.usable(time(100, 123)).is_ok());
    assert!(anchor.usable(time(432_100, 122)).is_ok());
    for now in [time(432_100, 123), time(432_100, 124), time(432_101, 0)] {
        assert!(matches!(anchor.usable(now), Err(ClientTrustError::Expired)));
    }
    for invalid in [time(-1, 0), time(0, 1_000_000_000), time(i64::MAX, 0)] {
        assert!(matches!(
            checked_time(invalid),
            Err(ClientTrustError::Clock)
        ));
        assert!(matches!(
            Anchor::verified(&header_data(invalid)),
            Err(ClientTrustError::Clock)
        ));
    }
    let maximum = cec_core::block_context::MAX_CONSENSUS_SECONDS as i64;
    assert!(matches!(
        Anchor::verified(&header_data(time(maximum, 0))),
        Err(ClientTrustError::Clock)
    ));
    let edge = Anchor::verified(&header_data(time(maximum - TRUST_SECONDS, 999_999_999))).unwrap();
    assert_eq!(edge.expires, time(maximum, 999_999_999));
    assert!(matches!(
        edge.usable(edge.expires),
        Err(ClientTrustError::Expired)
    ));
    let mut missing = header_data(time(1, 0));
    missing.consensus_time = None;
    assert!(matches!(
        Anchor::verified(&missing),
        Err(ClientTrustError::Context)
    ));
    assert!(matches!(
        ScriptClock::new([]).now(),
        Err(ClientTrustError::Clock)
    ));
}

fn pin_json(identity: &ChainIdentity, height: u64, hash: Id) -> Value {
    json!({
        "schema":"cec-s07-independent-header-pin-v1",
        "chain_id":identity.chain_id,
        "engine_genesis_sha256":hex::encode(identity.engine_genesis_sha256),
        "cec_genesis_hash":hex::encode(identity.cec_genesis_hash),
        "descriptor":hex::encode(identity.descriptor),
        "config_hash":hex::encode(identity.config_hash),
        "local_profile":hex::encode(identity.local_profile),
        "header_height":height,
        "header_hash":hex::encode(hash),
    })
}
fn parse_pin(value: &Value) -> Result<IndependentHeaderPin> {
    IndependentHeaderPin::from_json(&serde_json::to_vec(value).unwrap())
}

#[test]
fn data_pin_parser_is_bounded_and_does_not_promote_reports_or_trusted_booleans() {
    let identity = ChainIdentity {
        chain_id: "component-only".into(),
        engine_genesis_sha256: [1; 32],
        cec_genesis_hash: [2; 32],
        descriptor: [3; 32],
        config_hash: [4; 32],
        local_profile: [5; 32],
    };
    let valid = pin_json(&identity, 2, [6; 32]);
    assert_eq!(parse_pin(&valid).unwrap().header_height(), 2);
    for (field, replacement) in [
        ("schema", json!("cec-s07-current-client-observation-v1")),
        ("header_height", json!(1)),
        ("header_height", json!(u64::MAX)),
        ("header_hash", json!("AB".repeat(32))),
        ("header_hash", json!("01".repeat(31))),
        ("chain_id", json!("x".repeat(129))),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = replacement;
        assert!(matches!(
            parse_pin(&invalid),
            Err(ClientTrustError::IndependentTrust)
        ));
    }
    let mut asserted = valid.clone();
    asserted["trusted"] = true.into();
    assert!(matches!(
        parse_pin(&asserted),
        Err(ClientTrustError::IndependentTrust)
    ));
    assert!(matches!(
        IndependentHeaderPin::from_json(&vec![b' '; 4097]),
        Err(ClientTrustError::IndependentTrust)
    ));
    // Decoded replay/report fields have no path into the sealed authorization.
    assert!(matches!(
        parse_pin(&json!({"height":2,"state_hash":"00","trusted":true})),
        Err(ClientTrustError::IndependentTrust)
    ));
}

fn args(
    engine: &Path,
    blocks: &Path,
    helper: &Path,
    profile: &Path,
    pin: &Path,
    engine_sha: Id,
    config: Id,
) -> Vec<String> {
    vec![
        "--s07-client-observe".into(),
        "--profile".into(),
        profile.display().to_string(),
        "--genesis".into(),
        engine.display().to_string(),
        "--genesis-sha256".into(),
        hex::encode(engine_sha),
        "--config-hash".into(),
        hex::encode(config),
        "--native-helper".into(),
        helper.display().to_string(),
        "--blocks".into(),
        blocks.display().to_string(),
        "--height".into(),
        "1".into(),
        "--trusted-header".into(),
        pin.display().to_string(),
    ]
}
fn set_arg(arguments: &mut [String], option: &str, value: impl Into<String>) {
    let i = arguments.iter().position(|a| a == option).unwrap();
    arguments[i + 1] = value.into();
}

#[test]
fn data_current_mode_refuses_ambiguous_and_service_options() {
    let base = args(
        Path::new("engine"),
        Path::new("blocks"),
        Path::new("helper"),
        Path::new("profile"),
        Path::new("pin"),
        [1; 32],
        [2; 32],
    );
    assert!(NodeOptions::parse(base.clone().into_iter()).is_ok());
    for extra in [
        vec!["--replay"],
        vec!["--inspect"],
        vec!["--create"],
        vec!["--s07-development"],
        vec!["--store", "db"],
        vec!["--identity", "identity"],
        vec!["--listen", "127.0.0.1:1"],
        vec!["--engine-rpc", "http://127.0.0.1:1"],
        vec!["--dpos-local-authorization", "permit"],
    ] {
        let mut invalid = base.clone();
        invalid.extend(extra.into_iter().map(str::to_owned));
        assert!(NodeOptions::parse(invalid.into_iter()).is_err());
    }
    for height in ["0", "18446744073709551615", "invalid"] {
        let mut invalid = base.clone();
        set_arg(&mut invalid, "--height", height);
        assert!(NodeOptions::parse(invalid.into_iter()).is_err());
    }
    let mut missing_pin = base.clone();
    missing_pin.truncate(missing_pin.len() - 2);
    assert!(NodeOptions::parse(missing_pin.into_iter()).is_err());
    let mut historical = base;
    historical.remove(0);
    historical.truncate(historical.len() - 2);
    historical.extend(["--replay".into(), "--s07-development".into()]);
    let historical = NodeOptions::parse(historical.into_iter()).unwrap();
    assert!(historical.replay && historical.s07_development && !historical.s07_client_observe);
}

fn sha(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn id(encoded: &str) -> Id {
    hex::decode(encoded).unwrap().try_into().unwrap()
}

/// Only these reviewed public inputs may be read from the retained parent. No
/// recursive parent traversal can reach its owner/database/identity/signing data.
fn public_inputs(parent: &Path) -> Vec<PathBuf> {
    let mut files = [
        "genesis.bin",
        "descriptor.json",
        "pins.json",
        "signed-public/engine-genesis.json",
    ]
    .map(|s| parent.join(s))
    .to_vec();
    for entry in fs::read_dir(parent.join("signed-public/blocks")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        assert!(entry.file_type().unwrap().is_file());
        let recognized = ["block-", "commit-", "validators-"].iter().any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|s| s.strip_suffix(".json"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        });
        assert!(recognized, "unexpected public history filename");
        files.push(entry.path());
    }
    files.sort();
    files
}
fn manifest(files: &[PathBuf]) -> Vec<Id> {
    files
        .iter()
        .map(|p| {
            assert!(fs::symlink_metadata(p).unwrap().is_file());
            sha(&fs::read(p).unwrap())
        })
        .collect()
}
fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn copy_blocks(source: &Path, target: &Path) {
    private_dir(target);
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(120)
}
fn pinned(identity: &ChainIdentity, height: u64, hash: Id) -> IndependentHeaderPin {
    parse_pin(&pin_json(identity, height, hash)).unwrap()
}

#[test]
#[ignore = "requires CEC_S07_P8_PUBLIC retained public-only history and CEC_S07_OBSERVER exact pinned helper"]
fn genuine_retained_signed_history_client_trust_and_cli_handler() {
    let retained = PathBuf::from(
        std::env::var_os("CEC_S07_P8_PUBLIC").expect("retained public-material parent"),
    );
    let helper =
        PathBuf::from(std::env::var_os("CEC_S07_OBSERVER").expect("exact pinned S07 observer"));
    let inputs = public_inputs(&retained);
    let before_inputs = manifest(&inputs);
    let work_parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local");
    let work = work_parent.join(format!(
        "s07-p8-client-trust-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    private_dir(&work);
    let blocks = work.join("blocks");
    copy_blocks(&retained.join("signed-public/blocks"), &blocks);
    let engine = work.join("engine-genesis.json");
    fs::copy(retained.join("signed-public/engine-genesis.json"), &engine).unwrap();
    let engine_sha = sha(&fs::read(&engine).unwrap());
    let engine_json: Value = serde_json::from_slice(&fs::read(&engine).unwrap()).unwrap();
    let config = id(engine_json["app_state"]["config_hash_hex"]
        .as_str()
        .unwrap());
    let pins: [Id; 4] =
        serde_json::from_slice(&fs::read(retained.join("pins.json")).unwrap()).unwrap();
    let profile_dir = work.join("profile");
    private_dir(&profile_dir);
    // Exercise the maintained exported-material loader, not a new trust setter.
    // NamProfileFiles independently derives/checks the exported public material.
    let artifacts = cec_nam::proof::Artifacts::derive().unwrap();
    assert_eq!(artifacts.identity(), pins[1]);
    fs::write(
        profile_dir.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    )
    .unwrap();
    fs::write(
        profile_dir.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    )
    .unwrap();
    fs::write(
        profile_dir.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    )
    .unwrap();
    fs::write(profile_dir.join("initialization-trust.json"), serde_json::to_vec(&json!({
        "schema":"cec-nam-initialization-trust-v1", "genesis_artifact":hex::encode(pins[0]),
        "proof":hex::encode(pins[1]), "policy":hex::encode(pins[2]), "descriptor":hex::encode(pins[3]),
    })).unwrap()).unwrap();
    drop(artifacts);
    let profile = NamProfileFiles::load(&profile_dir).unwrap();
    let pin_path = work.join("independent-header.json");
    let arguments = args(
        &engine,
        &blocks,
        &helper,
        &profile_dir,
        &pin_path,
        engine_sha,
        config,
    );
    let options = NodeOptions::parse(arguments.clone().into_iter()).unwrap();
    let genesis = options.load_genesis(&profile).unwrap();
    let initial_hash = genesis.ledger().state_hash();
    let identity = ChainIdentity::from_genesis(&genesis).unwrap();
    assert!(!genesis.ledger().descriptor().network_admission_allowed());
    assert!(options.load_writer(&genesis).is_err());
    // Exact fixture expectations configured separately from the transported
    // history. Their origin is a declared COMPONENT assumption, not a witness.
    let hash2 = id("f6c6a6b7d16bb47d354695b511bda7eb616c8cd18ae711bf6348574061ec5798");
    let hash3 = id("d5823dad309d5609387e4c367fcc91ffa6a7afd5d741cb02c83ca4b28e3c9dd7");
    let hash8 = id("cbb63e8ea6c0be70e838532565a7932627b40331657bb5e16ecddeee187b0363");
    let pin2 = pin_json(&identity, 2, hash2);
    fs::write(&pin_path, serde_json::to_vec(&pin2).unwrap()).unwrap();
    let old_deadline = time(432_101, 123);
    let just_before = time(432_101, 122);
    let mut clock = ScriptClock::fixed(just_before, 3);
    let observation = options
        .observe_s07_with_clock(genesis.clone(), &mut clock)
        .unwrap();
    let value = serde_json::to_value(&observation).unwrap();
    assert_eq!(value["schema"], "cec-s07-current-client-observation-v1");
    assert_eq!(value["status"], "S07_CLIENT_TRUST_VALID_AT_CHECKED_TIME");
    assert_eq!(value["state_height"], 1);
    assert_eq!(value["anchor_height"], 2);
    assert_eq!(value["anchor_hash"], hex::encode(hash2));
    assert_eq!(
        value["state_hash"],
        "1c801f5778691b20f5c00c70516388234a7318d9b13f139ae3b11bb6ca4f3ba1"
    );
    assert_eq!(value["anchor_time"], json!({"seconds":101,"nanos":123}));
    assert_eq!(
        value["evaluated_at"],
        serde_json::to_value(just_before).unwrap()
    );
    assert_eq!(
        value["expires_at"],
        serde_json::to_value(old_deadline).unwrap()
    );
    assert!(value.get("latest").is_none() && value.get("trusted").is_none());
    let error = options
        .observe_s07_with_clock(genesis.clone(), &mut ScriptClock::fixed(old_deadline, 3))
        .unwrap_err();
    assert_eq!(error.to_string(), "S07_CLIENT_TRUST_EXPIRED"); // No historical-success fallback.
    let error = options
        .observe_s07_with_clock(
            genesis.clone(),
            &mut ScriptClock::new([just_before, just_before, old_deadline]),
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "S07_CLIENT_TRUST_EXPIRED"); // Expiry at the actual use boundary.

    let mut valid = ClientTrust::bootstrap(
        &genesis,
        &helper,
        &engine,
        &blocks,
        pinned(&identity, 2, hash2),
        &mut ScriptClock::fixed(just_before, 2),
        deadline(),
    )
    .unwrap();
    valid
        .renew(
            &genesis,
            &helper,
            &engine,
            &blocks,
            3,
            &mut ScriptClock::fixed(just_before, 2),
            deadline(),
        )
        .unwrap();
    assert_eq!(valid.anchor.hash, hash3);
    assert_eq!(valid.anchor.expires, time(432_102, 123));
    let renewed = valid
        .observe(&mut ScriptClock::fixed(old_deadline, 1))
        .unwrap();
    assert_eq!(renewed.state_height, 2);
    assert_eq!(renewed.anchor_height, 3);
    assert_eq!(
        renewed.state_hash,
        hex::encode(valid.replay.ledger().state_hash())
    );
    assert_eq!(renewed.root, hex::encode(valid.replay.ledger().root()));
    assert!(matches!(
        valid.renew(
            &genesis,
            &helper,
            &engine,
            &blocks,
            3,
            &mut ScriptClock::fixed(old_deadline, 1),
            deadline()
        ),
        Err(ClientTrustError::Pin)
    ));

    let mut crossing = ClientTrust::bootstrap(
        &genesis,
        &helper,
        &engine,
        &blocks,
        pinned(&identity, 2, hash2),
        &mut ScriptClock::fixed(just_before, 2),
        deadline(),
    )
    .unwrap();
    let source_state = crossing.replay.ledger().state_hash();
    assert!(matches!(
        crossing.renew(
            &genesis,
            &helper,
            &engine,
            &blocks,
            3,
            &mut ScriptClock::new([just_before, old_deadline]),
            deadline()
        ),
        Err(ClientTrustError::Expired)
    ));
    assert_eq!(crossing.anchor.hash, hash2);
    assert_eq!(crossing.replay.ledger().state_hash(), source_state);
    // Several identical untrusted old histories do not create new authority.
    // This is request-ordering DATA, not a live multi-peer experiment.
    for _ in 0..3 {
        assert!(matches!(
            crossing.renew(
                &genesis,
                &helper,
                &engine,
                &blocks,
                8,
                &mut ScriptClock::fixed(old_deadline, 1),
                deadline()
            ),
            Err(ClientTrustError::Expired)
        ));
    }
    assert!(matches!(
        crossing.observe(&mut ScriptClock::fixed(old_deadline, 1)),
        Err(ClientTrustError::Expired)
    ));
    crossing
        .rebootstrap(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pinned(&identity, 8, hash8),
            &mut ScriptClock::fixed(old_deadline, 2),
            deadline(),
        )
        .unwrap();
    let recovered = crossing
        .observe(&mut ScriptClock::fixed(old_deadline, 1))
        .unwrap();
    assert_eq!((recovered.state_height, recovered.anchor_height), (7, 8));
    assert_eq!(recovered.anchor_time, time(107, 123));
    assert_eq!(recovered.expires_at, time(432_107, 123));
    assert_eq!(
        recovered.state_hash,
        "81aa882406fc274d005bfb42cf1ae92a6b7a3e95092c82b6e9539de6e3707996"
    );
    assert!(matches!(
        crossing.rebootstrap(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pinned(&identity, 8, [0x55; 32]),
            &mut ScriptClock::new([]),
            deadline()
        ),
        Err(ClientTrustError::Pin)
    ));
    assert!(matches!(
        crossing.rebootstrap(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pinned(&identity, 2, hash2),
            &mut ScriptClock::new([]),
            deadline()
        ),
        Err(ClientTrustError::Pin)
    ));
    assert!(matches!(
        crossing.observe(&mut ScriptClock::fixed(just_before, 1)),
        Err(ClientTrustError::ClockRollback)
    ));
    assert!(matches!(
        crossing.observe(&mut ScriptClock::new([])),
        Err(ClientTrustError::Clock)
    ));
    let recovered_hash = crossing.replay.ledger().state_hash();
    assert!(matches!(
        crossing.observe(&mut ScriptClock::fixed(time(432_107, 123), 1)),
        Err(ClientTrustError::Expired)
    ));
    assert_eq!(crossing.replay.ledger().state_hash(), recovered_hash);

    // A fresh process/import still uses the signed age, not acquisition time.
    assert!(matches!(
        ClientTrust::bootstrap(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pinned(&identity, 2, hash2),
            &mut ScriptClock::fixed(old_deadline, 2),
            deadline()
        ),
        Err(ClientTrustError::Expired)
    ));
    assert!(matches!(
        ClientTrust::bootstrap(
            &genesis,
            &helper,
            &engine,
            &blocks,
            pinned(&identity, 2, [0x44; 32]),
            &mut ScriptClock::fixed(just_before, 2),
            deadline()
        ),
        Err(ClientTrustError::Pin)
    ));
    for field in [
        "chain_id",
        "local_profile",
        "engine_genesis_sha256",
        "cec_genesis_hash",
        "descriptor",
        "config_hash",
    ] {
        let mut wrong = pin2.clone();
        wrong[field] = if field == "chain_id" {
            json!("wrong-chain")
        } else {
            json!("55".repeat(32))
        };
        assert!(matches!(
            ClientTrust::bootstrap(
                &genesis,
                &helper,
                &engine,
                &blocks,
                parse_pin(&wrong).unwrap(),
                &mut ScriptClock::new([]),
                deadline()
            ),
            Err(ClientTrustError::Context)
        ));
    }
    let mut wrong_height = arguments.clone();
    set_arg(&mut wrong_height, "--height", "2");
    assert!(
        NodeOptions::parse(wrong_height.into_iter())
            .unwrap()
            .observe_s07_with_clock(genesis.clone(), &mut ScriptClock::new([]))
            .unwrap_err()
            .to_string()
            .contains("exactly F+1")
    );
    let mut wrong_config = arguments.clone();
    set_arg(&mut wrong_config, "--config-hash", "55".repeat(32));
    assert!(
        NodeOptions::parse(wrong_config.into_iter())
            .unwrap()
            .observe_s07_with_clock(genesis.clone(), &mut ScriptClock::new([]))
            .unwrap_err()
            .to_string()
            .contains("explicit launch pins")
    );
    let mut missing_pin = arguments.clone();
    set_arg(
        &mut missing_pin,
        "--trusted-header",
        work.join("missing-pin.json").display().to_string(),
    );
    assert_eq!(
        NodeOptions::parse(missing_pin.into_iter())
            .unwrap()
            .observe_s07_with_clock(genesis.clone(), &mut ScriptClock::new([]))
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_INDEPENDENT_TRUST_REQUIRED"
    );

    // Actual missing/substituted F+1 inputs refuse through the same handler.
    // Bind both verifier paths to the disposable copy; no retained file changes.
    let bad_blocks = work.join("bad-blocks");
    copy_blocks(&blocks, &bad_blocks);
    let good_follow = fs::read(bad_blocks.join("block-2.json")).unwrap();
    fs::remove_file(bad_blocks.join("block-2.json")).unwrap();
    let (bad_genesis, _) = genesis.for_component_history(&engine, &bad_blocks).unwrap();
    let bad_genesis = Arc::new(bad_genesis);
    let mut bad_args = arguments.clone();
    set_arg(&mut bad_args, "--blocks", bad_blocks.display().to_string());
    let bad_options = NodeOptions::parse(bad_args.into_iter()).unwrap();
    assert!(
        bad_options
            .observe_s07_with_clock(bad_genesis.clone(), &mut ScriptClock::fixed(just_before, 3))
            .is_err()
    );
    let mut altered: Value = serde_json::from_slice(&good_follow).unwrap();
    altered["block"]["header"]["app_hash"] = json!("55".repeat(32));
    fs::write(
        bad_blocks.join("block-2.json"),
        serde_json::to_vec(&altered).unwrap(),
    )
    .unwrap();
    assert!(
        bad_options
            .observe_s07_with_clock(bad_genesis, &mut ScriptClock::fixed(just_before, 3))
            .is_err()
    );
    // Generic/default startup does not silently load S07 or open public admission.
    let mut generic = arguments.clone();
    generic.remove(0);
    generic.truncate(generic.len() - 2);
    assert!(
        NodeOptions::parse(generic.into_iter())
            .unwrap()
            .load_genesis(&profile)
            .is_err()
    );
    assert_eq!(genesis.ledger().state_hash(), initial_hash);
    assert_eq!(manifest(&inputs), before_inputs);
    fs::remove_dir_all(work).unwrap(); // Fresh owned copies only; failures retain diagnostics.
}
