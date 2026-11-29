//! P9 COMPONENT evidence: retained genuine signed public history plus fresh local
//! guards. Every handler call reconstructs ApplicationGenesis and drops all trust
//! and file ownership before the next call: full in-process reopen, not a separate
//! process/power-cut claim. Scripted clock, independent fixture-pin origin and
//! interruption ordering are DATA assumptions, not operational clock/OS security.
use super::*;
use crate::cli::{NamProfileFiles, NodeOptions};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::Duration,
};

fn t(seconds: i64, nanos: u32) -> ConsensusTime {
    ConsensusTime { seconds, nanos }
}
struct Clock(VecDeque<ConsensusTime>);
impl Clock {
    fn new(times: impl IntoIterator<Item = ConsensusTime>) -> Self {
        Self(times.into_iter().collect())
    }
}
impl ClientClock for Clock {
    fn now(&mut self) -> Result<ConsensusTime> {
        self.0.pop_front().ok_or(ClientTrustError::Clock)
    }
}
fn data_identity() -> ChainIdentity {
    ChainIdentity {
        chain_id: "continuity-DATA".into(),
        engine_genesis_sha256: [1; 32],
        cec_genesis_hash: [2; 32],
        descriptor: [3; 32],
        config_hash: [4; 32],
        local_profile: [5; 32],
    }
}
fn data_record() -> Record {
    Record {
        schema: RECORD_SCHEMA.into(),
        revision: 1,
        identity: data_identity(),
        anchor_height: 2,
        anchor_hash: [6; 32],
        anchor_time: t(100, 123),
        state_height: 1,
        state_hash: [7; 32],
        time_floor: t(200, 0),
    }
}

#[test]
fn data_record_revision_body_and_guard_cli_constraints() {
    let old = data_record();
    let raw = old.encode().unwrap();
    assert!(raw.len() <= super::super::guard_store::MAX_PAYLOAD_BYTES);
    assert_eq!(Record::decode(&raw, &old.identity).unwrap(), old);
    let mut whitespace = raw.clone();
    whitespace.push(b' ');
    assert!(matches!(
        Record::decode(&whitespace, &old.identity),
        Err(ClientTrustError::Guard(ClientGuardError::Corrupt))
    ));
    let mut wrong = old.identity.clone();
    wrong.config_hash = [8; 32];
    assert!(matches!(
        Record::decode(&raw, &wrong),
        Err(ClientTrustError::Context)
    ));
    let mut next = old.clone();
    next.revision = 2;
    next.time_floor = t(201, 0);
    old.check_pending(&old).unwrap(); // exact selected-stage retry
    old.check_pending(&next).unwrap();
    for invalid in [
        {
            let mut r = next.clone();
            r.revision = 3;
            r
        },
        {
            let mut r = next.clone();
            r.time_floor = t(199, 0);
            r
        },
        {
            let mut r = next.clone();
            r.anchor_hash = [9; 32];
            r
        },
        {
            let mut r = next.clone();
            r.state_hash = [9; 32];
            r
        },
    ] {
        assert!(matches!(
            old.check_pending(&invalid),
            Err(ClientTrustError::Guard(ClientGuardError::Corrupt))
        ));
    }
    let mut exhausted = old.clone();
    exhausted.revision = u64::MAX;
    assert!(matches!(
        exhausted.next_revision(),
        Err(ClientTrustError::Guard(ClientGuardError::Limit))
    ));
    let mut mismatched = old.clone();
    mismatched.state_height = 2;
    assert!(matches!(
        mismatched.validate(&old.identity),
        Err(ClientTrustError::Guard(ClientGuardError::Corrupt))
    ));
    // Invalid/regressed samples are not eligible durable floor values.
    let mut source = Clock::new([t(201, 0), t(200, 0), t(-1, 0), t(202, 0)]);
    let mut monitored = FloorClock {
        source: &mut source,
        floor: Some(t(200, 0)),
        high: None,
    };
    assert_eq!(monitored.now().unwrap(), t(201, 0));
    assert!(matches!(
        monitored.now(),
        Err(ClientTrustError::ClockRollback)
    ));
    assert!(matches!(monitored.now(), Err(ClientTrustError::Clock)));
    assert_eq!(monitored.high, Some(t(201, 0)));
    assert_eq!(monitored.now().unwrap(), t(202, 0));

    let base = base_args(
        Path::new("engine"),
        Path::new("blocks"),
        Path::new("helper"),
        Path::new("profile"),
        Path::new("pin"),
        [1; 32],
        [2; 32],
        2,
    );
    for switches in [
        vec!["--create-client-guard"],
        vec!["--recover-client-guard"],
        vec![
            "--client-guard",
            "/guard",
            "--create-client-guard",
            "--recover-client-guard",
        ],
    ] {
        let mut args = base.clone();
        args.extend(switches.into_iter().map(str::to_owned));
        assert!(NodeOptions::parse(args.into_iter()).is_err());
    }
    let mut historical = base.clone();
    historical.remove(0);
    historical.truncate(historical.len() - 2); // remove independent pin option
    historical.extend([
        "--replay".into(),
        "--s07-development".into(),
        "--client-guard".into(),
        "/guard".into(),
    ]);
    assert!(NodeOptions::parse(historical.into_iter()).is_err());
    let one_shot = NodeOptions::parse(base.clone().into_iter()).unwrap();
    assert!(!one_shot.create_client_guard && !one_shot.recover_client_guard);
    for mode in [GuardMode::Create, GuardMode::Open, GuardMode::Recover] {
        assert!(
            NodeOptions::parse(guard_args(base.clone(), Path::new("/guard"), mode).into_iter())
                .is_ok()
        );
    }
}

fn base_args(
    engine: &Path,
    blocks: &Path,
    helper: &Path,
    profile: &Path,
    pin: &Path,
    engine_sha: Id,
    config: Id,
    header: u64,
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
        (header - 1).to_string(),
        "--trusted-header".into(),
        pin.display().to_string(),
    ]
}
fn guard_args(mut args: Vec<String>, guard: &Path, mode: GuardMode) -> Vec<String> {
    args.extend(["--client-guard".into(), guard.display().to_string()]);
    if mode == GuardMode::Create {
        args.push("--create-client-guard".into());
    }
    if mode == GuardMode::Recover {
        args.push("--recover-client-guard".into());
    }
    args
}
fn pin_value(identity: &ChainIdentity, height: u64, hash: Id) -> Value {
    json!({
        "schema":"cec-s07-independent-header-pin-v1", "chain_id":identity.chain_id,
        "engine_genesis_sha256":hex::encode(identity.engine_genesis_sha256),
        "cec_genesis_hash":hex::encode(identity.cec_genesis_hash),
        "descriptor":hex::encode(identity.descriptor), "config_hash":hex::encode(identity.config_hash),
        "local_profile":hex::encode(identity.local_profile), "header_height":height, "header_hash":hex::encode(hash),
    })
}
fn id(value: &str) -> Id {
    hex::decode(value).unwrap().try_into().unwrap()
}
fn sha(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

/// Deliberately nonrecursive whitelist: never visit retained owner/db/identity or
/// signing directories. These are only public P6 inputs, not a fresh campaign.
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
        assert!(entry.file_type().unwrap().is_file());
        let name = entry.file_name().into_string().unwrap();
        assert!(["block-", "commit-", "validators-"].iter().any(|prefix| {
            name.strip_prefix(prefix)
                .and_then(|n| n.strip_suffix(".json"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        }));
        files.push(entry.path());
    }
    files.sort();
    files
}
fn hashes(paths: &[PathBuf]) -> Vec<Id> {
    paths
        .iter()
        .map(|p| {
            assert!(fs::symlink_metadata(p).unwrap().is_file());
            sha(&fs::read(p).unwrap())
        })
        .collect()
}

struct Journey {
    work: PathBuf,
    engine: PathBuf,
    blocks: PathBuf,
    helper: PathBuf,
    profile_dir: PathBuf,
    profile: NamProfileFiles,
    pin: PathBuf,
    engine_sha: Id,
    config: Id,
    identity: ChainIdentity,
}
impl Journey {
    fn setup(retained: &Path, helper: PathBuf) -> Self {
        let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local")
            .canonicalize()
            .unwrap();
        let work = parent.join(format!(
            "s07-p9-continuity-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        private_dir(&work);
        let blocks = work.join("blocks");
        private_dir(&blocks);
        for entry in fs::read_dir(retained.join("signed-public/blocks")).unwrap() {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), blocks.join(entry.file_name())).unwrap();
        }
        let engine = work.join("engine-genesis.json");
        fs::copy(retained.join("signed-public/engine-genesis.json"), &engine).unwrap();
        let engine_bytes = fs::read(&engine).unwrap();
        let engine_sha = sha(&engine_bytes);
        let value: Value = serde_json::from_slice(&engine_bytes).unwrap();
        let config = id(value["app_state"]["config_hash_hex"].as_str().unwrap());
        let pins: [Id; 4] =
            serde_json::from_slice(&fs::read(retained.join("pins.json")).unwrap()).unwrap();
        let profile_dir = work.join("profile");
        private_dir(&profile_dir);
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
        let pin = work.join("independent-header.json");
        let options = NodeOptions::parse(
            base_args(
                &engine,
                &blocks,
                &helper,
                &profile_dir,
                &pin,
                engine_sha,
                config,
                2,
            )
            .into_iter(),
        )
        .unwrap();
        let genesis = options.load_genesis(&profile).unwrap();
        let identity = ChainIdentity::from_genesis(&genesis).unwrap();
        drop(genesis);
        Self {
            work,
            engine,
            blocks,
            helper,
            profile_dir,
            profile,
            pin,
            engine_sha,
            config,
            identity,
        }
    }
    fn options(&self, guard: &Path, mode: GuardMode, header: u64) -> NodeOptions {
        NodeOptions::parse(
            guard_args(
                base_args(
                    &self.engine,
                    &self.blocks,
                    &self.helper,
                    &self.profile_dir,
                    &self.pin,
                    self.engine_sha,
                    self.config,
                    header,
                ),
                guard,
                mode,
            )
            .into_iter(),
        )
        .unwrap()
    }
    fn write_pin(&self, header: u64, hash: Id) {
        fs::write(
            &self.pin,
            serde_json::to_vec(&pin_value(&self.identity, header, hash)).unwrap(),
        )
        .unwrap();
    }
    fn invoke(
        &self,
        guard: &Path,
        mode: GuardMode,
        header: u64,
        hash: Id,
        times: impl IntoIterator<Item = ConsensusTime>,
    ) -> crate::cli::CliResult<CurrentObservation> {
        self.write_pin(header, hash);
        let options = self.options(guard, mode, header);
        // Fresh loaded genesis per invocation; only public profile material is
        // shared. No ClientTrust, replay or guard handle survives this call.
        let genesis = options.load_genesis(&self.profile)?;
        let mut clock = Clock::new(times);
        let result = options.observe_s07_with_clock(genesis, &mut clock);
        if result.is_ok() {
            assert!(clock.0.is_empty(), "unexpected success clock frontier");
        }
        result
    }
    fn selected(&self, guard: &Path) -> Record {
        let files = ClientGuardFiles::open(guard).unwrap();
        assert!(files.pending().is_none());
        let record = Record::decode(files.selected().unwrap(), &self.identity).unwrap();
        assert!(record.encode().unwrap().len() <= super::super::guard_store::MAX_PAYLOAD_BYTES);
        let mut names = fs::read_dir(guard)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["lock", "selected"]);
        assert!(fs::metadata(guard.join("selected")).unwrap().len() <= 4077);
        record // files drops its stable lock before any subsequent invocation
    }
    fn stage_genuine(&self, guard: &Path, header: u64, hash: Id, at: ConsensusTime) -> Record {
        self.write_pin(header, hash);
        let options = self.options(guard, GuardMode::Open, header);
        let genesis = options.load_genesis(&self.profile).unwrap();
        let trust = ClientTrust::bootstrap(
            &genesis,
            &self.helper,
            &self.engine,
            &self.blocks,
            IndependentHeaderPin::load(&self.pin).unwrap(),
            &mut Clock::new([at, at]),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
        let old = self.selected(guard);
        let candidate = Record::from_trust(&trust, old.next_revision().unwrap(), at).unwrap();
        old.check_pending(&candidate).unwrap();
        drop(trust);
        drop(genesis);
        let mut files = ClientGuardFiles::open(guard).unwrap();
        files.fail_after_stage_once();
        assert!(matches!(
            files.select(&candidate.encode().unwrap()),
            Err(ClientGuardError::Uncertain)
        ));
        drop(files); // actual complete close before reopening either selected or stage
        let files = ClientGuardFiles::open(guard).unwrap();
        assert_eq!(files.selected().unwrap(), old.encode().unwrap());
        assert_eq!(files.pending().unwrap(), candidate.encode().unwrap());
        drop(files);
        candidate
    }
}
fn receipt(report: CurrentObservation, record: &Record) {
    let value = serde_json::to_value(report).unwrap();
    assert_eq!(value["anchor_height"], record.anchor_height);
    assert_eq!(value["state_height"], record.state_height);
    assert_eq!(value["state_hash"], hex::encode(record.state_hash));
    assert_eq!(
        value["evaluated_at"],
        serde_json::to_value(record.time_floor).unwrap()
    );
    assert_eq!(
        value["continuity"],
        json!({"schema":"cec-s07-client-continuity-v1", "revision":record.revision, "durable_time_floor":record.time_floor})
    );
}

#[test]
#[ignore = "requires CEC_S07_P8_PUBLIC whitelisted P6 public history and CEC_S07_OBSERVER exact helper"]
fn genuine_guarded_required_ancestor_refuses_without_writing() {
    let retained = PathBuf::from(
        std::env::var_os("CEC_S07_P8_PUBLIC").expect("retained public-material parent"),
    );
    let helper =
        PathBuf::from(std::env::var_os("CEC_S07_OBSERVER").expect("exact pinned observer"));
    let j = Journey::setup(&retained, helper);
    let h2 = id("f6c6a6b7d16bb47d354695b511bda7eb616c8cd18ae711bf6348574061ec5798");
    let h3 = id("d5823dad309d5609387e4c367fcc91ffa6a7afd5d741cb02c83ca4b28e3c9dd7");
    let guard = j.work.join("ancestor-guard");
    j.write_pin(3, h3);
    let genesis = j
        .options(&guard, GuardMode::Create, 3)
        .load_genesis(&j.profile)
        .unwrap();
    let bootstrap = |mode, hash, now| {
        GuardedClientTrust::bootstrap_with_ancestor(
            ClientTrustProfile::S07,
            &genesis,
            &j.helper,
            &j.engine,
            &j.blocks,
            IndependentHeaderPin::load(&j.pin).unwrap(),
            &mut Clock::new([t(now, 0), t(now + 1, 0), t(now + 2, 0), t(now + 3, 0)]),
            Instant::now() + Duration::from_secs(120),
            &guard,
            mode,
            (2, hash),
        )
    };
    assert!(matches!(
        bootstrap(GuardMode::Create, [0x55; 32], 200),
        Err(ClientTrustError::Pin)
    ));
    assert!(!guard.exists());
    drop(bootstrap(GuardMode::Create, h2, 204).unwrap());
    let before = j.selected(&guard);
    assert_eq!(before.anchor_hash, h3);
    assert!(matches!(
        bootstrap(GuardMode::Open, [0x55; 32], 208),
        Err(ClientTrustError::Pin)
    ));
    assert_eq!(j.selected(&guard), before);
    drop(bootstrap(GuardMode::Open, h2, 208).unwrap());
    let accepted = j.selected(&guard);
    assert_eq!(accepted.revision, before.revision + 1);
    let expired = accepted.anchor_time.seconds + TRUST_SECONDS + 1;
    assert!(matches!(
        bootstrap(GuardMode::Open, [0x55; 32], expired),
        Err(ClientTrustError::Pin)
    ));
    assert_eq!(j.selected(&guard), accepted);
    assert!(matches!(
        bootstrap(GuardMode::Open, h2, expired),
        Err(ClientTrustError::Expired)
    ));
    let refused = j.selected(&guard);
    assert!(refused.same_facts(&accepted));
    assert_eq!(refused.revision, accepted.revision + 1);
    assert_eq!(refused.time_floor, t(expired, 0));

    let h8 = id("cbb63e8ea6c0be70e838532565a7932627b40331657bb5e16ecddeee187b0363");
    j.write_pin(8, h8);
    let bootstrap_both = |ancestors, now| {
        GuardedClientTrust::bootstrap_with_ancestors(
            ClientTrustProfile::S07,
            &genesis,
            &j.helper,
            &j.engine,
            &j.blocks,
            IndependentHeaderPin::load(&j.pin).unwrap(),
            &mut Clock::new([t(now, 0); 4]),
            Instant::now() + Duration::from_secs(120),
            &guard,
            GuardMode::Open,
            ancestors,
        )
    };
    for wrong in [[(2, h2), (3, [0x55; 32])], [(3, h3), (2, h2)]] {
        assert!(matches!(
            bootstrap_both(wrong, expired),
            Err(ClientTrustError::Pin)
        ));
        assert_eq!(j.selected(&guard), refused);
    }
    let both = [(2, h2), (3, h3)];
    drop(bootstrap_both(both, expired).unwrap());
    let advanced = j.selected(&guard);
    assert_eq!(advanced.anchor_hash, h8);
    let expired = advanced.anchor_time.seconds + TRUST_SECONDS + 1;
    assert!(matches!(
        bootstrap_both(both, expired),
        Err(ClientTrustError::Expired)
    ));
    let refused = j.selected(&guard);
    assert!(refused.same_facts(&advanced));
    assert_eq!(refused.revision, advanced.revision + 1);
    assert_eq!(refused.time_floor, t(expired, 0));
    fs::remove_dir_all(&j.work).unwrap();
}

#[test]
#[ignore = "requires CEC_S07_P8_PUBLIC whitelisted P6 public history and CEC_S07_OBSERVER exact helper"]
fn genuine_guarded_handler_full_reopen_clock_frontier_and_exact_recovery() {
    let retained = PathBuf::from(
        std::env::var_os("CEC_S07_P8_PUBLIC").expect("retained public-material parent"),
    );
    let helper =
        PathBuf::from(std::env::var_os("CEC_S07_OBSERVER").expect("exact pinned observer"));
    let inputs = public_inputs(&retained);
    let before = hashes(&inputs);
    let j = Journey::setup(&retained, helper);
    // Independently expected fixture pins, not promoted from downloaded history.
    let h2 = id("f6c6a6b7d16bb47d354695b511bda7eb616c8cd18ae711bf6348574061ec5798");
    let h3 = id("d5823dad309d5609387e4c367fcc91ffa6a7afd5d741cb02c83ca4b28e3c9dd7");
    let h8 = id("cbb63e8ea6c0be70e838532565a7932627b40331657bb5e16ecddeee187b0363");
    let guard = j.work.join("main-guard");
    let report = j
        .invoke(
            &guard,
            GuardMode::Create,
            2,
            h2,
            [t(200, 123), t(201, 123), t(202, 123), t(203, 123)],
        )
        .unwrap();
    let first = j.selected(&guard);
    assert_eq!(
        (first.revision, first.anchor_height, first.time_floor),
        (1, 2, t(202, 123))
    );
    receipt(report, &first); // final safety S=203 is deliberately not reported as durable C
    let report = j
        .invoke(
            &guard,
            GuardMode::Open,
            3,
            h3,
            [t(204, 123), t(205, 123), t(206, 123), t(207, 123)],
        )
        .unwrap();
    let newer = j.selected(&guard);
    assert_eq!(
        (newer.revision, newer.anchor_height, newer.time_floor),
        (2, 3, t(206, 123))
    );
    receipt(report, &newer);
    // All session authority/ownership has been destroyed. Fresh invocations
    // reopen the actual files and reverify signatures; no borrowed session reset.
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 2, h2, [t(208, 123), t(209, 123)])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CONFLICTING_PIN_OR_REWIND"
    );
    let refused = j.selected(&guard);
    assert!(refused.same_facts(&newer));
    assert_eq!(refused.time_floor, t(209, 123));
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 3, [0x55; 32], [t(210, 123)])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CONFLICTING_PIN_OR_REWIND"
    );
    let refused = j.selected(&guard);
    assert!(refused.same_facts(&newer));
    assert_eq!(refused.time_floor, t(210, 123)); // rejection before selection keeps old anchor + valid clock progress
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 3, h3, [t(209, 123)])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CLOCK_ROLLBACK"
    );
    assert_eq!(j.selected(&guard), refused);
    let report = j
        .invoke(
            &guard,
            GuardMode::Open,
            3,
            h3,
            [t(211, 123), t(212, 123), t(213, 123), t(214, 123)],
        )
        .unwrap();
    receipt(report, &j.selected(&guard));
    // Selected-only recovery is not historical stage recovery. It still needs
    // the exact retained pin and normal P8 refusal-time persistence semantics.
    let prior = j.selected(&guard);
    assert_eq!(
        j.invoke(&guard, GuardMode::Recover, 2, h2, [])
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_EXACT_RECOVERY_REQUIRED"
    );
    assert_eq!(j.selected(&guard), prior);
    let block3 = j.blocks.join("block-3.json");
    let backup = j.work.join("block-3-selected-only-recovery.json");
    fs::rename(&block3, &backup).unwrap(); // disposable public copy only
    let failure = j.invoke(&guard, GuardMode::Recover, 3, h3, [t(220, 123)]);
    fs::rename(&backup, &block3).unwrap();
    let error = failure.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<ClientTrustError>(),
        Some(ClientTrustError::Replay(_))
    ));
    let failed = j.selected(&guard);
    assert!(failed.same_facts(&prior));
    assert_eq!(failed.time_floor, t(220, 123));
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 3, h3, [t(219, 123)])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CLOCK_ROLLBACK"
    );
    assert_eq!(j.selected(&guard), failed);
    let expiry3 = t(432_102, 123);
    assert_eq!(
        j.invoke(&guard, GuardMode::Recover, 3, h3, [expiry3])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_EXPIRED"
    );
    let expired = j.selected(&guard);
    assert_eq!(expired.anchor_height, 3);
    assert_eq!(expired.time_floor, expiry3);
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 3, h3, [t(432_102, 122)])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CLOCK_ROLLBACK"
    );
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 3, h3, [expiry3])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_EXPIRED"
    );
    assert_eq!(j.selected(&guard), expired);
    let report = j
        .invoke(&guard, GuardMode::Open, 8, h8, [expiry3; 4])
        .unwrap();
    let recovered = j.selected(&guard);
    assert_eq!(
        (
            recovered.anchor_height,
            recovered.state_height,
            recovered.time_floor
        ),
        (8, 7, expiry3)
    );
    receipt(report, &recovered);

    // Guard failures propagate from the actual selected handler, never to P8
    // one-shot or historical success. Existing backend tests cover unsafe files.
    assert_eq!(
        j.invoke(&j.work.join("missing-guard"), GuardMode::Open, 8, h8, [])
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_MISSING"
    );
    let held = ClientGuardFiles::open(&guard).unwrap();
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 8, h8, [])
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_LOCKED"
    );
    drop(held);
    j.write_pin(8, h8);
    let options = j.options(&guard, GuardMode::Open, 8);
    let genesis = options.load_genesis(&j.profile).unwrap();
    fs::remove_file(&j.pin).unwrap();
    assert_eq!(
        options
            .observe_s07_with_clock(genesis, &mut Clock::new([]))
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_INDEPENDENT_TRUST_REQUIRED"
    );
    assert_eq!(j.selected(&guard), recovered);
    // Existing-instance refusal precedes P8 bootstrap and any clock read,
    // including an unavailable clock or a clock already beyond anchor expiry.
    assert_eq!(
        j.invoke(&guard, GuardMode::Create, 8, h8, [])
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_EXISTING"
    );
    j.write_pin(8, h8);
    let duplicate = j.options(&guard, GuardMode::Create, 8);
    let genesis = duplicate.load_genesis(&j.profile).unwrap();
    let mut expired_clock = Clock::new([t(432_107, 123)]);
    assert_eq!(
        duplicate
            .observe_s07_with_clock(genesis, &mut expired_clock)
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_EXISTING"
    );
    assert_eq!(expired_clock.0.len(), 1);
    assert_eq!(expired_clock.0.front(), Some(&t(432_107, 123)));
    assert_eq!(j.selected(&guard), recovered);

    // Failure after durable selection must keep the newly selected facts. First
    // force rollback at S, then expiry at S during a later independent advance.
    let post = j.work.join("post-selection-guard");
    j.invoke(&post, GuardMode::Create, 2, h2, [t(200, 123); 4])
        .unwrap();
    assert_eq!(
        j.invoke(
            &post,
            GuardMode::Open,
            3,
            h3,
            [t(300, 123), t(301, 123), t(302, 123), t(301, 123)]
        )
        .unwrap_err()
        .to_string(),
        "S07_CLIENT_TRUST_CLOCK_ROLLBACK"
    );
    let selected3 = j.selected(&post);
    assert_eq!(
        (selected3.anchor_height, selected3.time_floor),
        (3, t(302, 123))
    );
    let pre8 = t(432_107, 122);
    let expiry8 = t(432_107, 123);
    assert_eq!(
        j.invoke(&post, GuardMode::Open, 8, h8, [pre8, pre8, pre8, expiry8])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_EXPIRED"
    );
    let selected8 = j.selected(&post);
    assert_eq!(
        (selected8.anchor_height, selected8.time_floor),
        (8, expiry8)
    );
    assert_eq!(
        j.invoke(&post, GuardMode::Open, 8, h8, [pre8])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CLOCK_ROLLBACK"
    );
    assert_eq!(j.selected(&post), selected8);

    // A genuine verified candidate is interrupted after its exact stage bytes
    // are synchronized. These files/ClientTrust are dropped before every reopen.
    let interrupted = j.work.join("interrupted-guard");
    j.invoke(&interrupted, GuardMode::Create, 2, h2, [t(200, 123); 4])
        .unwrap();
    let pending = j.stage_genuine(&interrupted, 3, h3, t(300, 123));
    assert_eq!(
        j.invoke(&interrupted, GuardMode::Open, 3, h3, [])
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_EXACT_RECOVERY_REQUIRED"
    );
    assert_eq!(
        j.invoke(&interrupted, GuardMode::Recover, 2, h2, [])
            .unwrap_err()
            .to_string(),
        "CLIENT_GUARD_EXACT_RECOVERY_REQUIRED"
    );
    let files = ClientGuardFiles::open(&interrupted).unwrap();
    assert_eq!(files.pending().unwrap(), pending.encode().unwrap());
    drop(files);
    let report = j
        .invoke(&interrupted, GuardMode::Recover, 3, h3, [t(301, 123); 4])
        .unwrap();
    let selected = j.selected(&interrupted);
    assert!(selected.same_facts(&pending));
    assert_eq!(selected.revision, pending.revision + 1); // exact recovery, then the new normal observation
    receipt(report, &selected);
    // Expired exact stage resolution still retires uncertainty, but cannot grant
    // current output or lose the completed expiry refusal's durable frontier.
    let pending = j.stage_genuine(&interrupted, 3, h3, t(302, 123));
    assert_eq!(
        j.invoke(&interrupted, GuardMode::Recover, 3, h3, [expiry3])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_EXPIRED"
    );
    let resolved = j.selected(&interrupted);
    assert!(resolved.same_facts(&pending));
    assert_eq!(resolved.time_floor, expiry3);
    assert_eq!(resolved.revision, pending.revision + 1);
    assert_eq!(
        j.invoke(&interrupted, GuardMode::Open, 3, h3, [t(432_102, 122)])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_CLOCK_ROLLBACK"
    );
    assert_eq!(j.selected(&interrupted), resolved);
    assert_eq!(hashes(&inputs), before);
    fs::remove_dir_all(&j.work).unwrap(); // successful owned scratch only; failure evidence remains
}

#[test]
#[ignore = "fresh six-block S10 signed COMPONENT; exact current observer and fixture required"]
fn genuine_s10_six_block_one_shot_and_guarded_staking_snapshots() {
    let fresh = super::super::tests::s10_fixture_and_one_shot();
    let expected = fresh.projection;
    let hash = fresh.hash6;
    let at = fresh.now;
    let j = Journey {
        pin: fresh.work.join("independent-header.json"),
        work: fresh.work,
        engine: fresh.engine,
        blocks: fresh.blocks,
        helper: fresh.helper,
        profile_dir: fresh.profile_dir,
        profile: fresh.profile,
        engine_sha: fresh.engine_sha,
        config: fresh.config,
        identity: fresh.identity,
    };
    let inputs = std::iter::once(j.engine.clone())
        .chain(fs::read_dir(&j.blocks).unwrap().map(|e| e.unwrap().path()))
        .collect::<Vec<_>>();
    let original = hashes(&inputs);
    let guard = j.work.join("guard");
    let check = |report: CurrentObservation, record: &Record| {
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["schema"], "cec-s07-current-client-observation-v2");
        assert_eq!(value["staking_authorities"], expected);
        assert_eq!(value["state_height"], 5);
        assert_eq!(value["anchor_height"], 6);
        receipt(report, record);
    };
    check(
        j.invoke(&guard, GuardMode::Create, 6, hash, [at; 4])
            .unwrap(),
        &j.selected(&guard),
    );
    check(
        j.invoke(&guard, GuardMode::Open, 6, hash, [at; 4]).unwrap(),
        &j.selected(&guard),
    );
    assert_eq!(j.selected(&guard).revision, 2);
    // Exact selected recovery re-verifies the same history; revision may advance.
    check(
        j.invoke(&guard, GuardMode::Recover, 6, hash, [at; 4])
            .unwrap(),
        &j.selected(&guard),
    );
    let before = j.selected(&guard);
    assert_eq!(before.revision, 3);
    // Complete durable stage fault uses the existing backend. Drop all handles
    // and reconstruct ClientTrust from the same independent pin on recovery.
    let staged = j.stage_genuine(&guard, 6, hash, at);
    let stage_bytes = fs::read(guard.join("stage")).unwrap();
    let selected_bytes = fs::read(guard.join("selected")).unwrap();
    for (mode, pin) in [(GuardMode::Open, hash), (GuardMode::Recover, [0x55; 32])] {
        assert!(j.invoke(&guard, mode, 6, pin, []).is_err());
        assert_eq!(fs::read(guard.join("stage")).unwrap(), stage_bytes);
        assert_eq!(fs::read(guard.join("selected")).unwrap(), selected_bytes);
    }
    check(
        j.invoke(&guard, GuardMode::Recover, 6, hash, [at; 4])
            .unwrap(),
        &j.selected(&guard),
    );
    assert_eq!(j.selected(&guard).revision, staged.revision + 1);
    let selected = j.selected(&guard);
    // Retained conflicts and rollback cannot return the v2 projection.
    assert!(
        j.invoke(&guard, GuardMode::Open, 6, [0x55; 32], [at])
            .is_err()
    );
    assert_eq!(j.selected(&guard), selected);
    assert!(
        j.invoke(
            &guard,
            GuardMode::Open,
            6,
            hash,
            [t(at.seconds - 1, at.nanos)]
        )
        .is_err()
    );
    assert_eq!(j.selected(&guard), selected);
    // The unchanged finish check refuses expiry after durable selection. The
    // committed DATA remains selected and its valid refusal floor is retained.
    let expiry = t(
        selected.anchor_time.seconds + TRUST_SECONDS,
        selected.anchor_time.nanos,
    );
    assert_eq!(
        j.invoke(&guard, GuardMode::Open, 6, hash, [at, at, at, expiry])
            .unwrap_err()
            .to_string(),
        "S07_CLIENT_TRUST_EXPIRED"
    );
    let refused = j.selected(&guard);
    assert!(refused.same_facts(&selected));
    assert_eq!(refused.time_floor, expiry);
    assert!(j.invoke(&guard, GuardMode::Open, 6, hash, [at]).is_err());
    assert_eq!(j.selected(&guard), refused);
    // Separate test-owned instance preserves corruption rather than repairing it.
    let corrupt = j.work.join("corrupt-guard");
    check(
        j.invoke(&corrupt, GuardMode::Create, 6, hash, [at; 4])
            .unwrap(),
        &j.selected(&corrupt),
    );
    let path = corrupt.join("selected");
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(j.invoke(&corrupt, GuardMode::Open, 6, hash, []).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(hashes(&inputs), original);
    eprintln!(
        "S10 PASS one-shot + guarded selected/staged reopen, identical staking snapshots; refusal/corrupt state retained at {}",
        j.work.display()
    );
}
