//! Reuses an owned signed NAM fixture; never manufactures a current replay.
//! Configured pin acquisition is a test assumption. The positive bootstrap uses
//! actual wall time; scripted expiry/rollback checks below are COMPONENT vectors.
use super::*;
use crate::cli::NamProfileFiles;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    profile: PathBuf,
    engine: PathBuf,
    blocks: PathBuf,
    helper: PathBuf,
    authorization: PathBuf,
    pin: PathBuf,
}
struct FixedClock(ConsensusTime);
impl ClientClock for FixedClock {
    fn now(&mut self) -> Result<ConsensusTime> {
        Ok(self.0)
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(120)
}

/// Existing test-only signer, with fresh disposable identities over private
/// stdin. It is never linked into a wallet or the production native verifier.
struct SignedDriver {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    diagnostics: fs::File,
}
impl SignedDriver {
    fn new(binary: &Path, root: &Path) -> Self {
        let diagnostics = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.parent().unwrap().join("signed-driver.log"))
            .unwrap();
        let mut child = Command::new(binary)
            .args([
                "-test.run=^TestS08FreshnessSignedSwapFixture$",
                "-test.timeout=120s",
            ])
            .env("CEC_SWAPS_FRESHNESS_SIGNED_ROOT", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(diagnostics.try_clone().unwrap())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            diagnostics,
        }
    }
    fn call(&mut self, request: Value) -> Value {
        serde_json::to_writer(&mut self.input, &request).unwrap();
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        let mut consumed = 0;
        loop {
            let mut line = String::new();
            assert!(
                self.output.read_line(&mut line).unwrap() != 0,
                "signed fixture exited"
            );
            consumed += line.len();
            assert!(consumed < 128 * 1024, "bounded fixture output");
            if let Some(response) = line.strip_prefix("S03:") {
                return serde_json::from_str(response).unwrap();
            }
            self.diagnostics.write_all(line.as_bytes()).unwrap();
            self.diagnostics.flush().unwrap();
        }
    }
    fn finish(&mut self) {
        assert_eq!(self.call(json!({"op":"finish"}))["op"], "finish");
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for SignedDriver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires CEC_NAM_TRUST_HELPER and CEC_NAM_TRUST_FIXTURE_BIN; fresh signed COMPONENT authority regression"]
fn genuine_signed_nam_reweight_is_rejected_before_current_authority() {
    use crate::{genesis::EngineAppState, nam_fixtures::Fixture};
    use cec_crypto::NativeCrypto;
    use ed25519_dalek::SigningKey;

    let helper = PathBuf::from(std::env::var_os("CEC_NAM_TRUST_HELPER").expect("native verifier"));
    let binary = PathBuf::from(std::env::var_os("CEC_NAM_TRUST_FIXTURE_BIN").expect("test signer"));
    let work = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local")
        .join(format!(
            "nam-trust-authority-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&work)
        .unwrap();
    let work = work.canonicalize().unwrap();
    let public = work.join("public");
    fs::DirBuilder::new().mode(0o700).create(&public).unwrap();
    let keys: [SigningKey; 4] = std::array::from_fn(|_| {
        let mut seed = [0; 32];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        key
    });
    let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
    let mut fixture = Fixture::new_with_artifacts(
        SigningKey::from_bytes(&[90; 32]).verifying_key().to_bytes(),
        artifacts.clone(),
    );
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    for (member, key) in descriptor["roster"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(&keys)
    {
        member["comet_public_key_hex"] = hex::encode(key.verifying_key().to_bytes()).into();
    }
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert!(unbound.staking().is_none());
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    };
    let mut driver = SignedDriver::new(&binary, &public);
    let initialized = driver.call(json!({
        "op":"init", "chain_id":unbound.chain_id(),
        "app_state_hex":hex::encode(app.encode().unwrap()),
        "app_hash_hex":hex::encode(unbound.state_hash()),
        "validators":keys.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),"power":10})).collect::<Vec<_>>(),
    }));
    drop(keys);
    let engine = public.join("engine-genesis.json");
    let blocks = public.join("blocks");
    let engine_sha = hex::decode(initialized["genesis_sha256"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let genesis = ApplicationGenesis::load_nam(
        &helper,
        &engine,
        engine_sha,
        unbound.context().config,
        artifacts,
        &fixture.trust,
    )
    .unwrap();
    let crypto = genesis.crypto();
    let mut ledger = genesis.ledger().clone();
    let original = [10; 4];
    let reweighted = [11, 10, 10, 10];
    // Four empty signed blocks isolate authority checking. Nonstaking NAM has
    // no epoch configuration; the existing fixture signs 12s increments without
    // introducing an enrolled profile. No wallet/provider setup occurs here.
    for height in 1..=4 {
        let response = driver.call(json!({
            "op":"block", "height":height, "header_app_hash_hex":hex::encode(ledger.state_hash()),
            "entries_hex":[], "current_powers":if height < 4 { original } else { reweighted },
            "next_powers":if height < 3 { original } else { reweighted },
        }));
        let block_hash = hex::decode(response["block_hash_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let prepared = ledger
            .prepare_with_context(
                &crypto,
                cec_core::block_context::BlockContext {
                    height,
                    time: None,
                    engine_hash: Some(block_hash),
                },
                &[],
            )
            .unwrap();
        ledger.activate(&prepared).unwrap();
    }
    driver.finish(); // The Go generic full/suffix verifier accepts signed reweighting.

    let first =
        VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, 1, deadline()).unwrap();
    let stable = first
        .verify_nam_follow_on_until(&genesis, &helper, &engine, &blocks, deadline())
        .unwrap();
    assert_eq!(stable.height, 2);
    assert!(stable.consensus_time.is_some());
    assert!(first.blocks()[0].consensus_time.is_none());
    let second = first
        .extend_until(&genesis, &helper, &engine, &blocks, 2, deadline())
        .unwrap();
    assert!(matches!(
        second
            .verify_follow_on_until(&genesis, &helper, &engine, &blocks, deadline()),
        Err(ReplayError::Observed { source, .. }) if matches!(*source, ReplayError::Evidence)
    ));
    assert!(matches!(
        second.verify_nam_follow_on_until(&genesis, &helper, &engine, &blocks, deadline()),
        Err(ReplayError::Observed { source, .. }) if matches!(*source, ReplayError::Evidence)
    )); // Both Rust paths refuse H3's altered next power before it becomes current.
    eprintln!(
        "retained signed NAM authority regression at {}",
        work.display()
    );
}

#[test]
#[ignore = "requires CEC_NAM_TRUST_SELECTION with owned current signed generic NAM fixture paths"]
fn genuine_current_nam_trust_requires_permit_signatures_context_and_live_time() {
    let selection: Selection = serde_json::from_slice(
        &fs::read(std::env::var_os("CEC_NAM_TRUST_SELECTION").expect("fixture selection")).unwrap(),
    )
    .unwrap();
    let profile = NamProfileFiles::load(&selection.profile).unwrap();
    let pin = IndependentHeaderPin::load(&selection.pin).unwrap();
    let authorization = fs::read(&selection.authorization).unwrap();
    let load = |authorization: Option<&[u8]>| {
        profile.load_application(
            &selection.helper,
            &selection.engine,
            pin.identity.engine_genesis_sha256,
            pin.identity.config_hash,
            authorization,
            deadline(),
        )
    };
    let bare = load(None).unwrap();
    assert!(matches!(
        ChainIdentity::from_genesis_for(&bare, ClientTrustProfile::CurrentNamLocal),
        Err(ClientTrustError::Context)
    ));
    let genesis = load(Some(&authorization)).unwrap();
    assert!(genesis.ledger().staking().is_none());
    assert!(genesis.ledger().descriptor().network_admission_allowed());
    assert_eq!(
        ChainIdentity::from_genesis_for(&genesis, ClientTrustProfile::CurrentNamLocal).unwrap(),
        pin.identity
    );
    assert!(matches!(
        ChainIdentity::from_genesis_for(&genesis, ClientTrustProfile::CurrentDpos),
        Err(ClientTrustError::Context)
    ));
    let mut conflict = pin.clone();
    conflict.identity.local_profile[0] ^= 1;
    assert!(matches!(
        ClientTrust::bootstrap_profile(
            ClientTrustProfile::CurrentNamLocal,
            &genesis,
            &selection.helper,
            &selection.engine,
            &selection.blocks,
            conflict,
            &mut SystemClock,
            deadline(),
        ),
        Err(ClientTrustError::Context)
    ));

    let mut trust = ClientTrust::bootstrap_profile(
        ClientTrustProfile::CurrentNamLocal,
        &genesis,
        &selection.helper,
        &selection.engine,
        &selection.blocks,
        pin.clone(),
        &mut SystemClock,
        deadline(),
    )
    .unwrap();
    let observation = serde_json::to_value(trust.observe(&mut SystemClock).unwrap()).unwrap();
    assert_eq!(
        observation["schema"],
        "cec-nam-current-client-observation-v1"
    );
    assert_eq!(
        observation["local_profile"],
        hex::encode(genesis.ledger().context().profile)
    );
    assert!(observation.get("staking_authorities").is_none());
    // Native freshness did not change NAM's economic context or public history.
    assert!(
        trust
            .replay
            .blocks()
            .iter()
            .all(|block| block.consensus_time.is_none())
    );
    assert_eq!(trust.anchor.height, pin.header_height);
    assert_eq!(trust.replay.ledger().height(), pin.header_height - 1);

    // These COMPONENT clock vectors reuse genuine verified history. They are
    // not an operational clock override and do not repeat native verification.
    assert!(matches!(
        trust.anchor.usable(ConsensusTime {
            seconds: trust.anchor.time.seconds - 1,
            nanos: 0
        }),
        Err(ClientTrustError::FutureAnchor)
    ));
    let before_expiry = ConsensusTime {
        seconds: trust.anchor.expires.seconds - 1,
        nanos: trust.anchor.expires.nanos,
    };
    trust.observe(&mut FixedClock(before_expiry)).unwrap();
    assert!(matches!(
        trust.observe(&mut FixedClock(ConsensusTime {
            seconds: before_expiry.seconds - 1,
            nanos: before_expiry.nanos,
        })),
        Err(ClientTrustError::ClockRollback)
    ));
    assert!(matches!(
        trust.observe(&mut FixedClock(trust.anchor.expires)),
        Err(ClientTrustError::Expired)
    ));

    // Corrupt genuine signatures in an owned copy, preserving original evidence.
    let work = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local")
        .join(format!(
            "nam-trust-refusal-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&work)
        .unwrap();
    for height in 1..=pin.header_height {
        for kind in ["block", "commit"] {
            let name = format!("{kind}-{height}.json");
            fs::copy(selection.blocks.join(&name), work.join(name)).unwrap();
        }
    }
    let commit_path = work.join("commit-1.json");
    let mut commit: Value = serde_json::from_slice(&fs::read(&commit_path).unwrap()).unwrap();
    let body = if commit.get("result").is_some() {
        &mut commit["result"]
    } else {
        &mut commit
    };
    let signatures = body["signed_header"]["commit"]["signatures"]
        .as_array_mut()
        .unwrap();
    let mut corrupted = 0;
    for signature in signatures
        .iter_mut()
        .filter(|item| item["block_id_flag"] == 2)
    {
        let encoded = signature["signature"].as_str().unwrap();
        let mut changed = encoded.as_bytes().to_vec();
        changed[0] = if changed[0] == b'A' { b'B' } else { b'A' };
        signature["signature"] = String::from_utf8(changed).unwrap().into();
        corrupted += 1;
    }
    assert!(corrupted > 0, "genuine commit signers");
    fs::write(&commit_path, serde_json::to_vec(&commit).unwrap()).unwrap();
    assert!(matches!(
        ClientTrust::bootstrap_profile(
            ClientTrustProfile::CurrentNamLocal,
            &genesis,
            &selection.helper,
            &selection.engine,
            &work,
            pin,
            &mut SystemClock,
            deadline(),
        ),
        Err(ClientTrustError::Replay(_))
    ));
    eprintln!("retained NAM signature refusal at {}", work.display());
}
