//! Fresh, purpose-bound signed public history for B06. This module includes only
//! existing test producers; the wallet under test is the ordinary linked library.
#![allow(dead_code, unused_imports)]
#[path = "../../../cec-store/tests/nam/fixture.rs"]
mod base;
mod financial {
    use super::base::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../../cec-store/tests/nam/financial_fixture.rs");
}
#[path = "../../../cec-abci/src/s07_fixture.rs"]
mod signed;

use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_crypto::NativeCrypto;
use cec_ledger::NativePower;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub struct History {
    pub root: PathBuf,
    pub helper: PathBuf,
    pub engine: PathBuf,
    pub blocks: PathBuf,
    pub genesis: Arc<ApplicationGenesis>,
    pub producer_pins: Vec<Vec<u8>>,
    pub state_hashes: Vec<[u8; 32]>,
    pub base_seconds: u64,
    pub deadline: Instant,
}
fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
pub fn put(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn fresh_seed(custody: &Path, purpose: &str) -> [u8; 32] {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    put(&custody.join(purpose), &seed);
    seed
}
fn id(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn powers(ledger: &cec_ledger::Ledger, height: u64) -> Vec<NativePower> {
    let mut powers = ledger
        .staking()
        .unwrap()
        .authority_at(height)
        .unwrap()
        .iter()
        .map(|p| NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    powers.sort_by_key(|p| p.consensus);
    powers
}
impl History {
    /// The exact scratch path must be absent. A failed signing fixture is retained
    /// and never restarted from seeds or turned into a second attempt.
    pub fn fresh() -> Self {
        let deadline = Instant::now() + Duration::from_secs(540);
        let root =
            PathBuf::from(std::env::var_os("CEC_B06_ROOT").expect("explicit fresh B06 root"));
        assert!(root.is_absolute() && !root.exists());
        private_dir(&root);
        let root = root.canonicalize().unwrap();
        let helper =
            PathBuf::from(std::env::var_os("CEC_B06_HELPER").expect("pinned current helper"));
        let worker =
            PathBuf::from(std::env::var_os("CEC_B06_FIXTURE_BIN").expect("pinned producer"));
        let custody = root.join("producer-custody");
        private_dir(&custody);
        put(
            &custody.join("purpose"),
            b"CEC-DPoS-B06 fresh signed-offline caller integration v1\n",
        );
        let native: [SigningKey; 4] = std::array::from_fn(|i| {
            SigningKey::from_bytes(&fresh_seed(&custody, &format!("native-{i}")))
        });
        let financial: [SigningKey; 4] = std::array::from_fn(|i| {
            SigningKey::from_bytes(&fresh_seed(&custody, &format!("cec-{i}")))
        });
        let operators: [SigningKey; 4] = std::array::from_fn(|i| {
            SigningKey::from_bytes(&fresh_seed(&custody, &format!("operator-{i}")))
        });
        let finalizer = SigningKey::from_bytes(&fresh_seed(&custody, "finalizer"));
        let network = fresh_seed(&custody, "network");
        let bond_seed = fresh_seed(&custody, "genesis-bond-owner");
        let bond_secret = base::field(u64::from_le_bytes(bond_seed[..8].try_into().unwrap()));
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
        let public = std::array::from_fn(|i| financial[i].verifying_key().to_bytes());
        let (mut fixture, plan) = financial::fixture_with_operational_entry_keys(
            &public,
            artifacts.clone(),
            &native,
            &financial::OperationalEntryFixtureKeys {
                operators: &operators,
                finalizer: &finalizer,
                bond_secret,
                network,
            },
        );
        // Preserve complete already-signed genesis decisions, beyond just seeds.
        put(
            &custody.join("genesis-partition-plan"),
            &plan.encode().unwrap(),
        );
        let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
        descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
            cec_ledger::staking::authority_continuity_profile()
        ));
        descriptor["staking"]["trust_seconds"] = json!(432000);
        descriptor["staking"]["evidence_seconds"] = json!(518400);
        descriptor["staking"]["unbonding_seconds"] = json!(604800);
        fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
        fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
        let initial = fixture.ledger(&NativeCrypto::new());
        assert!(initial.descriptor().dpos_authority_continuity());
        assert!(!initial.descriptor().network_admission_allowed());
        assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
        put(&custody.join("descriptor"), &fixture.descriptor);
        put(&custody.join("nam-genesis"), &fixture.genesis_bytes);
        let public_root = root.join("public");
        private_dir(&public_root);
        let mut driver =
            signed::Driver::with_retained_timeout(&worker, &public_root, Duration::from_secs(540));
        let validators = native.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),
            "power":powers(&initial,1).iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power
        })).collect::<Vec<_>>();
        let base_seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 120;
        let initialized = driver.call(json!({"op":"init","chain_id":initial.chain_id(),
            "initial_seconds":base_seconds,"initial_nanos":0,
            "app_state_hex":hex::encode(EngineAppState { network_descriptor: fixture.descriptor.clone(),
                nam_genesis: fixture.genesis_bytes.clone(), config_hash: initial.context().config }.encode().unwrap()),
            "app_hash_hex":hex::encode(initial.state_hash()),"validators":validators}));
        drop(native);
        let engine = public_root.join("engine-genesis.json");
        let blocks = public_root.join("blocks");
        let engine_sha = id(&initialized["genesis_sha256"]);
        let genesis = Arc::new(
            ApplicationGenesis::load_authority_continuity_component(
                &helper,
                &engine,
                &blocks,
                engine_sha,
                initial.context().config,
                artifacts,
                &fixture.trust,
            )
            .unwrap(),
        );
        let mut replay: Option<VerifiedReplay> = None;
        let mut producer_pins = Vec::new();
        let mut state_hashes = vec![initial.state_hash()];
        for height in 1u64..=6 {
            assert!(Instant::now() < deadline);
            let before = replay.as_ref().map_or(genesis.ledger(), |r| r.ledger());
            let previous = powers(before, height.saturating_sub(1).max(1));
            let current = powers(before, height);
            let next = powers(before, height + 1);
            let mut request = signed::BlockRequest::new(height, before.state_hash(), &[]);
            request.previous_validators = Some(&previous);
            request.current_validators = Some(&current);
            request.next_validators = Some(&next);
            request.time = Some((base_seconds + 12 * (height - 1), 0));
            let answer = driver.block(request);
            // Expected pin comes from the purpose-bound signed-history producer
            // transcript before host handling of the untrusted transport carrier.
            let pin = serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1",
                "chain_id":initial.chain_id(),"engine_genesis_sha256":hex::encode(engine_sha),
                "cec_genesis_hash":hex::encode(initial.genesis_hash()),
                "descriptor":hex::encode(fixture.trust.descriptor),
                "config_hash":hex::encode(initial.context().config),
                "local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
                "header_height":height,"header_hash":answer["block_hash_hex"]}))
            .unwrap();
            producer_pins.push(pin);
            let verified =
                VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, height, deadline)
                    .unwrap();
            assert_eq!(
                verified.ledger().block_context().engine_hash,
                Some(id(&answer["block_hash_hex"]))
            );
            state_hashes.push(verified.ledger().state_hash());
            replay = Some(verified);
        }
        driver.finish();
        let host_input = root.join("host-input");
        private_dir(&host_input);
        for height in 2..=6 {
            let pin = &producer_pins[height - 1];
            put(&host_input.join(format!("pin-{height}.json")), pin);
            // Separate producer-to-host expectation input, selected before host
            // file reads. This is an isolated channel assumption, not deployment.
            put(
                &host_input.join(format!("expected-{height}.sha256")),
                hex::encode(Sha256::digest(pin)).as_bytes(),
            );
        }
        Self {
            root,
            helper,
            engine,
            blocks,
            genesis,
            producer_pins,
            state_hashes,
            base_seconds,
            deadline,
        }
    }
}
