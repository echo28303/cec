//! Signed observer-component evidence only: no wallet, owner proof or service.
//! The deliberately wrong roster is accepted by native consensus signatures and
//! refused by the existing authenticated application scheduler.
use super::*;
use crate::{
    genesis::EngineAppState,
    nam_fixtures::{self as f, financial_handover},
};
use cec_crypto::NativeCrypto;
use cec_nam::proof::Artifacts;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{fs, io::Read, os::unix::fs::DirBuilderExt, path::PathBuf, time::Duration};

#[path = "s07_fixture.rs"]
mod signed_fixture;
use signed_fixture::{BlockRequest, Driver};

fn fresh_key() -> SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}

fn powers_at(ledger: &Ledger, keys: &BTreeSet<Id>, height: u64) -> Vec<u64> {
    let powers = staking_native_powers(ledger.staking().unwrap(), height).unwrap();
    full_width_powers(keys, &powers, NativePowerMode::S07Evidence).unwrap()
}

#[test]
#[ignore = "explicit matched S07 helper/fixture; signed singleton reader and scheduler refusal"]
fn s07_p12_signed_small_sets_preserve_scheduler_authority() {
    let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").expect("exact S07 observer"));
    let fixture_binary =
        PathBuf::from(std::env::var("CEC_S07_FIXTURE_BIN").expect("matched signed fixture"));
    let directory = f::Directory::new();
    let public_root = directory.0.join("public");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&public_root)
        .unwrap();
    let public_root = public_root.canonicalize().unwrap();
    let keys: [SigningKey; 4] = std::array::from_fn(|_| fresh_key());
    let public: [Id; 4] = std::array::from_fn(|_| fresh_key().verifying_key().to_bytes());
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let mut fixture =
        financial_handover::fixture_with_native_keys(&public, artifacts.clone(), &keys);
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s07-core-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::s07_profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let unbound = fixture.ledger(&NativeCrypto::new());
    assert!(!unbound.descriptor().network_admission_allowed());
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: unbound.context().config,
    };
    let original = keys
        .iter()
        .map(|key| key.verifying_key().to_bytes())
        .collect::<BTreeSet<_>>();
    let initial = powers_at(&unbound, &original, 1);
    let validators = keys
        .iter()
        .map(|key| {
            let slot = original
                .iter()
                .position(|public| *public == key.verifying_key().to_bytes())
                .unwrap();
            json!({"seed_hex":hex::encode(key.to_bytes()), "power":initial[slot]})
        })
        .collect::<Vec<_>>();
    let mut driver = Driver::new(&fixture_binary, &public_root);
    let init = driver.call(json!({
        "op":"init", "chain_id":unbound.chain_id(),
        "app_state_hex":hex::encode(app.encode().unwrap()),
        "app_hash_hex":hex::encode(unbound.state_hash()), "validators":validators,
    }));
    drop(keys);
    let genesis_file = public_root.join("engine-genesis.json");
    let blocks = public_root.join("blocks");
    let genesis = ApplicationGenesis::load_s07_component(
        &helper,
        &genesis_file,
        &blocks,
        id(init["genesis_sha256"].as_str().unwrap()).unwrap(),
        unbound.context().config,
        artifacts,
        &fixture.trust,
    )
    .unwrap();
    assert_eq!(genesis.native_power_mode(), NativePowerMode::S07Evidence);
    // Preserve S07's specialized one-second signed component fixture. This
    // reader test does not select a new local-chain runtime profile.
    let next = powers_at(genesis.ledger(), &original, 2);
    let mut first = BlockRequest::new(1, genesis.ledger().state_hash(), &[]);
    first.current_powers = Some(&initial);
    first.next_powers = Some(&next);
    driver.block(first);
    let baseline = VerifiedReplay::replay(&genesis, &helper, &genesis_file, &blocks, 1).unwrap();
    assert_eq!(baseline.ledger().height(), 1);
    let current = powers_at(baseline.ledger(), &original, 2);
    let two = [current[0], 0, current[2], 0];
    let singleton = [0, 0, current[2], 0];
    for (height, current, next) in [
        (2, current.as_slice(), two.as_slice()),
        (3, two.as_slice(), singleton.as_slice()),
        (4, singleton.as_slice(), singleton.as_slice()),
    ] {
        let mut request = BlockRequest::new(height, baseline.ledger().state_hash(), &[]);
        request.current_powers = Some(current);
        request.next_powers = Some(next);
        driver.block(request);
    }
    driver.finish(); // The owning Go fixture also authenticates full/suffix agreement.

    let deadline = Instant::now() + Duration::from_secs(120);
    let mut observed = Vec::new();
    // Deliberately do not apply the unauthorized headers. This callback records
    // what genuine native signature verification accepts, then independently
    // asks the scheduler whether those vectors are application authority.
    let full = replay_batch_controlled(
        &genesis,
        &helper,
        &genesis_file,
        &blocks,
        None,
        4,
        Arc::new(AtomicBool::new(false)),
        deadline,
        |context, _, _, native| {
            observed.push((context.height, native.current.len(), native.next.len()));
            if context.height >= 2 {
                assert!(
                    check_staking_authority(baseline.ledger().staking(), context.height, native)
                        .is_err()
                );
            }
            Ok(([0; 32], cec_nam::fees::ResourceUsage::default(), Vec::new()))
        },
    )
    .unwrap();
    assert_eq!(observed, vec![(1, 4, 4), (2, 4, 2), (3, 2, 1), (4, 1, 1)]);
    assert_eq!(full.work.native_commits, 7);
    assert_eq!(full.prefix.current_powers, singleton);
    assert_eq!(full.prefix.next_powers, singleton);

    let prefix = replay_batch_controlled(
        &genesis,
        &helper,
        &genesis_file,
        &blocks,
        None,
        3,
        Arc::new(AtomicBool::new(false)),
        deadline,
        |_, _, _, _| Ok(([0; 32], cec_nam::fees::ResourceUsage::default(), Vec::new())),
    )
    .unwrap()
    .prefix;
    let suffix = replay_batch_controlled(
        &genesis,
        &helper,
        &genesis_file,
        &blocks,
        Some(&prefix),
        4,
        Arc::new(AtomicBool::new(false)),
        deadline,
        |context, _, _, native| {
            assert_eq!(context.height, 4);
            assert_eq!(native.current.len(), 1);
            assert_eq!(
                native.current[0].consensus,
                *original.iter().nth(2).unwrap()
            );
            assert_eq!(native.next, native.current);
            Ok(([0; 32], cec_nam::fees::ResourceUsage::default(), Vec::new()))
        },
    )
    .unwrap();
    assert_eq!(suffix.prefix, full.prefix);

    // The ordinary application oracle refuses the same cryptographically valid
    // H2 next-roster update, rather than accepting signatures as economic policy.
    assert!(VerifiedReplay::replay(&genesis, &helper, &genesis_file, &blocks, 2).is_err());
    let mut reached_scheduler = false;
    let refused = replay_batch_controlled(
        &genesis,
        &helper,
        &genesis_file,
        &blocks,
        Some(baseline.prefix()),
        2,
        Arc::new(AtomicBool::new(false)),
        deadline,
        |context, _, _, native| {
            reached_scheduler = true;
            check_staking_authority(baseline.ledger().staking(), context.height, native)?;
            unreachable!("unauthorized signed next roster must refuse")
        },
    );
    assert!(reached_scheduler && refused.is_err());
    eprintln!(
        "S07_P12_OBSERVER_COMPONENT full/suffix singleton PASS; signed unauthorized next/current scheduler refusal PASS; no owner proofs or financial admission"
    );
}
