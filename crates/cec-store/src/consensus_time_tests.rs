//! Fresh empty native genesis exercises time/WAL/restart without proof generation.
use super::*;
use cec_core::{
    block_context::{BlockContext, ConsensusTime},
    cj,
};
use cec_crypto::{NativeCrypto, ProfileArtifacts};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
fn config(root: &Path) -> WriterConfig {
    WriterConfig {
        database: root.join("db"),
        identity: root.join("identity-0"),
    }
}
fn fixture(activated: bool) -> (PathBuf, Ledger, ProvisionedIdentity) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/swap-time-tests");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "time-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::write(root.join("RUN-SENTINEL.json"), br#"{"purpose":"S2 authenticated-time durability","private_runtime":true,"disposable":false}"#).unwrap();
    fs::set_permissions(
        root.join("RUN-SENTINEL.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&root.join(format!("identity-{i}"))).unwrap())
        .collect::<Vec<_>>();
    let roster=identities.iter().map(|identity| {
        json!({"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":hex::encode(SigningKey::from_bytes(&rand_seed()).verifying_key().to_bytes()),"transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()})
    }).collect::<Vec<_>>();
    let mut descriptor = json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,"network_nonce_hex":hex::encode(rand_seed()),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":roster,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}});
    if activated {
        descriptor["schema_version"] = json!("cec-network-descriptor-v3");
        descriptor["recovery_contract"] = json!("cec-recovery-convergence-v2");
        descriptor["swap_contract"] = json!("cec-frozen-native-swaps-v1");
        descriptor["swap_fee_policy_id_hex"] = json!(hex::encode([42u8; 32]));
    }
    let raw = cj::encode(&descriptor).unwrap();
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let crypto = NativeCrypto::checked_new().unwrap();
    let artifacts = generate_genesis(&crypto, &descriptor, &[]).unwrap();
    let ledger =
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
    (root, ledger, identities.remove(0))
}
fn rand_seed() -> [u8; 32] {
    use rand_core::RngCore;
    let mut id = [0; 32];
    rand_core::OsRng.fill_bytes(&mut id);
    id
}
fn open(root: &Path, genesis: &Ledger) -> DurableWriter {
    DurableWriter::open(config(root), genesis.clone(), ProfileArtifacts::embedded()).unwrap()
}
#[test]
fn authenticated_consensus_time_restart_exact_and_conflict() {
    let (root, genesis, identity) = fixture(true);
    let writer = DurableWriter::create(
        config(&root),
        identity,
        genesis.clone(),
        ProfileArtifacts::embedded(),
    )
    .unwrap();
    assert!(writer.prepare_checkpoint(1, &[], [7; 32]).is_err());
    let context = BlockContext {
        engine_hash: None,
        height: 1,
        time: Some(ConsensusTime {
            seconds: 100,
            nanos: 123,
        }),
    };
    assert!(
        writer
            .prepare_checkpoint_with_context(
                BlockContext {
                    time: Some(ConsensusTime {
                        seconds: 100,
                        nanos: 1_000_000_000
                    }),
                    ..context
                },
                &[],
                [7; 32]
            )
            .is_err()
    );
    let record = writer
        .prepare_checkpoint_with_context(context, &[], [7; 32])
        .unwrap();
    assert_eq!(record.time, context.time);
    let snapshot = writer.snapshot().unwrap();
    let crypto = writer.crypto();
    let at = snapshot
        .prepare_with_context(&crypto, context, &[])
        .unwrap();
    let later = snapshot
        .prepare_with_context(
            &crypto,
            BlockContext {
                time: Some(ConsensusTime {
                    seconds: 100,
                    nanos: 124,
                }),
                ..context
            },
            &[],
        )
        .unwrap();
    assert_ne!(at.input_hash(), later.input_hash());
    assert_ne!(at.state_hash(), later.state_hash());
    // An unactivated staged checkpoint must replay with exactly the same time.
    drop(writer);
    let writer = open(&root, &genesis);
    let staged = writer
        .prepare_checkpoint_with_context(context, &[], [7; 32])
        .unwrap();
    assert!(!staged.committed);
    assert_eq!(staged.input_hash, record.input_hash);
    writer.commit_checkpoint(1, record.input_hash).unwrap();
    let expected_hash = writer.snapshot().unwrap().state_hash();
    drop(writer);
    let writer = open(&root, &genesis);
    let repeated = writer
        .prepare_checkpoint_with_context(context, &[], [7; 32])
        .unwrap();
    assert!(repeated.committed);
    assert_eq!(repeated.input_hash, record.input_hash);
    assert_eq!(writer.snapshot().unwrap().state_hash(), expected_hash);
    assert_eq!(writer.snapshot().unwrap().block_context(), context);
    assert!(
        writer
            .prepare_checkpoint_with_context(
                BlockContext {
                    time: Some(ConsensusTime {
                        seconds: 100,
                        nanos: 124
                    }),
                    ..context
                },
                &[],
                [7; 32]
            )
            .is_err()
    );
}
#[test]
fn legacy_consensus_time_is_not_reinterpreted() {
    let (root, genesis, identity) = fixture(false);
    let writer = DurableWriter::create(
        config(&root),
        identity,
        genesis.clone(),
        ProfileArtifacts::embedded(),
    )
    .unwrap();
    let context = BlockContext {
        engine_hash: None,
        height: 1,
        time: Some(ConsensusTime {
            seconds: 100,
            nanos: 123,
        }),
    };
    let record = writer
        .prepare_checkpoint_with_context(context, &[], [7; 32])
        .unwrap();
    assert_eq!(record.time, None);
    writer.commit_checkpoint(1, record.input_hash).unwrap();
    drop(writer);
    let writer = open(&root, &genesis);
    let repeated = writer.prepare_checkpoint(1, &[], [7; 32]).unwrap();
    assert_eq!(repeated.input_hash, record.input_hash);
    assert_eq!(repeated.time, None);
}
