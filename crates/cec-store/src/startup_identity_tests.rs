//! Startup refusal must precede journal recovery and database opening.
//! These fixtures are newly created private test histories, never retained runs.
use crate::{
    DurableWriter, ProvisionedIdentity, StoreError, WriterConfig,
    codec::{self, Record},
    events::Event,
    guard::{Guard, write_new_private},
};
use cec_core::{Id, cj};
use cec_crypto::NativeCrypto;
use cec_ledger::Ledger;
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const HEADER_BYTES: usize = 80;

fn directory(label: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/store-startup-runs");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let path = parent.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    write_new_private(
        &path.join("RUN-SENTINEL.json"),
        br#"{"purpose":"CEC startup identity component tests","private_runtime":true,"never_launch_as_node":true}"#,
    )
    .unwrap();
    path.canonicalize().unwrap()
}

fn config(root: &Path) -> WriterConfig {
    WriterConfig {
        database: root.join("database"),
        identity: root.join("identity"),
    }
}

/// Bound a test-owned filesystem census, including directories and filenames.
/// Only hashes are retained in memory; keys and record bytes are not printed.
fn image(root: &Path) -> BTreeMap<PathBuf, (u32, u64, Id)> {
    fn walk(
        root: &Path,
        path: &Path,
        total: &mut u64,
        out: &mut BTreeMap<PathBuf, (u32, u64, Id)>,
    ) {
        assert!(out.len() < 1024);
        let meta = fs::symlink_metadata(path).unwrap();
        assert!(!meta.file_type().is_symlink());
        let digest = if meta.is_dir() {
            [0; 32]
        } else {
            assert!(meta.is_file() && meta.len() <= 32 * 1024 * 1024);
            *total += meta.len();
            assert!(*total <= 128 * 1024 * 1024);
            Sha256::digest(fs::read(path).unwrap()).into()
        };
        out.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            (
                meta.permissions().mode(),
                if meta.is_dir() { 0 } else { meta.len() },
                digest,
            ),
        );
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(root, &entry.unwrap().path(), total, out);
            }
        }
    }
    let mut result = BTreeMap::new();
    walk(root, root, &mut 0, &mut result);
    result
}

fn parser_records() -> Vec<Record> {
    // Explicitly synthetic storage-parser bytes, not a validated CEC genesis.
    vec![Record::new(
        "meta",
        codec::event_key(1),
        Event::Initialize(b"public-parser-fixture".to_vec())
            .encode()
            .unwrap(),
    )]
}

fn append_torn_frame(path: &Path) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&[41, 0, 0, 0, 2, 1]).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn guard_refusal_preserves_complete_pending_and_torn_history() {
    for (committed, torn) in [(false, false), (true, false), (false, true), (true, true)] {
        let root = directory("refused-guard");
        let path = root.join("guard.bin");
        let mut guard = Guard::create(&path, [1; 32], [2; 32]).unwrap();
        guard
            .prepare(&codec::CheckedRecords::new(parser_records()).unwrap())
            .unwrap();
        if committed {
            guard.commit().unwrap();
        }
        drop(guard);
        if torn {
            append_torn_frame(&path);
        }
        let before = image(&root);
        let result = Guard::open_checked(&path, |guard| {
            assert_eq!(guard.committed_seq, u64::from(committed));
            assert_eq!(guard.pending.is_some(), !committed);
            Err::<(), _>(StoreError::Configuration)
        });
        assert!(matches!(result, Err(StoreError::Configuration)));
        assert_eq!(image(&root), before);
    }
}

#[test]
fn authorized_guard_recovery_retains_exact_torn_tail() {
    let root = directory("matching-guard");
    let path = root.join("guard.bin");
    let mut guard = Guard::create(&path, [1; 32], [2; 32]).unwrap();
    guard
        .prepare(&codec::CheckedRecords::new(parser_records()).unwrap())
        .unwrap();
    drop(guard);
    let complete = fs::read(&path).unwrap();
    append_torn_frame(&path);
    let old_length = fs::metadata(&path).unwrap().len();
    let (guard, ()) = Guard::open_checked(&path, |guard| {
        // The callback sees the still-unmodified bytes while the lock is held.
        assert_eq!(guard.len().unwrap(), old_length);
        assert!(File::open(&path).unwrap().try_lock().is_err());
        assert_eq!(
            guard.pending.as_ref().unwrap().records.records(),
            parser_records()
        );
        Ok(())
    })
    .unwrap();
    assert!(guard.pending.is_some());
    assert_eq!(fs::read(&path).unwrap(), complete);
    assert_eq!(
        fs::read(root.join(format!(
            "incomplete-guard-tail-{}-{old_length}.bin",
            complete.len()
        )))
        .unwrap(),
        [41, 0, 0, 0, 2, 1]
    );
}

#[test]
fn guard_path_replacement_cannot_authorize_tail_repair() {
    let root = directory("replaced-guard");
    let path = root.join("guard.bin");
    drop(Guard::create(&path, [1; 32], [2; 32]).unwrap());
    append_torn_frame(&path);
    let original = fs::read(&path).unwrap();
    let retained = root.join("retained-guard.bin");
    let result = Guard::open_checked(&path, |_| {
        fs::rename(&path, &retained).unwrap();
        write_new_private(&path, &original).unwrap();
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::Integrity)));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(fs::read(&retained).unwrap(), original);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 3);
}

#[test]
fn unbound_identity_requires_exact_pristine_bytes() {
    for prepared in [false, true] {
        let root = directory("unbound-refusal");
        let identity = ProvisionedIdentity::provision(&root.join("identity")).unwrap();
        let path = identity.directory().join("cec-continuity.bin");
        if prepared {
            let (mut guard, ()) = Guard::open_checked(&path, |g| g.require_pristine()).unwrap();
            guard
                .prepare(&codec::CheckedRecords::new(parser_records()).unwrap())
                .unwrap();
        }
        append_torn_frame(&path);
        let before = image(&root);
        assert!(matches!(
            ProvisionedIdentity::open_unbound(identity.directory()),
            Err(StoreError::HistoryUnavailable)
        ));
        assert!(matches!(
            identity.prove_possession([3; 32]),
            Err(StoreError::HistoryUnavailable)
        ));
        assert_eq!(image(&root), before);
    }
}

fn empty_genesis(crypto: &NativeCrypto, key: Id, nonce: u8) -> Ledger {
    use cec_nam::{
        fees::{ResourcePolicy, ResourceUsage},
        genesis::{self, Trust},
        note::{FieldBytes, NATIVE},
        proof::Artifacts,
        registry::GenesisConfig,
        supply::{self, Allocation, Bootstrap, NativeSupply},
    };
    use std::sync::{Arc, OnceLock};
    static ARTIFACTS: OnceLock<Arc<Artifacts>> = OnceLock::new();
    let artifacts = ARTIFACTS
        .get_or_init(|| Arc::new(Artifacts::derive().unwrap()))
        .clone();
    let policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let bootstrap = Bootstrap {
        network: [nonce; 32],
        native_precision: 0,
        admission_key: SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes(),
    }
    .encode()
    .unwrap();
    let registry = supply::encode_registry(
        &NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        },
        &[],
    )
    .unwrap();
    let mut owner = [0; 32];
    owner[0] = 1;
    let allocations = supply::encode_allocations(&[Allocation {
        asset: NATIVE,
        ordinal: 0,
        amount: supply::GENESIS_CEC.try_into().unwrap(),
        owner: FieldBytes::new(owner).unwrap(),
    }])
    .unwrap();
    let genesis_bytes = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let trust = Trust {
        artifact: genesis::artifact_identity(&genesis_bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let comet = SigningKey::from_bytes(&[17; 32]).verifying_key().to_bytes();
    let peer = Keypair::ed25519_from_bytes([18; 32])
        .unwrap()
        .public()
        .to_peer_id()
        .to_string();
    let descriptor = cj::encode(&json!({
        "schema_version":"cec-network-nam-v1", "genesis_artifact":hex::encode(trust.artifact), "profile_id":hex::encode(artifacts.identity()),
        "roster":[{"cec_public_key_hex":hex::encode(key),"comet_public_key_hex":hex::encode(comet),"transport_peer_id":peer}],
        "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
        "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}
    })).unwrap();
    let initialization = cec_ledger::InitializationTrust {
        genesis: trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    Ledger::initialize_nam(
        crypto,
        artifacts,
        &descriptor,
        &genesis_bytes,
        &initialization,
    )
    .unwrap()
}

#[test]
#[ignore = "current NAM artifacts and fresh private disk fixtures; no network"]
fn writer_context_refusal_precedes_tail_and_pending_recovery() {
    let crypto = NativeCrypto::new();
    for (pending, torn) in [(false, false), (true, false), (false, true), (true, true)] {
        let root = directory("writer-context-refusal");
        let cfg = config(&root);
        let identity = ProvisionedIdentity::provision(&cfg.identity).unwrap();
        let genesis = empty_genesis(&crypto, identity.public_key(), 1);
        let foreign = empty_genesis(&crypto, identity.public_key(), 2);
        assert_ne!(genesis.context(), foreign.context());
        let writer = DurableWriter::create_nam(cfg.clone(), identity, genesis.clone()).unwrap();
        if pending {
            writer.inject(crate::tests::Fault {
                point: crate::tests::Point::AfterPrepare,
                action: crate::tests::Action::Error,
                occurrence: 1,
                seen: 0,
            });
            // Genuine deterministic empty checkpoint, interrupted before its DB batch.
            assert!(writer.prepare_checkpoint(1, &[], [7; 32]).is_err());
        }
        drop(writer);
        if torn {
            append_torn_frame(&cfg.identity.join("cec-continuity.bin"));
        }
        let before = image(&root);
        assert!(matches!(
            DurableWriter::open_nam(cfg.clone(), foreign),
            Err(StoreError::HistoryUnavailable)
        ));
        assert_eq!(image(&root), before);
        // The same retained history remains recoverable only in its exact context.
        let recovered = DurableWriter::open_nam(cfg, genesis).unwrap();
        assert_eq!(recovered.committed_head().unwrap().height, 0);
        assert_eq!(
            recovered.status().unwrap().durable_sequence,
            if pending { 2 } else { 1 }
        );
        assert_eq!(recovered.checkpoint_record(1).unwrap().is_some(), pending);
    }
}

#[test]
#[ignore = "current NAM artifacts and fresh private disk fixtures; no network"]
fn interrupted_initialization_requires_exact_context_before_db_creation() {
    let crypto = NativeCrypto::new();
    let root = directory("pending-initialization");
    let cfg = config(&root);
    let identity = ProvisionedIdentity::provision(&cfg.identity).unwrap();
    let genesis = empty_genesis(&crypto, identity.public_key(), 1);
    let foreign = empty_genesis(&crypto, identity.public_key(), 2);
    drop(DurableWriter::create_nam(cfg.clone(), identity, genesis.clone()).unwrap());
    let path = cfg.identity.join("cec-continuity.bin");
    let raw = fs::read(&path).unwrap();
    write_new_private(&root.join("retained-complete-initialization.bin"), &raw).unwrap();
    let first =
        u32::from_le_bytes(raw[HEADER_BYTES..HEADER_BYTES + 4].try_into().unwrap()) as usize;
    let prepare_end = HEADER_BYTES + 4 + first + 32;
    // Fixed test-only crash image: the first prepare survived; its commit/DB did not.
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(prepare_end as u64)
        .unwrap();
    fs::rename(&cfg.database, root.join("retained-initial-db")).unwrap();
    append_torn_frame(&path);
    let before = image(&root);
    assert!(matches!(
        DurableWriter::open_nam(cfg.clone(), foreign),
        Err(StoreError::HistoryUnavailable)
    ));
    assert!(!cfg.database.exists());
    assert_eq!(image(&root), before);
    let recovered = DurableWriter::open_nam(cfg, genesis).unwrap();
    assert_eq!(recovered.status().unwrap().durable_sequence, 1);
    assert_eq!(recovered.committed_head().unwrap().height, 0);
}

#[test]
#[ignore = "current NAM artifacts and fresh private disk fixtures; no network"]
fn create_and_open_refuse_initless_or_torn_identity_without_mutation() {
    let crypto = NativeCrypto::new();
    for incomplete in [false, true] {
        let root = directory("initless-refusal");
        let cfg = config(&root);
        let identity = ProvisionedIdentity::provision(&cfg.identity).unwrap();
        let genesis = empty_genesis(&crypto, identity.public_key(), 1);
        if incomplete {
            append_torn_frame(&cfg.identity.join("cec-continuity.bin"));
        }
        let before = image(&root);
        assert!(matches!(
            DurableWriter::open_nam(cfg.clone(), genesis.clone()),
            Err(StoreError::HistoryUnavailable)
        ));
        assert_eq!(image(&root), before);
        if incomplete {
            assert!(matches!(
                DurableWriter::create_nam(cfg.clone(), identity, genesis),
                Err(StoreError::HistoryUnavailable)
            ));
            assert!(!cfg.database.exists());
            assert_eq!(image(&root), before);
        }
    }
}
