//! Genuine current-profile verification and untouched public historical rejection.
//! No legacy monetary verifier, new proof/key generation, or production bypass.
use cec_abci::{
    cli::ProfileFiles,
    genesis::{ApplicationGenesis, BootstrapError},
};
use cec_core::{
    certificate::Receipt,
    cj,
    wire::{Context, Reader, hash},
};
use cec_crypto::{
    CryptoError, NativeCrypto, ProfileArtifacts, reference_profile_id, verify_profile_artifacts,
};
use cec_ledger::{Ledger, LedgerError, NetworkDescriptor, generate_genesis};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const FILES: [&str; 8] = [
    "crypto-profile.json",
    "crypto-lock.json",
    "verification-key.bin",
    "Cargo.lock",
    "network-descriptor.json",
    "genesis-metadata.json",
    "genesis-bundles.bin",
    "checkpoint-entry.bin",
];
const OLD: [&str; 8] = [
    "16bc1ec7249765c45c71e38341149610bedfafa9928976dca8aa1cf662696f7a",
    "856a481d9acb20383fe99a443d05956e602376404d577431598af76f2d23cae6",
    "879fa0731e286769d1a42efe22888139fd46b8025178254f968100efd13ddf8d",
    "5893c9e049e3442332616ead725a868ad06c71280d8ec4ee209f393a5d537a46",
    "2f5edd4b75a83c6e98ed17617085f9424725b835be8bb04dda17c3e57171ca79",
    "12b18180ac7c274704b51f81b4b45d05409816988cdf037f1668f470a9015e1e",
    "e3a3b717e96c7a4e5ef3d1389cdfb88b8af421b7bec0038687798c2b299c4612",
    "02e6cfa5ca766fc7fa81dca32130a56852111654f88e45dcf541e9f969faf374",
];
const CURRENT: [&str; 8] = [
    "769f988852b66031d1bc13ae65692cb43b3e5bb56781b67ad9824e765bdee1ee",
    "3d71d19f5c5e885a3720ec182ddea6b7b660f498140165afe5e1ed6910d8e5ef",
    "c271fb29e25d3a16290593e93e3d8a5bb2c167ae4e0d087f4691429fb0a2f387",
    "5893c9e049e3442332616ead725a868ad06c71280d8ec4ee209f393a5d537a46",
    "837d2e6b62cb7b612f711879b93d395e7cbae0e771da181eb4b05628583c2203",
    "0aac40d794aacffd60aa0ba3f4abf1484557d57e16682034739fb71e931a24d5",
    "32cd25757c52452eb9f01fc8e2fa990f619fe73a62e146e58870f9e4e32ccacf",
    "313fad18bba575ea4a8d4c153e6b5c63b9225923cdaca5596dc274da0de453aa",
];
type Corpus = BTreeMap<&'static str, Vec<u8>>;

fn file_identity(metadata: &fs::Metadata) -> (u64, u64, u64, u32, u32, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mode(),
        metadata.uid(),
        metadata.nlink(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn corpus(kind: &str, pins: &[&str; 8]) -> Corpus {
    let root = PathBuf::from(
        std::env::var_os("CEC_IRONWOOD_PUBLIC_CORPUS").expect("explicit public corpus"),
    );
    assert!(root.is_absolute());
    assert_eq!(root.canonicalize().unwrap(), root);
    FILES
        .iter()
        .zip(pins)
        .map(|(&name, expected)| {
            let path = root.join(kind).join(name);
            // This reference target is Linux x86_64. These O_NOFOLLOW/O_NONBLOCK
            // values match the selected platform's bits/fcntl-linux.h; no new
            // application dependency or alternate filesystem implementation.
            const { assert!(cfg!(all(target_os = "linux", target_arch = "x86_64"))) };
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(0o400000 | 0o4000)
                .open(&path)
                .unwrap();
            let metadata = file.metadata().unwrap();
            assert!(metadata.is_file() && metadata.len() <= 1024 * 1024);
            assert_eq!(
                file_identity(&metadata),
                file_identity(&fs::symlink_metadata(&path).unwrap())
            );
            let mut raw = Vec::new();
            file.by_ref()
                .take(1024 * 1024 + 1)
                .read_to_end(&mut raw)
                .unwrap();
            assert!(raw.len() <= 1024 * 1024);
            assert_eq!(raw.len() as u64, metadata.len());
            assert_eq!(
                file_identity(&metadata),
                file_identity(&file.metadata().unwrap())
            );
            assert_eq!(
                file_identity(&metadata),
                file_identity(&fs::symlink_metadata(&path).unwrap())
            );
            assert_eq!(
                hex::encode(Sha256::digest(&raw)),
                *expected,
                "{kind}/{name}"
            );
            (name, raw)
        })
        .collect()
}

fn artifacts<'a>(files: &'a Corpus, absent: Option<&str>) -> ProfileArtifacts<'a> {
    let get = |name| {
        if absent == Some(name) {
            None
        } else {
            Some(files[name].as_slice())
        }
    };
    ProfileArtifacts {
        profile: get(FILES[0]),
        lock: get(FILES[1]),
        verification_key: get(FILES[2]),
        cargo_lock: get(FILES[3]),
    }
}

fn fresh_directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

#[test]
#[ignore = "requires pinned public corpus and a fresh owner-only CEC_IRONWOOD_BOUNDARY_WORK directory"]
fn ironwood_bootstrap_rejects_ten_artifact_variants_before_native_spawn() {
    let current = corpus("current", &CURRENT);
    let old = corpus("historical", &OLD);
    let work = PathBuf::from(
        std::env::var_os("CEC_IRONWOOD_BOUNDARY_WORK").expect("fresh bounded work path"),
    );
    assert!(work.is_absolute());
    assert!(!work.exists());
    fresh_directory(&work);
    let helper = work.join("absent-observer");
    let genesis = work.join("absent-engine-genesis.json");
    let id = reference_profile_id();
    assert_eq!(
        verify_profile_artifacts(artifacts(&current, None), &id).unwrap(),
        id
    );
    assert_eq!(old["Cargo.lock"], current["Cargo.lock"]);
    let mut same_cargo = current.clone();
    same_cargo.insert("Cargo.lock", old["Cargo.lock"].clone());
    assert_eq!(
        verify_profile_artifacts(artifacts(&same_cargo, None), &id).unwrap(),
        id
    );
    for name in &FILES[..4] {
        let directory = work.join(format!("missing-{name}"));
        fresh_directory(&directory);
        for present in &FILES[..4] {
            if present != name {
                fs::write(directory.join(present), &current[present]).unwrap();
            }
        }
        let error = ProfileFiles::load(&directory)
            .err()
            .expect("missing file must reject");
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(matches!(
            ApplicationGenesis::load(
                &helper,
                &genesis,
                [0; 32],
                [0; 32],
                artifacts(&current, Some(name))
            ),
            Err(BootstrapError::Crypto(CryptoError::MissingProfile))
        ));
    }
    let mut variants = vec![old.clone()];
    for name in &FILES[..3] {
        let mut variant = current.clone();
        variant.insert(name, old[name].clone());
        variants.push(variant);
    }
    let mut unverified = current.clone();
    let mut lock: serde_json::Value = serde_json::from_slice(&current["crypto-lock.json"]).unwrap();
    lock["status"] = serde_json::json!("UNVERIFIED");
    unverified.insert("crypto-lock.json", serde_json::to_vec(&lock).unwrap());
    variants.push(unverified);
    let mut cargo = current.clone();
    cargo.get_mut("Cargo.lock").unwrap().push(b'\n');
    variants.push(cargo);
    assert_eq!(variants.len(), 6);
    for variant in variants {
        assert!(matches!(
            ApplicationGenesis::load(
                &helper,
                &genesis,
                [0; 32],
                [0; 32],
                artifacts(&variant, None)
            ),
            Err(BootstrapError::Crypto(CryptoError::ProfileMismatch))
        ));
    }
    assert!(!helper.exists() && !genesis.exists());
}

fn ledger(crypto: &NativeCrypto, files: &Corpus) -> Ledger {
    Ledger::initialize(
        crypto,
        &files["network-descriptor.json"],
        &files["genesis-metadata.json"],
        &files["genesis-bundles.bin"],
    )
    .unwrap()
}

fn snapshot(ledger: &Ledger) -> serde_json::Value {
    serde_json::json!({"height":ledger.height(), "state":ledger.state_hash(), "root":ledger.root(),
        "history":ledger.history(), "commitments":ledger.commitments().iter().copied().collect::<Vec<_>>(), "spent":ledger.spends().iter().collect::<Vec<_>>(),
        "applied":ledger.applied().iter().collect::<Vec<_>>(), "roots":ledger.accepted_roots().to_vec(),
        "issued":ledger.issued().to_string(), "collected_fees":ledger.collected_fees().to_string(),
        "payments":ledger.committed_payments().iter().map(|p|(p.height(),p.index(),p.first_position(),p.payment().tx_id())).collect::<Vec<_>>()})
}

#[test]
#[ignore = "real Ironwood genesis/proof/KAT verification with untouched historical public corpus"]
fn ironwood_accepts_current_envelope_and_rejects_untouched_historical_envelope() {
    let current = corpus("current", &CURRENT);
    let old = corpus("historical", &OLD);
    let crypto = NativeCrypto::checked_new().unwrap();
    let mut active = ledger(&crypto, &current);
    let initial = snapshot(&active);
    active
        .validate_entry(&crypto, &current["checkpoint-entry.bin"])
        .unwrap();
    assert_eq!(snapshot(&active), initial);
    assert!(matches!(
        active.validate_entry(&crypto, &old["checkpoint-entry.bin"]),
        Err(LedgerError::Core(cec_core::Error::InvalidCertificate))
    ));
    assert_eq!(snapshot(&active), initial);
    let old_descriptor: serde_json::Value =
        serde_json::from_slice(&old["network-descriptor.json"]).unwrap();
    let current_descriptor: serde_json::Value =
        serde_json::from_slice(&current["network-descriptor.json"]).unwrap();
    assert_eq!(old_descriptor["roster"], current_descriptor["roster"]);
    let nonce = hex::decode(old_descriptor["network_nonce_hex"].as_str().unwrap()).unwrap();
    let boot = hash("BOOT", &[&old["network-descriptor.json"]]).unwrap();
    let genesis = hash(
        "GENESIS",
        &[&old["genesis-metadata.json"], &old["genesis-bundles.bin"]],
    )
    .unwrap();
    let old_context = Context {
        network: hash("NETWORK", &[&nonce]).unwrap(),
        config: hash("CONFIG", &[&boot, &genesis]).unwrap(),
        profile: hash("PROFILE", &[&old["crypto-profile.json"]]).unwrap(),
    };
    let mut outer = Reader::new(&old["checkpoint-entry.bin"], 1024 * 1024).unwrap();
    let body = outer.bytes(1024 * 1024).unwrap();
    outer.finish().unwrap();
    // Only ordinary strict Ed25519 certificates are checked in the historical context.
    let receipt = Receipt::decode(body, &old_context, active.descriptor().roster(), 10000).unwrap();
    assert!(matches!(
        crypto.verify_payment(
            receipt.payment,
            &active.payment_context(),
            active.accepted_roots()
        ),
        Err(CryptoError::WrongContext)
    ));
    assert_eq!(snapshot(&active), initial);
    let entries = vec![current["checkpoint-entry.bin"].clone()];
    let prepared = active.prepare(&crypto, 1, &entries).unwrap();
    active.activate(&prepared).unwrap();
    let mut replay = ledger(&crypto, &current);
    let replayed = replay.prepare(&crypto, 1, &entries).unwrap();
    replay.activate(&replayed).unwrap();
    assert_eq!(active.height(), 1);
    assert_ne!(snapshot(&active), initial);
    assert_eq!(snapshot(&active), snapshot(&replay));
    let committed = snapshot(&active);
    assert!(matches!(
        active.validate_entry(&crypto, &old["checkpoint-entry.bin"]),
        Err(LedgerError::Core(cec_core::Error::InvalidCertificate))
    ));
    assert_eq!(snapshot(&active), committed);
}

#[test]
#[ignore = "actual native checked construction and two empty-genesis ledger initializations; no new proof/key"]
fn ironwood_same_nonce_mode_pair_binds_distinct_boot_config_and_chain() {
    let current = corpus("current", &CURRENT);
    let crypto = NativeCrypto::checked_new().unwrap();
    let original: serde_json::Value =
        serde_json::from_slice(&current["network-descriptor.json"]).unwrap();
    let nonce = hex::decode(original["network_nonce_hex"].as_str().unwrap()).unwrap();
    let mut ledgers = Vec::new();
    for mode in ["cec", "bft-control"] {
        let mut value = original.clone();
        value["mode"] = serde_json::json!(mode);
        let raw = cj::encode(&value).unwrap();
        let descriptor = NetworkDescriptor::parse(&raw).unwrap();
        assert_eq!(descriptor.network_id(), hash("NETWORK", &[&nonce]).unwrap());
        assert_eq!(descriptor.boot_id(), hash("BOOT", &[&raw]).unwrap());
        assert_eq!(descriptor.profile_id(), reference_profile_id());
        let empty = generate_genesis(&crypto, &descriptor, &[]).unwrap();
        assert_eq!(empty.bundles, [0, 0, 0, 0]);
        let ledger = Ledger::initialize(&crypto, &raw, &empty.metadata, &empty.bundles).unwrap();
        let genesis = hash("GENESIS", &[&empty.metadata, &empty.bundles]).unwrap();
        assert_eq!(ledger.genesis_hash(), genesis);
        assert_eq!(
            ledger.context().config,
            hash("CONFIG", &[&descriptor.boot_id(), &genesis]).unwrap()
        );
        assert_eq!(
            ledger.chain_id(),
            format!("cec0-{}", &hex::encode(ledger.context().config)[..40])
        );
        assert_eq!(ledger.tree_size(), 0);
        assert_eq!(ledger.issued(), 0);
        ledgers.push(ledger);
    }
    let (cec, control) = (&ledgers[0], &ledgers[1]);
    assert_eq!(cec.context().network, control.context().network);
    assert_eq!(cec.context().profile, control.context().profile);
    assert_eq!(cec.descriptor().members(), control.descriptor().members());
    assert_ne!(cec.descriptor().boot_id(), control.descriptor().boot_id());
    assert_ne!(cec.genesis_hash(), control.genesis_hash());
    assert_ne!(cec.context().config, control.context().config);
    assert_ne!(cec.chain_id(), control.chain_id());
}
