use super::*;
use cec_core::{
    certificate::{Certificate, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_ledger::{NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};

pub(super) fn scratch() -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/wallet-tests");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let mut name = [0; 16];
    OsRng.fill_bytes(&mut name);
    let dir = parent.join(hex::encode(name));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}
fn private_write(path: &Path, bytes: &[u8]) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn cli_creates_fresh_receivers_and_only_encrypted_backups() {
    let root = scratch();
    let wallet_dir = root.join("cli-wallet");
    let keyring_dir = root.join("cli-keyring");
    let invoke = |arguments: Vec<String>| cli::run(&arguments);
    let created = invoke(vec![
        "create".into(),
        "--wallet-dir".into(),
        wallet_dir.to_str().unwrap().into(),
        "--keyring-dir".into(),
        keyring_dir.to_str().unwrap().into(),
        "--network-id".into(),
        hex::encode([31; 32]),
        "--profile-id".into(),
        hex::encode(cec_crypto::reference_profile_id()),
    ])
    .unwrap();
    assert!(created.exit_code == 0);
    let config = root.join("cli.json");
    let config_bytes = serde_json::to_vec(&json!({
        "schema":"cec-wallet-cli-v1", "wallet_dir":wallet_dir,
        "keyring_dir":keyring_dir, "api_address":"127.0.0.1:1",
        "engine_genesis_file":root.join("unused-engine.json"),
        "expected_engine_sha256":hex::encode([33;32]),
        "expected_config_hash":hex::encode([34;32]),
        "native_observer":root.join("unused-helper"),
        "crypto_profile":root.join("unused-profile"),
        "crypto_lock":root.join("unused-lock"),
        "verification_key":root.join("unused-vk"),
        "cargo_lock":root.join("unused-cargo"),
        "history_cache":root.join("unused-cache"), "proof_threads":2
    }))
    .unwrap();
    private_write(&config, &config_bytes);
    let address_args = vec![
        "address".into(),
        "--config".into(),
        config.to_str().unwrap().into(),
    ];
    let fresh = invoke(address_args.clone()).unwrap();
    assert!(fresh.value["address"] != created.value["address"]);
    for kind in ["seed", "journal"] {
        let archive = root.join(format!("{kind}.age"));
        let result = invoke(vec![
            "export".into(),
            "--config".into(),
            config.to_str().unwrap().into(),
            "--kind".into(),
            kind.into(),
            "--output".into(),
            archive.to_str().unwrap().into(),
        ])
        .unwrap();
        assert!(result.exit_code == 0);
        assert!(
            fs::read(archive)
                .unwrap()
                .starts_with(b"age-encryption.org/v1\n")
        );
    }
    let result = invoke(vec![
        "restore".into(),
        "--kind".into(),
        "journal".into(),
        "--wallet-dir".into(),
        root.join("restored-cli").to_str().unwrap().into(),
        "--keyring-dir".into(),
        keyring_dir.to_str().unwrap().into(),
        "--archive".into(),
        root.join("journal.age").to_str().unwrap().into(),
    ])
    .unwrap();
    assert!(result.value["state"] == "JOURNAL_RESTORED_RESCAN_REQUIRED");
    let result = invoke(vec![
        "restore".into(),
        "--kind".into(),
        "seed".into(),
        "--wallet-dir".into(),
        root.join("seed-restored-cli").to_str().unwrap().into(),
        "--keyring-dir".into(),
        root.join("seed-keyring-cli").to_str().unwrap().into(),
        "--source-keyring".into(),
        keyring_dir.to_str().unwrap().into(),
        "--archive".into(),
        root.join("seed.age").to_str().unwrap().into(),
    ])
    .unwrap();
    assert!(result.value["state"] == "GUARDED_SEED_RECOVERY_RESCAN_REQUIRED");
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        invoke(address_args),
        Err(cli::CliError::Wallet(WalletError::Permissions))
    ));
}

#[test]
fn cec_addresses_are_canonical_and_network_specific() {
    let root = scratch();
    let network = [11; 32];
    let mut wallet = Wallet::create(
        &root.join("wallet"),
        &root.join("keyring"),
        network,
        cec_crypto::reference_profile_id(),
    )
    .unwrap();
    let a = wallet.receiver().unwrap();
    let b = wallet.receiver().unwrap();
    assert!(a != b);
    assert!(a.len() == address::CEC_ADDRESS_BYTES);
    assert!(address::decode_address(&a, &network).is_ok());
    assert!(matches!(
        address::decode_address(&a, &[0; 32]),
        Err(WalletError::Network)
    ));
    assert!(address::decode_address(&a.to_uppercase(), &network).is_err());
    assert!(address::decode_address(&(a.clone() + " "), &network).is_err());
    let mut changed = a.as_bytes().to_vec();
    changed[172] = if changed[172] == b'0' { b'1' } else { b'0' };
    assert!(address::decode_address(std::str::from_utf8(&changed).unwrap(), &network).is_err());
    assert!(PaymentRequest::from_address(&a, &network, 0).is_err());
    let bad_receiver = [0u8; 43];
    let checksum = cec_core::wire::hash("NETWORK", &[&network, &bad_receiver]).unwrap();
    let invalid = format!(
        "cec0:{}:{}:{}",
        hex::encode(network),
        hex::encode(bad_receiver),
        hex::encode(&checksum[..8])
    );
    assert!(address::decode_address(&invalid, &network).is_err());
}

#[test]
fn age_journal_roundtrip_locking_rollback_and_permissions() {
    let root = scratch();
    let dir = root.join("wallet");
    let keyring = root.join("keyring");
    let mut secret = Zeroizing::new([0; 64]);
    OsRng.fill_bytes(secret.as_mut());
    let mut store = EncryptedStore::create(&dir, &keyring, &*secret).unwrap();
    let ciphertext = fs::read(dir.join("wallet.age")).unwrap();
    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    assert!(
        !ciphertext
            .windows(secret.len())
            .any(|w| w == secret.as_slice())
    );
    assert!(
        fs::metadata(keyring.join("identity.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
            == 0o600
    );
    assert!(fs::metadata(&keyring).unwrap().permissions().mode() & 0o777 == 0o700);
    assert!(matches!(
        EncryptedStore::open(&dir, &keyring),
        Err(WalletError::Busy)
    ));
    let old = root.join("old.age");
    store.export_journal(&old).unwrap();
    secret[0] ^= 1;
    store.save(&*secret).unwrap();
    let latest = root.join("latest.age");
    store.export_journal(&latest).unwrap();
    drop(store);
    assert!(matches!(
        EncryptedStore::restore_journal(&root.join("stale"), &keyring, &old, |raw| {
            Ok(Zeroizing::new(raw.to_vec()))
        }),
        Err(WalletError::JournalRollback)
    ));
    assert!(!root.join("stale").exists());
    let (mut restored, clear) =
        EncryptedStore::restore_journal(&root.join("restored"), &keyring, &latest, |raw| {
            Ok(Zeroizing::new(raw.to_vec()))
        })
        .unwrap();
    assert!(clear.as_slice() == secret.as_slice());
    restored.save(b"new secret state").unwrap();
    drop(restored);
    assert!(matches!(
        EncryptedStore::open(&dir, &keyring),
        Err(WalletError::JournalRollback)
    ));
    fs::set_permissions(
        root.join("restored/wallet.age"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(matches!(
        EncryptedStore::open(&root.join("restored"), &keyring),
        Err(WalletError::Permissions)
    ));
}

#[test]
fn age_rejects_tamper_truncation_wrong_identity_and_missing_head() {
    let root = scratch();
    let dir = root.join("wallet");
    let keyring = root.join("keyring");
    let store = EncryptedStore::create(&dir, &keyring, b"secret canary protected by age").unwrap();
    let backup = root.join("backup.age");
    store
        .export_secret(&backup, b"secret seed-only canary")
        .unwrap();
    drop(store);
    let mut bytes = fs::read(&backup).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = root.join("tampered.age");
    private_write(&tampered, &bytes);
    assert!(matches!(
        EncryptedStore::read_seed_archive(&keyring, &tampered),
        Err(WalletError::Encryption)
    ));
    let truncated = root.join("truncated.age");
    private_write(&truncated, &bytes[..last - 1]);
    assert!(EncryptedStore::read_seed_archive(&keyring, &truncated).is_err());
    let other = EncryptedStore::create(
        &root.join("other-wallet"),
        &root.join("other-keyring"),
        b"other secret",
    )
    .unwrap();
    drop(other);
    assert!(EncryptedStore::read_seed_archive(&root.join("other-keyring"), &backup).is_err());
    fs::remove_file(keyring.join("current-head")).unwrap();
    assert!(matches!(
        EncryptedStore::open(&dir, &keyring),
        Err(WalletError::JournalRollback)
    ));
}

#[test]
fn durable_write_failpoints_reopen_without_unlocking_old_state() {
    use crate::secret_store::Failpoint;
    let root = scratch();
    let mut first = EncryptedStore::create(
        &root.join("first"),
        &root.join("first-keyring"),
        b"old journal",
    )
    .unwrap();
    first.fail_once(Failpoint::AfterCiphertextDurable);
    assert!(matches!(
        first.save(b"new journal with pending input"),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(matches!(
        first.save(b"do not erase pending input"),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(first);
    assert!(matches!(
        EncryptedStore::open(&root.join("first"), &root.join("first-keyring")),
        Err(WalletError::JournalRollback)
    ));
    let mut second = EncryptedStore::create(
        &root.join("second"),
        &root.join("second-keyring"),
        b"old journal",
    )
    .unwrap();
    second.fail_once(Failpoint::AfterHeadDurable);
    assert!(matches!(
        second.save(b"durable pending input before return"),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(second);
    let (_store, plaintext) =
        EncryptedStore::open(&root.join("second"), &root.join("second-keyring")).unwrap();
    assert!(plaintext.as_slice() == b"durable pending input before return");
}

#[test]
fn wallet_artifact_decoder_rejects_unknown_duplicate_oversized_and_symlink_input() {
    let root = scratch();
    for (name, suffix) in [
        ("unknown", b",\"unknown_field\":0}".as_slice()),
        (
            "duplicate",
            b",\"version\":\"cec-private-wallet-v1\"}".as_slice(),
        ),
    ] {
        let dir = root.join(name);
        let keyring = root.join(format!("{name}-keyring"));
        let mut wallet =
            Wallet::create(&dir, &keyring, [1; 32], cec_crypto::reference_profile_id()).unwrap();
        let mut raw = encode(&wallet.disk).unwrap();
        assert!(raw.pop() == Some(b'}'));
        raw.extend_from_slice(suffix);
        wallet.store.save(&raw).unwrap();
        drop(wallet);
        assert!(matches!(
            Wallet::open(&dir, &keyring),
            Err(WalletError::Artifact)
        ));
    }
    let dir = root.join("oversized");
    let keyring = root.join("oversized-keyring");
    let wallet =
        Wallet::create(&dir, &keyring, [1; 32], cec_crypto::reference_profile_id()).unwrap();
    drop(wallet);
    let file = fs::OpenOptions::new()
        .write(true)
        .open(dir.join("wallet.age"))
        .unwrap();
    file.set_len((secret_store::MAX_SECRET_BYTES + 1024 * 1024 + 1) as u64)
        .unwrap();
    drop(file);
    assert!(matches!(
        Wallet::open(&dir, &keyring),
        Err(WalletError::Limit)
    ));
    let identity = keyring.join("identity.txt");
    let moved = keyring.join("retained-identity.txt");
    fs::rename(&identity, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &identity).unwrap();
    assert!(matches!(Wallet::open(&dir, &keyring), Err(WalletError::Io)));
}

pub(super) fn fresh_signing_key() -> SigningKey {
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(seed.as_mut());
    SigningKey::from_bytes(&seed)
}
pub(super) fn descriptor(keys: &[SigningKey]) -> Vec<u8> {
    let members = keys
        .iter()
        .map(|key| {
            json!({
                "cec_public_key_hex":hex::encode(key.verifying_key().to_bytes()),
                "comet_public_key_hex":hex::encode(fresh_signing_key().verifying_key().to_bytes()),
                "transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string(),
            })
        })
        .collect::<Vec<_>>();
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    cj::encode(&json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
      "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
      "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
        "max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap()
}
pub(super) fn receipt(ledger: &Ledger, payment: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = cec_crypto::transaction_id(payment);
    let cert = |phase, indices: &[usize]| {
        let votes = indices
            .iter()
            .map(|&i| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: keys[i]
                    .sign(&ledger.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .unwrap()
    };
    Receipt::encode(
        payment,
        &cert(Phase::Reserve, &[0, 1, 2]),
        &cert(Phase::Publish, &[1, 2, 3]),
    )
    .unwrap()
}
pub(super) fn commit_component(crypto: &NativeCrypto, ledger: &mut Ledger, receipt: &[u8]) {
    // Component-test-only mathematical ledger transition. This never constructs
    // VerifiedReplay or exercises the public wallet scan; A3 remains separate.
    let mut entry = Vec::new();
    put_bytes(&mut entry, receipt).unwrap();
    let prepared = ledger
        .prepare(crypto, ledger.height() + 1, &[entry])
        .unwrap();
    ledger.activate(&prepared).unwrap();
}

#[test]
#[ignore = "real native proofs, durable encrypted wallet IO; run release explicitly"]
fn native_wallet_receipts_pending_restore_full_scan_and_respend() {
    let started = std::time::Instant::now();
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let raw = descriptor(&keys);
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let network = descriptor.network_id();
    let profile = descriptor.profile_id();
    let mut alice = Wallet::create(
        &root.join("alice"),
        &root.join("alice-keyring"),
        network,
        profile,
    )
    .unwrap();
    let mut bob = Wallet::create(
        &root.join("bob"),
        &root.join("bob-keyring"),
        network,
        profile,
    )
    .unwrap();
    let mut carol = Wallet::create(
        &root.join("carol"),
        &root.join("carol-keyring"),
        network,
        profile,
    )
    .unwrap();
    let alice_address = alice.receiver().unwrap();
    let alice_second_address = alice.receiver().unwrap();
    let bob_address = bob.receiver().unwrap();
    let carol_address = carol.receiver().unwrap();
    let genesis = generate_genesis(
        &crypto,
        &descriptor,
        &[
            PaymentOutput::new(
                address::decode_address(&alice_address, &network).unwrap(),
                60,
            ),
            PaymentOutput::new(
                address::decode_address(&alice_second_address, &network).unwrap(),
                40,
            ),
        ],
    )
    .unwrap();
    let mut ledger =
        Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
    for wallet in [&mut alice, &mut bob, &mut carol] {
        wallet
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .unwrap();
    }
    assert!(alice.balances().unwrap().spendable == 100);
    assert!(bob.balances().unwrap().spendable == 0);
    let seed_backup = root.join("alice-seed.age");
    alice.export_seed(&seed_backup).unwrap();
    let request = PaymentRequest::from_address(&bob_address, &network, 60).unwrap();
    let mut timings = WalletTimings::new(started);
    let submission = alice
        .prepare_payment_with_timings(&crypto, &request, &mut timings)
        .unwrap();
    let public_timing_bytes = serde_json::to_vec(&timings.public_json().unwrap()).unwrap();
    let wallet_stages = timings
        .stages()
        .map(|(_, t)| t.unwrap())
        .collect::<Vec<_>>();
    let native_stages = timings
        .native()
        .stages()
        .map(|(_, t)| t.unwrap())
        .collect::<Vec<_>>();
    assert!(wallet_stages.windows(2).all(|pair| pair[0] <= pair[1]));
    assert!(native_stages.windows(2).all(|pair| pair[0] <= pair[1]));
    assert!(timings.tx_id() == Some(submission.tx_id()));
    assert!(
        timings.offset(WalletStage::JournalSyncComplete).unwrap()
            <= timings.offset(WalletStage::PrepareComplete).unwrap()
    );
    assert!(alice.disk.operations[0].inputs.len() == 2);
    let original = submission.bytes().to_vec();
    let tx = *submission.tx_id();
    assert!(alice.retry(&tx).unwrap().bytes() == original);
    assert!(alice.balances().unwrap().pending == 100 && alice.balances().unwrap().spendable == 0);
    assert!(matches!(
        alice.prepare_payment_with_timings(&crypto, &request, &mut timings),
        Err(WalletError::Insufficient)
    ));
    assert!(timings.offset(WalletStage::PrepareStarted).is_some());
    assert!(timings.offset(WalletStage::JournalSyncComplete).is_none());
    assert!(
        timings
            .native()
            .stages()
            .all(|(_, offset)| offset.is_none())
    );
    assert!(timings.tx_id().is_none());
    assert!(alice.retry(&tx).unwrap().bytes() == original);
    let finalized = receipt(&ledger, &original, &keys);
    let mut malformed = finalized.clone();
    malformed.push(0);
    assert!(matches!(
        bob.receive_final(&crypto, &malformed, Some(&request)),
        Err(WalletError::Receipt)
    ));
    let wrong_amount = PaymentRequest::from_address(&bob_address, &network, 59).unwrap();
    assert!(matches!(
        bob.receive_final(&crypto, &finalized, Some(&wrong_amount)),
        Err(WalletError::Request)
    ));
    let wrong_receiver = PaymentRequest::from_address(&carol_address, &network, 60).unwrap();
    assert!(matches!(
        bob.receive_final(&crypto, &finalized, Some(&wrong_receiver)),
        Err(WalletError::Request)
    ));
    assert!(bob.balances().unwrap().final_not_yet_spendable == 0);
    bob.receive_final(&crypto, &finalized, Some(&request))
        .unwrap();
    assert!(!bob.received_spendability(&tx, &request).unwrap());
    assert!(matches!(
        bob.receive_checkpointed(&tx, &request),
        Err(WalletError::Receipt)
    ));
    alice.receive_final(&crypto, &finalized, None).unwrap();
    assert!(
        bob.balances().unwrap().final_not_yet_spendable == 60
            && bob.balances().unwrap().spendable == 0
    );
    let onward = PaymentRequest::from_address(&carol_address, &network, 59).unwrap();
    assert!(matches!(
        bob.prepare_payment(&crypto, &onward),
        Err(WalletError::Insufficient)
    ));
    let journal = root.join("alice-journal.age");
    alice.export_journal(&journal).unwrap();
    let journal_ciphertext = fs::read(&journal).unwrap();
    alice.receive_final(&crypto, &finalized, None).unwrap();
    alice
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();
    assert!(fs::read(root.join("alice/wallet.age")).unwrap() == journal_ciphertext);
    // Fresh random seed and native viewing key canaries stay out of every data
    // file. The only plaintext secret file is the documented age identity.
    let seed_hex = Zeroizing::new(hex::encode(alice.disk.seed));
    let viewing_hex = Zeroizing::new(hex::encode(alice.viewing_key().unwrap().to_bytes()));
    for forbidden in [
        seed_hex.as_bytes(),
        viewing_hex.as_bytes(),
        alice_address.as_bytes(),
        bob_address.as_bytes(),
    ] {
        assert!(
            !public_timing_bytes
                .windows(forbidden.len())
                .any(|w| w == forbidden)
        );
    }
    assert!(
        !public_timing_bytes
            .windows(32)
            .any(|w| w == alice.disk.seed)
    );
    for input in &alice.disk.operations[0].inputs {
        let encoded = hex::encode(input);
        assert!(
            !public_timing_bytes
                .windows(encoded.len())
                .any(|w| w == encoded.as_bytes())
        );
    }
    for file in [&seed_backup, &journal, &root.join("alice/wallet.age")] {
        let data = fs::read(file).unwrap();
        assert!(
            !data
                .windows(seed_hex.len())
                .any(|w| w == seed_hex.as_bytes())
        );
        assert!(
            !data
                .windows(viewing_hex.len())
                .any(|w| w == viewing_hex.as_bytes())
        );
        assert!(!data.windows(32).any(|w| w == alice.disk.seed));
    }
    drop(alice); // Sender disappears after publication; exact T/receipt remain.
    let mut recovered = Wallet::restore_seed(
        &root.join("seed-restored"),
        &root.join("seed-restored-keyring"),
        &root.join("alice-keyring"),
        &seed_backup,
    )
    .unwrap();
    recovered
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();
    assert!(
        recovered.balances().unwrap().guarded == 100
            && recovered.balances().unwrap().spendable == 0
    );
    assert!(matches!(
        recovered.prepare_payment(&crypto, &request),
        Err(WalletError::Insufficient)
    ));
    let mut alice = Wallet::restore_journal(
        &root.join("journal-restored"),
        &root.join("alice-keyring"),
        &journal,
    )
    .unwrap();
    assert!(alice.retry(&tx).unwrap().bytes() == original);
    alice
        .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
        .unwrap();
    assert!(alice.balances().unwrap().pending == 100);
    commit_component(&crypto, &mut ledger, &finalized);
    assert!(matches!(
        bob.initialize_genesis(&crypto, &ledger, ledger.genesis_hash()),
        Err(WalletError::History)
    ));
    // Exercise native scanning/witness reconstruction internally; the public API
    // additionally requires the native observer's unforgeable replay token.
    for wallet in [&mut alice, &mut bob, &mut recovered] {
        wallet.scan_verified(&crypto, &ledger).unwrap();
    }
    bob.receive_checkpointed(&tx, &request).unwrap();
    assert!(bob.received_spendability(&tx, &request).unwrap());
    assert!(matches!(
        bob.received_spendability(&tx, &wrong_amount),
        Err(WalletError::Request)
    ));
    assert!(matches!(
        bob.received_spendability(&tx, &wrong_receiver),
        Err(WalletError::Request)
    ));
    assert!(matches!(
        bob.receive_checkpointed(&tx, &wrong_amount),
        Err(WalletError::Request)
    ));
    assert!(matches!(
        bob.receive_checkpointed(&tx, &wrong_receiver),
        Err(WalletError::Request)
    ));
    assert!(
        bob.balances().unwrap().spendable == 60
            && bob.balances().unwrap().final_not_yet_spendable == 0
    );
    assert!(alice.balances().unwrap().spendable == 39 && alice.balances().unwrap().pending == 0);
    let change_address = address::encode_address(
        &network,
        &alice
            .notes
            .values()
            .find(|note| note.origin == tx && note.note.value().inner() == 39)
            .unwrap()
            .note
            .recipient(),
    )
    .unwrap();
    let change_request = PaymentRequest::from_address(&change_address, &network, 39).unwrap();
    // An existing, fully verified outgoing journal entry that created this
    // change did not itself spend the newly received change note.
    assert!(
        !alice
            .received_spent_by(&crypto, &tx, &change_request, &tx)
            .unwrap()
    );
    assert!(
        recovered.balances().unwrap().guarded == 39 && recovered.balances().unwrap().spendable == 0
    );
    let next = bob.prepare_payment(&crypto, &onward).unwrap();
    assert!(!bob.received_spendability(&tx, &request).unwrap());
    assert!(
        bob.received_spent_by(&crypto, &tx, &request, next.tx_id())
            .unwrap()
    );
    assert!(!bob.received_spent_by(&crypto, &tx, &request, &tx).unwrap());
    assert!(matches!(
        bob.received_spent_by(&crypto, &tx, &wrong_amount, next.tx_id()),
        Err(WalletError::Request)
    ));
    assert!(matches!(
        bob.received_spent_by(&crypto, &tx, &wrong_receiver, next.tx_id()),
        Err(WalletError::Request)
    ));
    let onward_receipt = receipt(&ledger, next.bytes(), &keys);
    // Receiver requires the newer eligible history before accepting its anchor.
    assert!(
        carol
            .receive_final(&crypto, &onward_receipt, Some(&onward))
            .is_err()
    );
    carol.scan_verified(&crypto, &ledger).unwrap();
    carol
        .receive_final(&crypto, &onward_receipt, Some(&onward))
        .unwrap();
    assert!(
        carol.balances().unwrap().final_not_yet_spendable == 59
            && carol.balances().unwrap().spendable == 0
    );
    commit_component(&crypto, &mut ledger, &onward_receipt);
    bob.scan_verified(&crypto, &ledger).unwrap();
    carol.scan_verified(&crypto, &ledger).unwrap();
    assert!(!bob.received_spendability(&tx, &request).unwrap());
    assert!(
        bob.received_spent_by(&crypto, &tx, &request, next.tx_id())
            .unwrap()
    );
    assert!(bob.balances().unwrap().pending == 0 && bob.balances().unwrap().spendable == 0);
    assert!(carol.balances().unwrap().spendable == 59);
    let latest = root.join("alice-complete.age");
    alice.export_journal(&latest).unwrap();
    drop(alice);
    let mut fresh = Wallet::restore_journal(
        &root.join("full-history-restored"),
        &root.join("alice-keyring"),
        &latest,
    )
    .unwrap();
    fresh.scan_verified(&crypto, &ledger).unwrap();
    assert!(fresh.balances().unwrap().spendable == 39 && fresh.pending_ids().count() == 0);
    assert!(matches!(
        fresh.retry(&tx),
        Err(WalletError::TerminalOperation)
    ));
    assert!(
        fresh
            .disk
            .operations
            .iter()
            .find(|op| op.tx == tx)
            .unwrap()
            .bytes
            == original
    );
    // Explicit defense-in-depth checks are independent of successful AEAD.
    let g = &ledger.genesis_entries()[0];
    let fvk = fresh.viewing_key().unwrap();
    let decrypted = g.trial_decrypt(&fvk.to_ivk(Scope::External));
    let mut wrong = *g.commitments();
    wrong[0][0] ^= 1;
    wrong[1][0] ^= 1;
    assert!(
        collect_notes(
            &mut BTreeMap::new(),
            &fvk,
            *g.entry_id(),
            &wrong,
            decrypted,
            Some(0)
        )
        .is_err()
    );
    let decrypted = g.trial_decrypt(&fvk.to_ivk(Scope::External));
    assert!(
        collect_notes(
            &mut BTreeMap::new(),
            &bob.viewing_key().unwrap(),
            *g.entry_id(),
            g.commitments(),
            decrypted,
            Some(0)
        )
        .is_err()
    );
    // The native payment and selected input are durable even when the caller
    // sees a failure immediately before the submission token would return.
    fresh
        .store
        .fail_once(crate::secret_store::Failpoint::AfterHeadDurable);
    let last_request = PaymentRequest::from_address(&carol_address, &network, 1).unwrap();
    assert!(matches!(
        fresh.prepare_payment(&crypto, &last_request),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(matches!(
        fresh.balances(),
        Err(WalletError::PersistenceUncertain)
    ));
    drop(fresh);
    let mut reopened = Wallet::open(
        &root.join("full-history-restored"),
        &root.join("alice-keyring"),
    )
    .unwrap();
    reopened.scan_verified(&crypto, &ledger).unwrap();
    assert!(
        reopened.balances().unwrap().pending == 39 && reopened.balances().unwrap().spendable == 0
    );
    let durable_tx = reopened.pending_ids().next().unwrap();
    let durable_retry = reopened.retry(&durable_tx).unwrap();
    assert!(
        crypto
            .verify_payment(
                durable_retry.bytes(),
                &ledger.payment_context(),
                ledger.accepted_roots()
            )
            .is_ok()
    );
    eprintln!(
        "wallet native component PASS: genuine proofs, RC/PC, exact retry, encrypted recovery, guarded seed restore, full scan and re-spend; {:?}; signed-engine integration remains separate",
        started.elapsed()
    );
}

#[test]
#[ignore = "five real native proofs and encrypted wallet IO for explicit consolidation"]
fn native_four_note_consolidation_waits_for_each_committed_witness() {
    let root = scratch();
    let crypto = NativeCrypto::new();
    let keys = (0..4).map(|_| fresh_signing_key()).collect::<Vec<_>>();
    let raw = descriptor(&keys);
    let descriptor = NetworkDescriptor::parse(&raw).unwrap();
    let network = descriptor.network_id();
    let profile = descriptor.profile_id();
    let alice_dir = root.join("consolidating-wallet");
    let mut alice = Wallet::create(
        &alice_dir,
        &root.join("consolidating-keyring"),
        network,
        profile,
    )
    .unwrap();
    let mut bob = Wallet::create(
        &root.join("recipient-wallet"),
        &root.join("recipient-keyring"),
        network,
        profile,
    )
    .unwrap();
    let mut outputs = Vec::new();
    for _ in 0..4 {
        let receiver = alice.receiver().unwrap();
        outputs.push(PaymentOutput::new(
            address::decode_address(&receiver, &network).unwrap(),
            20,
        ));
    }
    let genesis = generate_genesis(&crypto, &descriptor, &outputs).unwrap();
    let mut ledger =
        Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
    for wallet in [&mut alice, &mut bob] {
        wallet
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .unwrap();
    }
    let funding_nullifiers = alice.notes.keys().copied().collect::<Vec<_>>();
    assert!(funding_nullifiers.len() == 4);
    assert!(alice.balances().unwrap().spendable == 80);
    assert!(bob.balances().unwrap().spendable == 0);

    // The final amount needs all four original notes. Explicit ordinary
    // self-payments merge 20+20 -> 39, then 39+20 -> 58, paying the fixed fee
    // each time. Only after both checkpoints can 58+20 pay 76 with change 1.
    let target = PaymentRequest::from_address(&bob.receiver().unwrap(), &network, 76).unwrap();
    let consolidation = [39, 58].map(|amount| {
        PaymentRequest::from_address(&alice.receiver().unwrap(), &network, amount).unwrap()
    });
    let before = fs::read(alice_dir.join("wallet.age")).unwrap();
    assert!(matches!(
        alice.prepare_payment(&crypto, &target),
        Err(WalletError::Consolidation)
    ));
    assert!(alice.disk.operations.is_empty());
    assert!(fs::read(alice_dir.join("wallet.age")).unwrap() == before);

    // This is an application-component history, not a signed CometBFT chain.
    // Every fresh replay still verifies the genuine genesis, proofs, native
    // authorizations and both strict certificates through production Ledger.
    // No VerifiedReplay token or public-wallet scan bypass is introduced.
    let replay = |receipts: &[Vec<u8>], expected: &Ledger| {
        let mut replayed =
            Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles).unwrap();
        for receipt in receipts {
            commit_component(&crypto, &mut replayed, receipt);
        }
        assert!(replayed.height() == expected.height());
        assert!(replayed.state_hash() == expected.state_hash());
        assert!(replayed.root() == expected.root());
        assert!(replayed.commitments() == expected.commitments());
        assert!(replayed.spends() == expected.spends());
        assert!(replayed.accepted_roots() == expected.accepted_roots());
        replayed
    };
    let mut receipts = Vec::new();
    let mut prepared_payments: Vec<Submission> = Vec::new();
    for (step, request) in consolidation.iter().enumerate() {
        let submission = alice.prepare_payment(&crypto, request).unwrap();
        let tx = *submission.tx_id();
        let operation = alice.disk.operations.last().unwrap();
        assert!(operation.inputs.len() == 2);
        assert!(operation.bytes == submission.bytes());
        assert!(alice.retry(&tx).unwrap().bytes() == submission.bytes());
        if step > 0 {
            assert!(
                alice
                    .received_spent_by(
                        &crypto,
                        prepared_payments[step - 1].tx_id(),
                        &consolidation[step - 1],
                        &tx,
                    )
                    .unwrap()
            );
        }
        let finalized = receipt(&ledger, submission.bytes(), &keys);
        alice
            .receive_final(&crypto, &finalized, Some(request))
            .unwrap();
        assert!(!alice.received_spendability(&tx, request).unwrap());
        let received = alice.notes.values().find(|note| note.origin == tx).unwrap();
        assert!(received.state == NoteState::FinalNotYetSpendable);
        assert!(received.position.is_none());
        assert!(
            ledger
                .tree()
                .witness(ledger.tree().len() + received.action as u64)
                .is_err()
        );
        let dependent = consolidation.get(step + 1).unwrap_or(&target);
        let before = fs::read(alice_dir.join("wallet.age")).unwrap();
        assert!(matches!(
            alice.prepare_payment(&crypto, dependent),
            Err(WalletError::Insufficient)
        ));
        assert!(fs::read(alice_dir.join("wallet.age")).unwrap() == before);
        assert!(alice.retry(&tx).unwrap().bytes() == submission.bytes());

        let mut entry = Vec::new();
        put_bytes(&mut entry, &finalized).unwrap();
        let prepared = ledger
            .prepare(&crypto, ledger.height() + 1, &[entry])
            .unwrap();
        // A valid prepared proposal has not committed its output position.
        assert!(!alice.received_spendability(&tx, request).unwrap());
        assert!(matches!(
            alice.prepare_payment(&crypto, dependent),
            Err(WalletError::Insufficient)
        ));
        ledger.activate(&prepared).unwrap();
        // Advancing a separate ledger does not update the wallet's accepted
        // history or assign it a committed witness. The scan is mandatory.
        assert!(!alice.received_spendability(&tx, request).unwrap());
        assert!(matches!(
            alice.prepare_payment(&crypto, dependent),
            Err(WalletError::Insufficient)
        ));
        assert!(fs::read(alice_dir.join("wallet.age")).unwrap() == before);
        receipts.push(finalized);
        ledger = replay(&receipts, &ledger);
        alice.scan_verified(&crypto, &ledger).unwrap();
        assert!(alice.received_spendability(&tx, request).unwrap());
        let received = alice.notes.values().find(|note| note.origin == tx).unwrap();
        let position = received.position.unwrap();
        assert!(received.state == NoteState::Spendable);
        assert!(ledger.commitments()[position as usize] == received.commitment);
        assert!(
            ledger
                .tree()
                .witness(position)
                .unwrap()
                .root(received.note.commitment().into())
                .to_bytes()
                == ledger.root()
        );
        assert!(alice.pending_ids().count() == 0);
        assert!(matches!(
            alice.retry(&tx),
            Err(WalletError::TerminalOperation)
        ));
        assert!(
            alice
                .disk
                .operations
                .iter()
                .find(|op| op.tx == tx)
                .unwrap()
                .bytes
                == submission.bytes()
        );
        if step == 0 {
            // Three notes remain. A direct final payment is still too wide.
            assert!(matches!(
                alice.prepare_payment(&crypto, &target),
                Err(WalletError::Consolidation)
            ));
        }
        prepared_payments.push(submission);
        eprintln!(
            "consolidation step {step}: exact retry PASS; dependent spend rejected after receipt, proposal, and commit before scan; fresh application replay and committed witness PASS"
        );
    }

    let final_payment = alice.prepare_payment(&crypto, &target).unwrap();
    assert!(alice.disk.operations.last().unwrap().inputs.len() == 2);
    assert!(
        alice
            .received_spent_by(
                &crypto,
                prepared_payments[1].tx_id(),
                &consolidation[1],
                final_payment.tx_id(),
            )
            .unwrap()
    );
    let finalized = receipt(&ledger, final_payment.bytes(), &keys);
    bob.scan_verified(&crypto, &ledger).unwrap();
    bob.receive_final(&crypto, &finalized, Some(&target))
        .unwrap();
    assert!(
        !bob.received_spendability(final_payment.tx_id(), &target)
            .unwrap()
    );
    commit_component(&crypto, &mut ledger, &finalized);
    receipts.push(finalized);
    ledger = replay(&receipts, &ledger);
    for wallet in [&mut alice, &mut bob] {
        wallet.scan_verified(&crypto, &ledger).unwrap();
    }
    assert!(
        bob.received_spendability(final_payment.tx_id(), &target)
            .unwrap()
    );
    assert!(alice.balances().unwrap().spendable == 1);
    assert!(bob.balances().unwrap().spendable == 76);
    assert!(alice.pending_ids().count() == 0);
    assert!(ledger.height() == 3 && ledger.issued() == 80 && ledger.burned() == 3);
    assert!(
        funding_nullifiers
            .iter()
            .all(|nullifier| ledger.spends().contains_key(nullifier))
    );
    assert!(alice.disk.operations.len() == 3);
    assert!(
        alice
            .disk
            .operations
            .iter()
            .all(|operation| operation.inputs.len() == 2)
    );
    eprintln!(
        "four-note consolidation component PASS: two explicit self-payments, three checkpoint transitions with fresh full replay, five genuine proofs, all operations at most two real inputs; signed-network consolidation NOT_RUN"
    );
}
