//! Explicit genuine-native output regression; no production API or secret export.
//! Two proofs, two fresh wallets, one receipt, one application-only transition.
use super::*;
use cec_abci::genesis::EngineAppState;
use cec_core::{
    certificate::{Certificate, Vote},
    cj,
    wire::Phase,
};
use cec_crypto::ProfileArtifacts;
use cec_ledger::{NetworkDescriptor, generate_genesis};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
    time::Instant,
};

type Check<T = ()> = std::result::Result<T, &'static str>;
fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Check<T> {
    result.map_err(|_| code)
}
fn need(value: bool, code: &'static str) -> Check {
    if value { Ok(()) } else { Err(code) }
}

struct Scan {
    patterns: Vec<Zeroizing<Vec<u8>>>,
    bytes: usize,
    outputs: usize,
}
impl Scan {
    fn new() -> Self {
        Self {
            patterns: Vec::new(),
            bytes: 0,
            outputs: 0,
        }
    }
    fn pattern(&mut self, value: Vec<u8>) -> Check {
        let value = Zeroizing::new(value);
        if !self
            .patterns
            .iter()
            .any(|old| old.as_slice() == value.as_slice())
        {
            need(self.patterns.len() < 2048, "PATTERN_COUNT")?;
            need(
                self.patterns.iter().map(|v| v.len()).sum::<usize>() + value.len()
                    <= 2 * 1024 * 1024,
                "PATTERN_BYTES",
            )?;
            self.patterns.push(value);
        }
        Ok(())
    }
    fn base64(&mut self, raw: &[u8]) -> Check {
        let standard = Zeroizing::new(cec_api::encode(raw));
        self.pattern(standard.as_bytes().to_vec())?;
        self.pattern(standard.trim_end_matches('=').as_bytes().to_vec())?;
        let mut url = Zeroizing::new(standard.as_bytes().to_vec());
        for byte in url.iter_mut() {
            *byte = match *byte {
                b'+' => b'-',
                b'/' => b'_',
                value => value,
            };
        }
        self.pattern(url.to_vec())?;
        while url.last() == Some(&b'=') {
            url.pop();
        }
        self.pattern(url.to_vec())
    }
    fn add(&mut self, raw: &[u8]) -> Check {
        need((32..=2048).contains(&raw.len()), "CANARY_LENGTH")?;
        self.pattern(raw.to_vec())?;
        self.pattern(hex::encode(raw).into_bytes())?;
        self.pattern(hex::encode_upper(raw).into_bytes())?;
        self.base64(raw)?;
        for skip in 0..3 {
            self.base64(&raw[skip..skip + (raw.len() - skip) / 3 * 3])?;
        }
        // Finite actual private journal representation, not arbitrary encodings.
        self.pattern(checked(serde_json::to_vec(raw), "CANARY_JSON")?)?;
        Ok(())
    }
    fn has_match(&self, bytes: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|p| bytes.windows(p.len()).any(|w| w == p.as_slice()))
    }
    fn output(&mut self, bytes: &[u8], code: &'static str) -> Check {
        need(bytes.len() <= 1024 * 1024, "OUTPUT_BOUND")?;
        self.bytes = self.bytes.checked_add(bytes.len()).ok_or("OUTPUT_BOUND")?;
        self.outputs += 1;
        need(
            self.bytes <= 16 * 1024 * 1024 && self.outputs <= 64,
            "OUTPUT_TOTAL",
        )?;
        need(!self.has_match(bytes), code)
    }
    fn json(&mut self, value: &Value, code: &'static str) -> Check {
        let bytes = Zeroizing::new(checked(serde_json::to_vec(value), "OUTPUT_JSON")?);
        self.output(&bytes, code)
    }
    fn wallet(&mut self, wallet: &Wallet) -> Check {
        self.add(&wallet.disk.seed)?;
        let key = checked(wallet.spending_key(), "WALLET_KEY")?;
        self.add(key.to_bytes())?;
        let viewing = checked(wallet.viewing_key(), "WALLET_VIEWING")?;
        self.add(&viewing.to_bytes())?;
        for scope in [Scope::External, Scope::Internal] {
            self.add(&viewing.to_ivk(scope).to_bytes())?;
            self.add(viewing.to_ovk(scope).as_ref())?;
        }
        Ok(())
    }
    fn witness(&mut self, path: &cec_crypto::MerklePath) -> Check {
        let mut bytes = Zeroizing::new(Vec::with_capacity(1028));
        bytes.extend(path.position().to_le_bytes());
        for sibling in path.auth_path() {
            bytes.extend(sibling.to_bytes());
        }
        self.add(&bytes)
    }
}
fn shape(value: &Value, expected: &[&str]) -> Check {
    let object = value.as_object().ok_or("OUTPUT_OBJECT")?;
    need(
        object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key)),
        "OUTPUT_FIELDS",
    )
}
fn write_private(path: &Path, bytes: &[u8]) -> Check {
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path),
        "PRIVATE_CREATE",
    )?;
    checked(file.write_all(bytes), "PRIVATE_WRITE")?;
    checked(file.sync_all(), "PRIVATE_SYNC")
}
fn scratch() -> Check<PathBuf> {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/a4-a5-successor-20260930/privacy/wallet-fixtures");
    checked(
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent),
        "PRIVATE_PARENT",
    )?;
    let parent = checked(parent.canonicalize(), "PRIVATE_PARENT")?;
    let metadata = checked(fs::metadata(&parent), "PRIVATE_PARENT")?;
    // SAFETY: geteuid reads only the current effective uid.
    need(
        metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() },
        "PRIVATE_PARENT_MODE",
    )?;
    let mut nonce = [0; 16];
    checked(OsRng.try_fill_bytes(&mut nonce), "OS_RNG")?;
    let root = parent.join(hex::encode(nonce));
    checked(
        fs::DirBuilder::new().mode(0o700).create(&root),
        "PRIVATE_ROOT",
    )?;
    Ok(root)
}
fn signing_key() -> Check<SigningKey> {
    let mut bytes = Zeroizing::new([0; 32]);
    checked(OsRng.try_fill_bytes(bytes.as_mut()), "OS_RNG")?;
    Ok(SigningKey::from_bytes(&bytes))
}
fn cert(ledger: &Ledger, phase: Phase, tx: Id, key: &SigningKey) -> Check<Certificate> {
    checked(
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &[Vote {
                phase,
                tx,
                signer: 0,
                signature: key.sign(&ledger.context().statement(phase, tx)).to_bytes(),
            }],
        ),
        "STRICT_CERTIFICATE",
    )
}
fn cli_config(
    root: &Path,
    ledger: &Ledger,
    comet: Id,
    wallet_dir: &Path,
    keyring: &Path,
) -> Check<PathBuf> {
    let profile = ProfileArtifacts::embedded();
    for (name, bytes) in [
        ("profile.json", profile.profile),
        ("crypto-lock.json", profile.lock),
        ("verification-key.bin", profile.verification_key),
        ("Cargo.lock", profile.cargo_lock),
    ] {
        write_private(&root.join(name), bytes.ok_or("PROFILE_MISSING")?)?;
    }
    let state = EngineAppState {
        network_descriptor: ledger.descriptor().bytes().to_vec(),
        crypto_profile_descriptor: profile.profile.ok_or("PROFILE_MISSING")?.to_vec(),
        genesis_metadata: ledger.genesis_artifacts().metadata.clone(),
        genesis_bundles: ledger.genesis_artifacts().bundles.clone(),
        config_hash: ledger.context().config,
    };
    let state: Value = checked(
        serde_json::from_slice(&checked(state.encode(), "APP_STATE")?),
        "APP_STATE",
    )?;
    let engine = json!({"genesis_time":"2026-09-16T00:00:00Z", "chain_id":ledger.chain_id(),
        "initial_height":"1", "app_hash":"", "app_state":state,
        "validators":[{"address":hex::encode_upper(&Sha256::digest(comet)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&comet)},"power":"1","name":"component"}],
        "consensus_params":{"block":{"max_bytes":"262144","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}}});
    let raw = checked(serde_json::to_vec(&engine), "GENESIS_JSON")?;
    write_private(&root.join("engine-genesis.json"), &raw)?;
    let config = json!({"schema":"cec-wallet-cli-v1","wallet_dir":wallet_dir,"keyring_dir":keyring,
        "api_address":"127.0.0.1:1","engine_genesis_file":root.join("engine-genesis.json"),
        "expected_engine_sha256":hex::encode(Sha256::digest(&raw)),"expected_config_hash":hex::encode(ledger.context().config),
        "native_observer":Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/bin/cec-engine-observer"),
        "crypto_profile":root.join("profile.json"),"crypto_lock":root.join("crypto-lock.json"),
        "verification_key":root.join("verification-key.bin"),"cargo_lock":root.join("Cargo.lock"),
        "history_cache":root.join("public-history"),"proof_threads":2});
    let path = root.join("cli.json");
    write_private(&path, &checked(serde_json::to_vec(&config), "CLI_CONFIG")?)?;
    Ok(path)
}

fn run_case() -> Check {
    let started = Instant::now();
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "CRYPTO_PROFILE")?;
    let validator = signing_key()?;
    let comet = signing_key()?.verifying_key().to_bytes();
    let mut nonce = [0; 32];
    checked(OsRng.try_fill_bytes(&mut nonce), "OS_RNG")?;
    let raw = checked(
        cj::encode(
            &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":[{"cec_public_key_hex":hex::encode(validator.verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(comet),
            "transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()}],"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":65536,"max_checkpoint_transactions":16}}),
        ),
        "DESCRIPTOR",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "DESCRIPTOR")?;
    let network = descriptor.network_id();
    let sender_dir = root.join("sender");
    let sender_keyring = root.join("sender-keyring");
    let mut sender = checked(
        Wallet::create(
            &sender_dir,
            &sender_keyring,
            network,
            descriptor.profile_id(),
        ),
        "SENDER_CREATE",
    )?;
    let mut recipient = checked(
        Wallet::create(
            &root.join("recipient"),
            &root.join("recipient-keyring"),
            network,
            descriptor.profile_id(),
        ),
        "RECIPIENT_CREATE",
    )?;
    let sender_address = checked(sender.receiver(), "SENDER_ADDRESS")?;
    let recipient_address = checked(recipient.receiver(), "RECIPIENT_ADDRESS")?;
    let mut scan = Scan::new();
    scan.wallet(&sender)?;
    scan.wallet(&recipient)?;
    for address in [&sender_address, &recipient_address] {
        scan.add(address.as_bytes())?;
        scan.add(
            &checked(
                address::decode_address(address, &network),
                "PRIVATE_ADDRESS",
            )?
            .to_raw_address_bytes(),
        )?;
    }
    let mut random = Zeroizing::new([0; 64]);
    checked(OsRng.try_fill_bytes(random.as_mut()), "OS_RNG")?;
    let amount = 1_000_000_000_u64
        + (u64::from_le_bytes(random[..8].try_into().map_err(|_| "AMOUNT")?) & ((1 << 40) - 1));
    let change = 1_000_000_u64
        + (u64::from_le_bytes(random[8..16].try_into().map_err(|_| "AMOUNT")?) & ((1 << 32) - 1));
    let funding = amount
        .checked_add(change)
        .and_then(|x| x.checked_add(1))
        .ok_or("AMOUNT")?;
    let mut memo = Zeroizing::new([b' '; 512]);
    let memo_canary = Zeroizing::new(hex::encode(&random[16..64]));
    memo[..96].copy_from_slice(memo_canary.as_bytes());
    scan.add(memo.as_slice())?;
    scan.add(memo_canary.as_bytes())?;
    // Verify the matcher actually detects the secret both raw and embedded.
    need(
        scan.has_match(memo_canary.as_bytes()),
        "MATCHER_POSITIVE_RAW",
    )?;
    for prefix in 0..3 {
        let mut enclosing = Zeroizing::new(vec![0x81; prefix]);
        enclosing.extend_from_slice(memo.as_slice());
        enclosing.extend([0x82; 5]);
        let encoded = Zeroizing::new(cec_api::encode(&enclosing));
        need(
            scan.has_match(encoded.as_bytes()),
            "MATCHER_POSITIVE_BASE64",
        )?;
    }
    let artifacts = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                checked(
                    address::decode_address(&sender_address, &network),
                    "SENDER_ADDRESS",
                )?,
                funding,
            )],
        ),
        "GENESIS_PROOF",
    )?;
    let mut ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "GENESIS_VERIFY",
    )?;
    checked(
        recipient.initialize_genesis(&crypto, &ledger, ledger.genesis_hash()),
        "RECIPIENT_GENESIS",
    )?;
    // Register the actual input note and the exact path later supplied to the
    // prover before scanning any CLI output that can visit that private note.
    let viewing = checked(sender.viewing_key(), "SENDER_VIEWING")?;
    let mut notes = ledger.genesis_entries()[0].trial_decrypt(&viewing.to_ivk(Scope::External));
    need(notes.len() == 1, "GENESIS_DECRYPT_COUNT")?;
    let note = notes.pop().ok_or("GENESIS_DECRYPT")?;
    scan.add(note.note.rseed().as_bytes())?;
    let path = checked(
        ledger.tree().witness(note.action_index as u64),
        "ACTUAL_INPUT_WITNESS",
    )?;
    need(
        path.root(ExtractedNoteCommitment::from(note.note.commitment())) == ledger.tree().root(),
        "ACTUAL_INPUT_ROOT",
    )?;
    scan.witness(&path)?;
    let config = cli_config(&root, &ledger, comet, &sender_dir, &sender_keyring)?;
    drop(sender);
    let arguments = |command: &str| {
        vec![
            command.to_owned(),
            "--config".into(),
            config.to_string_lossy().into_owned(),
            "--offline-height".into(),
            "0".into(),
        ]
    };
    let mut command_timings = CommandTimings::new(started);
    let scanned = checked(
        cli::run_with_timings(&arguments("scan"), &mut command_timings),
        "CLI_SCAN",
    )?;
    shape(&scanned.value, &["state", "height"])?;
    need(
        scanned.exit_code == 0
            && scanned.value["state"] == "INDEPENDENT_SCAN_COMPLETE"
            && scanned.value["height"] == 0,
        "CLI_SCAN_RESULT",
    )?;
    scan.json(&scanned.value, "CLI_SCAN_SECRET")?;
    let command_trace = checked(command_timings.public_json(), "CLI_TIMINGS_JSON")?;
    shape(
        &command_trace,
        &[
            "schema",
            "clock",
            "command",
            "succeeded",
            "error_code",
            "tx_id_hex",
            "offsets_ns",
        ],
    )?;
    scan.json(&command_trace, "CLI_TIMINGS_SECRET")?;
    let status = checked(cli::run(&arguments("status")), "CLI_PRIVATE_STATUS")?;
    shape(
        &status.value,
        &["height", "balances_atomic", "pending_tx_ids"],
    )?;
    shape(
        &status.value["balances_atomic"],
        &[
            "SPENDABLE",
            "FINAL_NOT_YET_SPENDABLE",
            "PENDING",
            "GUARDED_SEED_RECOVERY",
        ],
    )?;
    need(
        status.exit_code == 0
            && status.value["height"] == 0
            && status.value["pending_tx_ids"]
                .as_array()
                .is_some_and(Vec::is_empty)
            && status.value["balances_atomic"]["SPENDABLE"].as_str()
                == Some(funding.to_string().as_str())
            && [
                "FINAL_NOT_YET_SPENDABLE",
                "PENDING",
                "GUARDED_SEED_RECOVERY",
            ]
            .iter()
            .all(|field| status.value["balances_atomic"][field] == "0"),
        "CLI_PRIVATE_BALANCE",
    )?;
    // Intentionally private response: inspect it in memory, never pass it to the
    // public-output scan or serialize it into evidence. It must display balance.
    let private_status = Zeroizing::new(checked(
        serde_json::to_vec(&status.value),
        "PRIVATE_STATUS_SERIALIZATION",
    )?);
    need(
        !scan.has_match(&private_status),
        "PRIVATE_STATUS_KEY_OR_NOTE",
    )?;
    drop(private_status);
    drop(status);
    let sender = checked(Wallet::open(&sender_dir, &sender_keyring), "SENDER_REOPEN")?;
    let mut native_timings = WalletTimings::new(started);
    let recipient_native = checked(
        address::decode_address(&recipient_address, &network),
        "RECIPIENT_ADDRESS",
    )?;
    let bytes = checked(
        crypto.build_payment_with_timings(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: checked(sender.spending_key(), "SENDER_KEY")?,
                note: note.note,
                path,
            }],
            &[
                PaymentOutput {
                    address: recipient_native,
                    value: amount,
                    memo: *memo,
                },
                PaymentOutput::new(note.note.recipient(), change),
            ],
            ledger.tree().root(),
            &mut native_timings.native,
        ),
        "PAYMENT_PROOF",
    )?;
    let payment = checked(
        crypto.verify_payment(&bytes, &ledger.payment_context(), ledger.accepted_roots()),
        "PAYMENT_VERIFY",
    )?;
    for scope in [Scope::External, Scope::Internal] {
        for change_note in payment.trial_decrypt(&viewing.to_ivk(scope)) {
            scan.add(change_note.note.rseed().as_bytes())?;
        }
    }
    let tx = *payment.tx_id();
    let rv = checked(recipient.viewing_key(), "RECIPIENT_VIEWING")?;
    let decrypted = payment.trial_decrypt(&rv.to_ivk(Scope::External));
    need(
        decrypted.len() == 1
            && decrypted[0].memo == *memo
            && decrypted[0].note.value().inner() == amount,
        "NONZERO_MEMO_DECRYPT",
    )?;
    scan.add(decrypted[0].note.rseed().as_bytes())?;
    // A locally computed witness for an unpublished output is private material,
    // even though its sibling commitments are public. Never install this test
    // tree in the ledger or treat its root as a spendable checkpoint anchor.
    let mut uncommitted_tree = ledger.tree().clone();
    let output_position = uncommitted_tree.len() + decrypted[0].action_index as u64;
    checked(
        uncommitted_tree.append(payment.commitments()),
        "UNCOMMITTED_APPEND",
    )?;
    let uncommitted_path = checked(
        uncommitted_tree.witness(output_position),
        "UNCOMMITTED_OUTPUT_WITNESS",
    )?;
    need(
        uncommitted_path.root(ExtractedNoteCommitment::from(
            decrypted[0].note.commitment(),
        )) == uncommitted_tree.root()
            && !ledger
                .accepted_roots()
                .contains(&uncommitted_tree.root().to_bytes()),
        "UNCOMMITTED_ROOT_NOT_ACCEPTED",
    )?;
    scan.witness(&uncommitted_path)?;
    drop(sender);
    let exported = checked(
        cli::run(&[
            "export".into(),
            "--config".into(),
            config.to_string_lossy().into_owned(),
            "--kind".into(),
            "seed".into(),
            "--output".into(),
            root.join("sender-export.age")
                .to_string_lossy()
                .into_owned(),
        ]),
        "CLI_ENCRYPTED_EXPORT",
    )?;
    shape(&exported.value, &["state", "kind"])?;
    need(
        exported.exit_code == 0
            && exported.value["state"] == "ENCRYPTED_BACKUP_CREATED"
            && exported.value["kind"] == "seed",
        "CLI_EXPORT_RESULT",
    )?;
    scan.json(&exported.value, "CLI_EXPORT_SECRET")?;
    let rc = cert(&ledger, Phase::Reserve, tx, &validator)?;
    let pc = cert(&ledger, Phase::Publish, tx, &validator)?;
    let receipt = checked(Receipt::encode(&bytes, &rc, &pc), "RECEIPT_ENCODE")?;
    let request = checked(
        PaymentRequest::from_address(&recipient_address, &network, amount),
        "REQUEST",
    )?;
    let wrong = checked(
        PaymentRequest::from_address(&recipient_address, &network, amount + 1),
        "REQUEST",
    )?;
    let before = checked(recipient.balances(), "PRIVATE_BALANCE")?;
    let error = recipient
        .receive_final(&crypto, &receipt, Some(&wrong))
        .err()
        .ok_or("WRONG_AMOUNT_ACCEPTED")?;
    need(
        matches!(error, WalletError::Request)
            && error.to_string() == "RECIPIENT_OR_AMOUNT_MISMATCH",
        "WRONG_AMOUNT_CODE",
    )?;
    scan.output(error.to_string().as_bytes(), "ERROR_SECRET")?;
    let after = checked(recipient.balances(), "PRIVATE_BALANCE")?;
    need(
        (
            after.spendable,
            after.final_not_yet_spendable,
            after.pending,
            after.guarded,
        ) == (
            before.spendable,
            before.final_not_yet_spendable,
            before.pending,
            before.guarded,
        ),
        "WRONG_AMOUNT_MUTATION",
    )?;
    need(
        checked(
            recipient.receive_final(&crypto, &receipt, Some(&request)),
            "RECIPIENT_VERIFY",
        )? == tx,
        "RECIPIENT_TX",
    )?;
    let balances = checked(recipient.balances(), "PRIVATE_BALANCE")?;
    need(
        balances.final_not_yet_spendable == u128::from(amount) && balances.spendable == 0,
        "RECIPIENT_PRIVATE_BALANCE",
    )?;
    let mut entry = Vec::new();
    checked(
        cec_core::wire::put_bytes(&mut entry, &receipt),
        "CHECKPOINT_ENTRY",
    )?;
    let prepared = checked(ledger.prepare(&crypto, 1, &[entry]), "APPLICATION_PREPARE")?;
    checked(ledger.activate(&prepared), "APPLICATION_COMMIT")?;
    // Internal test-only transition: no public VerifiedReplay is forged.
    checked(
        recipient.scan_verified(&crypto, &ledger),
        "APPLICATION_WALLET_SCAN",
    )?;
    checked(
        recipient.receive_checkpointed(&tx, &request),
        "CHECKPOINTED_RECEIVE",
    )?;
    need(
        checked(
            recipient.received_spendability(&tx, &request),
            "COMMITTED_WITNESS",
        )?,
        "COMMITTED_SPENDABILITY",
    )?;
    for raw in [&bytes, &receipt, &artifacts.metadata, &artifacts.bundles] {
        scan.output(raw, "PUBLIC_ARTIFACT_SECRET")?;
    }
    scan.output(&checked(rc.encode(), "RC_ENCODE")?, "RC_SECRET")?;
    scan.output(&checked(pc.encode(), "PC_ENCODE")?, "PC_SECRET")?;
    let native_trace = checked(native_timings.public_json(), "TIMINGS_JSON")?;
    shape(
        &native_trace,
        &["schema", "clock", "tx_id_hex", "offsets_ns"],
    )?;
    scan.json(&native_trace, "TIMINGS_SECRET")?;
    let backup = root.join("recipient.age");
    checked(recipient.export_seed(&backup), "ENCRYPTED_BACKUP")?;
    let cipher = checked(fs::read(backup), "ENCRYPTED_BACKUP")?;
    need(
        cipher.starts_with(b"age-encryption.org/v1\n"),
        "ENCRYPTED_BACKUP_FORMAT",
    )?;
    scan.output(&cipher, "ENCRYPTED_BACKUP_SECRET")?;
    need(started.elapsed().as_secs() < 180, "WALL_BOUND")?;
    println!(
        "WALLET_PRIVATE_OUTPUT_NATIVE_PASS proofs=2 wallets=2 receipt=1 nonzero_memo=1 actual_input_path=1 uncommitted_output_path=1 ovk_scopes=4 application_checkpoint=1 signed_network=0"
    );
    Ok(())
}

#[test]
#[ignore = "explicit real native private-output fixture; release, Rayon2, one test thread, 180s bound"]
fn native_wallet_private_outputs_nonzero_memo_and_actual_witness() {
    let old = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {
        eprintln!("WALLET_PRIVATE_OUTPUT_PANIC_REDACTED")
    }));
    let result = std::panic::catch_unwind(run_case);
    std::panic::set_hook(old);
    match result {
        Ok(Ok(())) => (),
        Ok(Err(code)) => panic!("WALLET_PRIVATE_OUTPUT_{code}"),
        Err(_) => panic!("WALLET_PRIVATE_OUTPUT_NATIVE_PANIC"),
    }
}
