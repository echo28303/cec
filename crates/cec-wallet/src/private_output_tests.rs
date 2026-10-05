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
        &["height", "balances_atomic", "operations", "pending_tx_ids"],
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
            // The explicit local status includes public operation IDs/states.
            // This genesis-only wallet has not prepared any journal operation.
            && status.value["operations"].as_array().is_some_and(Vec::is_empty)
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

// New native integration helpers; the historical fixture above is unchanged.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoRef {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoSurface {
    source: MemoRef,
    class: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoJob {
    schema: String,
    action: String,
    run_directory: PathBuf,
    manifest_sha256: String,
    sender_config: MemoRef,
    recipient_config: MemoRef,
    request: MemoRef,
    private_directory: PathBuf,
    output: PathBuf,
    closed_marker: Option<MemoRef>,
    surfaces: Vec<MemoSurface>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoMaterial {
    schema: String,
    run_id: String,
    manifest_sha256: String,
    network: Id,
    config: Id,
    profile: Id,
    genesis: Id,
    tx: Id,
    request_sha256: Id,
    canonical_request_sha256: Id,
    recipient_address: String,
    anchor: Id,
    amount: u64,
    memo: Vec<u8>,
    memo_tag: Vec<u8>,
    ovks: Vec<Vec<u8>>,
    unpublished_witness: Vec<u8>,
}
impl Drop for MemoMaterial {
    fn drop(&mut self) {
        self.amount.zeroize();
        self.recipient_address.zeroize();
        self.memo.zeroize();
        self.memo_tag.zeroize();
        self.ovks.zeroize();
        self.unpublished_witness.zeroize();
    }
}
fn memo_id(text: &str) -> Check<Id> {
    need(text.len() == 64, "MEMO_DIGEST")?;
    let id: Id = checked(hex::decode(text), "MEMO_DIGEST")?
        .try_into()
        .map_err(|_| "MEMO_DIGEST")?;
    need(hex::encode(id) == text, "MEMO_DIGEST")?;
    Ok(id)
}
fn memo_path(path: &Path, directory: bool) -> Check {
    let m = checked(fs::symlink_metadata(path), "MEMO_PATH_METADATA")?;
    // SAFETY: geteuid only reads the effective uid.
    need(
        path.is_absolute()
            && checked(path.canonicalize(), "MEMO_CANONICAL_PATH")? == path
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && if directory {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            },
        "MEMO_PRIVATE_PATH",
    )
}
fn memo_read(path: &Path, maximum: usize) -> Check<Zeroizing<Vec<u8>>> {
    memo_path(path, false)?;
    Ok(Zeroizing::new(checked(
        secret_store::read_private(path, maximum),
        "MEMO_BOUNDED_READ",
    )?))
}
fn memo_bound(reference: &MemoRef, maximum: usize) -> Check<Zeroizing<Vec<u8>>> {
    let raw = memo_read(&reference.path, maximum)?;
    let found: Id = Sha256::digest(raw.as_slice()).into();
    need(
        found == memo_id(&reference.sha256)?,
        "MEMO_REFERENCE_CHANGED",
    )?;
    Ok(raw)
}
fn memo_json(raw: &[u8]) -> Check<Value> {
    checked(cj::parse(raw, 4 * 1024 * 1024), "MEMO_JSON")
}
fn memo_config_path(value: &Value, field: &str, run: &Path) -> Check<PathBuf> {
    let path = PathBuf::from(value[field].as_str().ok_or("MEMO_CONFIG_FIELD")?);
    need(path.starts_with(run) && path != run, "MEMO_CONFIG_SCOPE")?;
    Ok(path)
}
fn memo_job(action: &str) -> Check<(MemoJob, Value)> {
    let raw = memo_read(
        Path::new(&std::env::var_os("CEC_PRIVACY_MEMO_JOB").ok_or("MEMO_JOB_REQUIRED")?),
        1024 * 1024,
    )?;
    memo_json(&raw)?;
    let job: MemoJob = checked(serde_json::from_slice(&raw), "MEMO_JOB_SHAPE")?;
    need(
        job.schema == "cec-native-privacy-memo-job-v1" && job.action == action,
        "MEMO_JOB_SCHEMA",
    )?;
    let repository =
        PathBuf::from(std::env::var_os("CEC_LAB_REPOSITORY").ok_or("MEMO_REPOSITORY_REQUIRED")?);
    need(
        repository.is_absolute()
            && checked(repository.canonicalize(), "MEMO_REPOSITORY")? == repository,
        "MEMO_REPOSITORY",
    )?;
    memo_path(&job.run_directory, true)?;
    memo_path(&job.private_directory, true)?;
    need(
        job.run_directory.parent() == Some(repository.join(".local/runs").as_path())
            && job.private_directory
                == job
                    .run_directory
                    .join("evidence/concurrent-a4-privacy-memo-01/private")
            && job.output.parent() == Some(job.private_directory.as_path())
            && !job.output.exists(),
        "MEMO_PRIVATE_SCOPE",
    )?;
    let manifest = memo_json(&memo_bound(
        &MemoRef {
            path: job.run_directory.join("manifest.json"),
            sha256: job.manifest_sha256.clone(),
        },
        4 * 1024 * 1024,
    )?)?;
    let run_id = manifest["run_id"].as_str().ok_or("MEMO_RUN_ID")?;
    let sentinel = memo_json(&memo_bound(
        &MemoRef {
            path: job.run_directory.join("RUN-SENTINEL.json"),
            sha256: manifest["sentinel_sha256"]
                .as_str()
                .ok_or("MEMO_SENTINEL_PIN")?
                .to_owned(),
        },
        65536,
    )?)?;
    need(
        manifest["schema"] == "cec-lab-manifest-v0"
            && manifest["mode"] == "cec"
            && run_id.len() == 32
            && run_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && sentinel["schema"] == "cec-lab-run-v0"
            && sentinel["run_id"] == run_id
            && sentinel["canonical_path"] == job.run_directory.to_str().ok_or("MEMO_RUN_PATH")?
            && manifest["dirty_tree"].as_array().is_some_and(Vec::is_empty),
        "MEMO_MANIFEST_SCOPE",
    )?;
    for reference in [&job.sender_config, &job.recipient_config] {
        let relative = checked(
            reference.path.strip_prefix(&job.run_directory),
            "MEMO_CONFIG_SCOPE",
        )?;
        need(
            relative.parent() == Some(Path::new("wallet-configs"))
                && manifest["immutable_files_sha256"]
                    [relative.to_str().ok_or("MEMO_CONFIG_PATH")?]
                    == reference.sha256,
            "MEMO_CONFIG_MANIFEST_PIN",
        )?;
        memo_bound(reference, 65536)?;
    }
    need(
        job.sender_config.path != job.recipient_config.path
            && job.request.path.starts_with(&job.private_directory),
        "MEMO_INPUT_SCOPE",
    )?;
    if action == "prepare" {
        need(
            job.closed_marker.is_none() && job.surfaces.is_empty(),
            "MEMO_PREPARE_SHAPE",
        )?;
    } else {
        need(
            job.closed_marker.is_some() && !job.surfaces.is_empty() && job.surfaces.len() <= 4096,
            "MEMO_SCAN_SHAPE",
        )?;
    }
    Ok((job, manifest))
}
fn memo_genesis(
    job: &MemoJob,
    config: &Value,
    manifest: &Value,
) -> Check<cec_abci::genesis::ApplicationGenesis> {
    need(
        config["schema"] == "cec-wallet-cli-v1",
        "MEMO_CONFIG_SCHEMA",
    )?;
    let mut data = Vec::new();
    for field in [
        "crypto_profile",
        "crypto_lock",
        "verification_key",
        "cargo_lock",
        "engine_genesis_file",
    ] {
        let path = memo_config_path(config, field, &job.run_directory)?;
        let relative = checked(path.strip_prefix(&job.run_directory), "MEMO_CONFIG_SCOPE")?;
        let sha256 = manifest["immutable_files_sha256"]
            [relative.to_str().ok_or("MEMO_CONFIG_PATH")?]
        .as_str()
        .ok_or("MEMO_PROFILE_PIN")?
        .to_owned();
        data.push(memo_bound(&MemoRef { path, sha256 }, 4 * 1024 * 1024)?);
    }
    need(
        config["native_observer"]
            == job
                .run_directory
                .join("bin/cec-engine-observer")
                .to_str()
                .ok_or("MEMO_OBSERVER_PATH")?
            && config["expected_engine_sha256"] == manifest["engine_genesis_sha256"]
            && config["expected_config_hash"] == manifest["config_hash_hex"],
        "MEMO_NATIVE_BINDING",
    )?;
    checked(
        cec_abci::genesis::ApplicationGenesis::load(
            &job.run_directory.join("bin/cec-engine-observer"),
            &job.run_directory.join("engine-genesis.json"),
            memo_id(
                config["expected_engine_sha256"]
                    .as_str()
                    .ok_or("MEMO_GENESIS_PIN")?,
            )?,
            memo_id(
                config["expected_config_hash"]
                    .as_str()
                    .ok_or("MEMO_CONFIG_PIN")?,
            )?,
            ProfileArtifacts {
                profile: Some(&data[0]),
                lock: Some(&data[1]),
                verification_key: Some(&data[2]),
                cargo_lock: Some(&data[3]),
            },
        ),
        "MEMO_TRUSTED_NATIVE_GENESIS",
    )
}
fn memo_wallet(config: &Value, run: &Path) -> Check<Wallet> {
    let wallet = memo_config_path(config, "wallet_dir", run)?;
    let keyring = memo_config_path(config, "keyring_dir", run)?;
    need(
        wallet.parent() == Some(run.join("wallets").as_path())
            && keyring.parent() == Some(run.join("keyrings").as_path())
            && wallet.file_name() == keyring.file_name(),
        "MEMO_WALLET_SCOPE",
    )?;
    memo_path(&wallet, true)?;
    memo_path(&keyring, true)?;
    checked(Wallet::open(&wallet, &keyring), "MEMO_WALLET_OPEN")
}
fn memo_prepare() -> Check {
    let (job, manifest) = memo_job("prepare")?;
    let config = memo_json(&memo_bound(&job.sender_config, 65536)?)?;
    let recipient_config = memo_json(&memo_bound(&job.recipient_config, 65536)?)?;
    let genesis = memo_genesis(&job, &config, &manifest)?;
    let ledger = genesis.ledger();
    let crypto = genesis.crypto();
    let request_raw = memo_bound(&job.request, 65536)?;
    let request_json = memo_json(&request_raw)?;
    let request_sha256: Id = Sha256::digest(request_raw.as_slice()).into();
    let canonical_request_sha256: Id = Sha256::digest(checked(
        cj::encode(&request_json),
        "MEMO_CANONICAL_REQUEST",
    )?)
    .into();
    shape(&request_json, &["address", "amount"])?;
    let amount = request_json["amount"]
        .as_u64()
        .ok_or("MEMO_PRIVATE_REQUEST")?;
    let request = checked(
        PaymentRequest::from_address(
            request_json["address"]
                .as_str()
                .ok_or("MEMO_PRIVATE_REQUEST")?,
            &ledger.context().network,
            amount,
        ),
        "MEMO_PRIVATE_REQUEST",
    )?;
    for leaf in ["intent.age", "material.age", "payment.bin"] {
        need(
            !job.private_directory.join(leaf).exists(),
            "MEMO_PREVIOUS_ATTEMPT_RETAINED",
        )?;
    }
    let mut sender = memo_wallet(&config, &job.run_directory)?;
    let recipient = memo_wallet(&recipient_config, &job.run_directory)?;
    checked(sender.check_network(ledger), "MEMO_SENDER_NETWORK")?;
    checked(recipient.check_network(ledger), "MEMO_RECIPIENT_NETWORK")?;
    need(
        recipient.disk.operations.is_empty()
            && recipient.disk.receipts.is_empty()
            && !recipient.disk.seed_only_guard
            && recipient
                .disk
                .observed
                .as_ref()
                .is_none_or(|v| v.height == 0),
        "MEMO_FRESH_RECIPIENT_REQUIRED",
    )?;
    need(
        sender.disk.operations.is_empty()
            && sender.disk.receipts.is_empty()
            && !sender.disk.seed_only_guard
            && sender.disk.observed.as_ref().is_none_or(|v| v.height == 0),
        "MEMO_FRESH_SENDER_REQUIRED",
    )?;
    checked(
        sender.initialize_genesis(&crypto, ledger, ledger.genesis_hash()),
        "MEMO_FRESH_GENESIS_SCAN",
    )?;
    let required = amount
        .checked_add(ledger.payment_context().fee)
        .ok_or("MEMO_PRIVATE_ARITHMETIC")?;
    let note = sender
        .notes
        .values()
        .find(|n| n.state == NoteState::Spendable && n.note.value().inner() >= required)
        .ok_or("MEMO_SINGLE_INPUT_REQUIRED")?;
    let input = note.note;
    let nullifier = note.nullifier;
    let path = checked(
        ledger
            .tree()
            .witness(note.position.ok_or("MEMO_INPUT_POSITION")?),
        "MEMO_INPUT_WITNESS",
    )?;
    let mut random = Zeroizing::new([0; 48]);
    checked(OsRng.try_fill_bytes(random.as_mut()), "MEMO_OS_RNG")?;
    let memo_tag = Zeroizing::new(hex::encode(random.as_slice()).into_bytes());
    let mut memo = Zeroizing::new([b' '; 512]);
    memo[..96].copy_from_slice(&memo_tag);
    let anchor = ledger.tree().root().to_bytes();
    let change = input.value().inner() - required;
    let recipient_address = Zeroizing::new(checked(
        address::encode_address(&ledger.context().network, request.receiver()),
        "MEMO_CANONICAL_ADDRESS",
    )?);
    let mut outputs = vec![PaymentOutput {
        address: *request.receiver(),
        value: amount,
        memo: *memo,
    }];
    if change > 0 {
        outputs.push(PaymentOutput::new(input.recipient(), change));
    }
    let output_declaration: Vec<Value> = outputs.iter().map(|v| json!({
        "recipient":v.address.to_raw_address_bytes().as_slice(),"amount":v.value,"memo":v.memo.as_slice()
    })).collect();
    // The create-only durable private intent is retained on every failure.
    let intent = Zeroizing::new(checked(
        serde_json::to_vec(&json!({"schema":"cec-private-memo-intent-v1",
        "network":ledger.context().network,"config":ledger.context().config,"profile":ledger.context().profile,
        "genesis":ledger.genesis_hash(),"input_nullifier":nullifier,"anchor":anchor,
        "request_sha256":request_sha256,"canonical_request_sha256":canonical_request_sha256,
        "recipient_address":recipient_address.as_str(),"recipient":request.receiver().to_raw_address_bytes().as_slice(),
        "fee":ledger.payment_context().fee,"outputs":output_declaration,"amount":amount,"memo":memo.as_slice()})),
        "MEMO_INTENT_JSON",
    )?);
    checked(
        sender
            .store
            .export_secret(&job.private_directory.join("intent.age"), &intent),
        "MEMO_DURABLE_INTENT",
    )?;
    let bytes = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: checked(sender.spending_key(), "MEMO_SENDER_KEY")?,
                note: input,
                path,
            }],
            &outputs,
            ledger.tree().root(),
        ),
        "MEMO_NATIVE_BUILD",
    )?;
    let payment = checked(
        crypto.verify_payment(&bytes, &ledger.payment_context(), ledger.accepted_roots()),
        "MEMO_NATIVE_VERIFY",
    )?;
    need(
        payment.nullifiers().contains(&nullifier),
        "MEMO_INPUT_BINDING",
    )?;
    // Ordinary immutable pending journal and input lock precede submission.
    let mut next = sender.disk.clone();
    next.operations.push(Operation {
        tx: *payment.tx_id(),
        bytes: bytes.clone(),
        inputs: vec![nullifier],
        state: OperationState::Pending,
        recovery_of: None,
        invalidated: None,
    });
    checked(sender.persist(next), "MEMO_PENDING_JOURNAL")?;
    sender
        .notes
        .get_mut(&nullifier)
        .ok_or("MEMO_INPUT_NOTE")?
        .state = NoteState::Pending;
    let viewing = checked(recipient.viewing_key(), "MEMO_RECIPIENT_KEY")?;
    let received = payment.trial_decrypt(&viewing.to_ivk(Scope::External));
    need(
        received.len() == 1
            && received[0].memo == *memo
            && received[0].note.value().inner() == amount
            && received[0].note.recipient() == *request.receiver(),
        "MEMO_ACTUAL_DECRYPT",
    )?;
    let mut tree = ledger.tree().clone();
    let position = tree.len() + received[0].action_index as u64;
    checked(
        tree.append(payment.commitments()),
        "MEMO_UNPUBLISHED_APPEND",
    )?;
    let witness = checked(tree.witness(position), "MEMO_UNPUBLISHED_WITNESS")?;
    need(
        witness.root(received[0].note.commitment().into()) == tree.root()
            && !ledger.accepted_roots().contains(&tree.root().to_bytes()),
        "MEMO_UNPUBLISHED_ROOT",
    )?;
    let mut witness_bytes = Zeroizing::new(Vec::with_capacity(1028));
    witness_bytes.extend(witness.position().to_le_bytes());
    for sibling in witness.auth_path() {
        witness_bytes.extend(sibling.to_bytes());
    }
    let mut scan = Scan::new();
    scan.wallet(&sender)?;
    scan.wallet(&recipient)?;
    scan.add(memo.as_slice())?;
    scan.add(memo_tag.as_slice())?;
    scan.add(&witness_bytes)?;
    scan.add(received[0].note.rseed().as_bytes())?;
    let mut ovks = Vec::new();
    for wallet in [&sender, &recipient] {
        let fvk = checked(wallet.viewing_key(), "MEMO_VIEWING_KEY")?;
        for scope in [Scope::External, Scope::Internal] {
            ovks.push(fvk.to_ovk(scope).as_ref().to_vec());
        }
    }
    let material = MemoMaterial {
        schema: "cec-private-memo-material-v1".into(),
        run_id: manifest["run_id"].as_str().ok_or("MEMO_RUN_ID")?.into(),
        manifest_sha256: job.manifest_sha256.clone(),
        network: ledger.context().network,
        config: ledger.context().config,
        profile: ledger.context().profile,
        genesis: ledger.genesis_hash(),
        tx: *payment.tx_id(),
        request_sha256,
        canonical_request_sha256,
        recipient_address: recipient_address.to_string(),
        anchor,
        amount,
        memo: memo.to_vec(),
        memo_tag: memo_tag.to_vec(),
        ovks,
        unpublished_witness: witness_bytes.to_vec(),
    };
    let raw = Zeroizing::new(checked(
        serde_json::to_vec(&material),
        "MEMO_MATERIAL_JSON",
    )?);
    checked(
        sender
            .store
            .export_secret(&job.private_directory.join("material.age"), &raw),
        "MEMO_ENCRYPTED_MATERIAL",
    )?;
    write_private(&job.private_directory.join("payment.bin"), &bytes)?;
    write_private(
        &job.output,
        &checked(
            serde_json::to_vec(
                &json!({"schema":"cec-native-privacy-memo-prepared-v1","run_id":material.run_id,
        "tx_id_hex":hex::encode(material.tx),"payment_sha256":hex::encode(Sha256::digest(&bytes)),"nonzero_memo_verified":true,
        "unpublished_witness_verified":true,"ovk_scopes":4,"pending_journal_retained":true}),
            ),
            "MEMO_PREPARED_JSON",
        )?,
    )?;
    println!("NATIVE_PRIVACY_MEMO_PREPARED");
    Ok(())
}
fn memo_stopped_scan() -> Check {
    use std::io::Read;
    // SAFETY: geteuid only reads the effective uid.
    let owner = unsafe { libc::geteuid() };
    let (job, manifest) = memo_job("stopped_scan")?;
    let marker = job.closed_marker.as_ref().ok_or("MEMO_CLOSED_MARKER")?;
    need(
        marker.path.starts_with(
            &job.run_directory
                .join("evidence/concurrent-a4-privacy-memo-01"),
        ),
        "MEMO_CLOSED_SCOPE",
    )?;
    let closed = memo_json(&memo_bound(marker, 1024 * 1024)?)?;
    shape(
        &closed,
        &["schema", "run_id", "manifest_sha256", "status", "processes"],
    )?;
    need(
        closed["schema"] == "cec-native-privacy-closed-v1"
            && closed["status"] == "STOPPED"
            && closed["run_id"] == manifest["run_id"]
            && closed["manifest_sha256"] == job.manifest_sha256,
        "MEMO_CLOSED_BINDING",
    )?;
    let processes = closed["processes"]
        .as_array()
        .ok_or("MEMO_CLOSED_PROCESSES")?;
    need((8..=128).contains(&processes.len()), "MEMO_CLOSED_COUNT")?;
    let mut labels = BTreeSet::new();
    for process in processes {
        shape(
            process,
            &["label", "pid", "reaped", "identity_absent", "exit_code"],
        )?;
        let pid = process["pid"].as_u64().ok_or("MEMO_CLOSED_PID")?;
        let absent = match fs::symlink_metadata(format!("/proc/{pid}")) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            _ => false,
        };
        need(
            pid > 0
                && process["reaped"] == true
                && process["identity_absent"] == true
                && process["exit_code"].is_i64()
                && absent,
            "MEMO_PROCESS_NOT_CLOSED",
        )?;
        need(
            labels.insert(
                process["label"]
                    .as_str()
                    .ok_or("MEMO_PROCESS_LABEL")?
                    .to_owned(),
            ),
            "MEMO_DUPLICATE_PROCESS",
        )?;
    }
    for i in 0..4 {
        for role in ["node", "engine"] {
            need(
                labels.contains(&format!("v{i:03}-{role}")),
                "MEMO_DAEMON_CENSUS",
            )?;
        }
    }
    let config = memo_json(&memo_bound(&job.sender_config, 65536)?)?;
    let keyring = memo_config_path(&config, "keyring_dir", &job.run_directory)?;
    memo_path(&keyring, true)?;
    let raw = checked(
        EncryptedStore::read_seed_archive(&keyring, &job.private_directory.join("material.age")),
        "MEMO_MATERIAL_DECRYPT",
    )?;
    memo_json(&raw)?;
    let material: MemoMaterial = checked(serde_json::from_slice(&raw), "MEMO_MATERIAL_SHAPE")?;
    need(
        material.schema == "cec-private-memo-material-v1"
            && material.run_id == manifest["run_id"]
            && material.manifest_sha256 == job.manifest_sha256
            && material.network
                == memo_id(manifest["network_id_hex"].as_str().ok_or("MEMO_NETWORK")?)?
            && material.config
                == memo_id(manifest["config_hash_hex"].as_str().ok_or("MEMO_CONFIG")?)?
            && material.profile
                == memo_id(manifest["profile_id_hex"].as_str().ok_or("MEMO_PROFILE")?)?
            && material.memo.len() == 512
            && material.memo_tag.len() == 96
            && material.unpublished_witness.len() == 1028
            && material.ovks.len() == 4
            && material.ovks.iter().all(|v| v.len() == 32),
        "MEMO_MATERIAL_BINDING",
    )?;
    let genesis = memo_genesis(&job, &config, &manifest)?;
    need(
        material.genesis == genesis.ledger().genesis_hash()
            && material.anchor == genesis.ledger().tree().root().to_bytes(),
        "MEMO_MATERIAL_GENESIS",
    )?;
    let sender = memo_wallet(&config, &job.run_directory)?;
    let recipient_config = memo_json(&memo_bound(&job.recipient_config, 65536)?)?;
    let recipient = memo_wallet(&recipient_config, &job.run_directory)?;
    checked(
        sender.check_network(genesis.ledger()),
        "MEMO_SCAN_SENDER_NETWORK",
    )?;
    checked(
        recipient.check_network(genesis.ledger()),
        "MEMO_SCAN_RECIPIENT_NETWORK",
    )?;
    let operation = sender
        .disk
        .operations
        .iter()
        .find(|v| v.tx == material.tx)
        .ok_or("MEMO_PENDING_HISTORY_MISSING")?;
    let payment_bytes = memo_read(&job.private_directory.join("payment.bin"), 65536)?;
    need(
        operation.bytes.as_slice() == payment_bytes.as_slice(),
        "MEMO_EXACT_JOURNAL_BYTES",
    )?;
    let crypto = genesis.crypto();
    let verified = checked(
        crypto.verify_payment(
            &payment_bytes,
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        ),
        "MEMO_STOPPED_NATIVE_PROOF",
    )?;
    need(
        *verified.tx_id() == material.tx && *verified.anchor() == material.anchor,
        "MEMO_STOPPED_TX_BINDING",
    )?;
    let request_raw = memo_bound(&job.request, 65536)?;
    let request_json = memo_json(&request_raw)?;
    shape(&request_json, &["address", "amount"])?;
    need(
        memo_id(&job.request.sha256)? == material.request_sha256
            && <Id>::from(Sha256::digest(request_raw.as_slice())) == material.request_sha256
            && <Id>::from(Sha256::digest(checked(
                cj::encode(&request_json),
                "MEMO_STOPPED_CANONICAL_REQUEST",
            )?)) == material.canonical_request_sha256
            && request_json["amount"].as_u64() == Some(material.amount),
        "MEMO_STOPPED_ORIGINAL_REQUEST",
    )?;
    let request = checked(
        PaymentRequest::from_address(
            request_json["address"]
                .as_str()
                .ok_or("MEMO_STOPPED_REQUEST_ADDRESS")?,
            &genesis.ledger().context().network,
            material.amount,
        ),
        "MEMO_STOPPED_REQUEST_ADDRESS",
    )?;
    need(
        checked(
            address::encode_address(&genesis.ledger().context().network, request.receiver()),
            "MEMO_STOPPED_CANONICAL_ADDRESS",
        )? == material.recipient_address,
        "MEMO_STOPPED_ORIGINAL_RECIPIENT",
    )?;
    let viewing = checked(recipient.viewing_key(), "MEMO_STOPPED_VIEWING_KEY")?;
    let received = verified.trial_decrypt(&viewing.to_ivk(Scope::External));
    need(
        received.len() == 1
            && received[0].memo.as_slice() == material.memo.as_slice()
            && received[0].note.value().inner() == material.amount
            && received[0].note.recipient() == *request.receiver(),
        "MEMO_STOPPED_ACTUAL_DECRYPT",
    )?;
    let mut tree = genesis.ledger().tree().clone();
    let position = tree.len() + received[0].action_index as u64;
    checked(
        tree.append(verified.commitments()),
        "MEMO_STOPPED_UNPUBLISHED_APPEND",
    )?;
    let path = checked(tree.witness(position), "MEMO_STOPPED_UNPUBLISHED_PATH")?;
    let mut witness_bytes = Zeroizing::new(Vec::with_capacity(1028));
    witness_bytes.extend(path.position().to_le_bytes());
    for sibling in path.auth_path() {
        witness_bytes.extend(sibling.to_bytes());
    }
    need(
        witness_bytes.as_slice() == material.unpublished_witness.as_slice()
            && !genesis
                .ledger()
                .accepted_roots()
                .contains(&tree.root().to_bytes()),
        "MEMO_STOPPED_UNPUBLISHED_BINDING",
    )?;
    let mut expected_ovks = Zeroizing::new(Vec::<Vec<u8>>::new());
    for wallet in [&sender, &recipient] {
        let fvk = checked(wallet.viewing_key(), "MEMO_STOPPED_VIEWING_KEY")?;
        for scope in [Scope::External, Scope::Internal] {
            expected_ovks.push(fvk.to_ovk(scope).as_ref().to_vec());
        }
    }
    need(
        expected_ovks.as_slice() == material.ovks.as_slice(),
        "MEMO_STOPPED_OVK_BINDING",
    )?;
    let mut scan = Scan::new();
    scan.wallet(&sender)?;
    scan.wallet(&recipient)?;
    scan.add(&material.memo)?;
    scan.add(&material.memo_tag)?;
    scan.add(&material.unpublished_witness)?;
    scan.add(received[0].note.rseed().as_bytes())?;
    for positive in [
        &material.memo,
        &material.memo_tag,
        &material.unpublished_witness,
    ] {
        need(scan.has_match(positive), "MEMO_MATCHER_POSITIVE")?;
    }
    for ovk in &material.ovks {
        need(scan.has_match(ovk), "MEMO_OVK_POSITIVE")?;
    }
    for prefix in 0..3 {
        let mut enclosure = Zeroizing::new(vec![0x81; prefix]);
        enclosure.extend(&material.memo);
        enclosure.extend([0x82; 5]);
        let encoded = Zeroizing::new(cec_api::encode(&enclosure));
        need(scan.has_match(encoded.as_bytes()), "MEMO_BASE64_POSITIVE")?;
    }
    let max_pattern = scan
        .patterns
        .iter()
        .map(|p| p.len())
        .max()
        .ok_or("MEMO_MATCHERS_EMPTY")?;
    let repository =
        PathBuf::from(std::env::var_os("CEC_LAB_REPOSITORY").ok_or("MEMO_REPOSITORY_REQUIRED")?);
    let support = repository
        .parent()
        .ok_or("MEMO_SUPPORT_SCOPE")?
        .join("cec-support/evidence/lab")
        .join(&material.run_id);
    let mut classes = BTreeMap::<String, usize>::new();
    let mut paths = BTreeSet::new();
    let mut total = 0_u64;
    let mut daemon_streams = BTreeSet::new();
    for surface in &job.surfaces {
        need(
            [
                "node_stdout",
                "node_stderr",
                "engine_stdout",
                "engine_stderr",
                "api",
                "metrics",
                "wallet_output",
                "export",
            ]
            .contains(&surface.class.as_str()),
            "MEMO_SURFACE_CLASS",
        )?;
        need(
            paths.insert(surface.source.path.clone())
                && (surface.source.path.starts_with(&support)
                    || surface
                        .source
                        .path
                        .starts_with(&job.run_directory.join("logs"))
                    || surface.source.path.starts_with(
                        &job.run_directory
                            .join("evidence/concurrent-a4-privacy-memo-01/runtime"),
                    )),
            "MEMO_SURFACE_SCOPE",
        )?;
        if let Some((kind, stream)) = surface.class.split_once('_') {
            if matches!(kind, "node" | "engine") {
                let name = surface
                    .source
                    .path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .ok_or("MEMO_DAEMON_STREAM")?;
                let role = (0..4)
                    .find(|i| name.ends_with(&format!("-v{i:03}-{kind}.{stream}")))
                    .ok_or("MEMO_DAEMON_STREAM")?;
                need(
                    surface.source.path.parent() == Some(job.run_directory.join("logs").as_path())
                        && daemon_streams.insert((role, kind.to_owned(), stream.to_owned())),
                    "MEMO_DAEMON_STREAM_CENSUS",
                )?;
            }
        }
        memo_path(&surface.source.path, false)?;
        if matches!(surface.class.as_str(), "api" | "metrics") {
            let value = memo_json(&memo_bound(&surface.source, 1024 * 1024)?)?;
            shape(&value, &["ok", "code", "data"])?;
            need(
                value["ok"].is_boolean()
                    && if value["ok"] == true {
                        value["code"].is_null() && value["data"].is_object()
                    } else {
                        value["code"].is_string() && value["data"].is_null()
                    },
                "MEMO_API_ENVELOPE",
            )?;
            if surface.class == "metrics" {
                need(value["ok"] == true, "MEMO_AVAILABLE_METRICS_REQUIRED")?;
                shape(
                    &value["data"],
                    &[
                        "submitted",
                        "rejected",
                        "collector_completed",
                        "collector_unresolved",
                        "reserve",
                        "publish",
                        "collector",
                        "verify",
                        "timing_scope",
                        "transport",
                        "storage",
                        "diagnostics",
                        "network_admission",
                        "verification_work_pool",
                    ],
                )?;
            }
        }
        let mut file = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&surface.source.path),
            "MEMO_SURFACE_OPEN",
        )?;
        let before = checked(file.metadata(), "MEMO_SURFACE_METADATA")?;
        need(
            before.is_file()
                && before.nlink() == 1
                && before.mode() & 0o077 == 0
                && before.uid() == owner
                && before.len() <= 64 * 1024 * 1024,
            "MEMO_SURFACE_BOUND",
        )?;
        let mut digest = Sha256::new();
        let mut bytes = 0_u64;
        let mut tail = Zeroizing::new(Vec::new());
        let mut buffer = Zeroizing::new(vec![0_u8; 65536]);
        loop {
            let count = checked(file.read(&mut buffer), "MEMO_SURFACE_READ")?;
            if count == 0 {
                break;
            }
            bytes += count as u64;
            need(bytes <= before.len(), "MEMO_SURFACE_CHANGED")?;
            digest.update(&buffer[..count]);
            tail.extend(&buffer[..count]);
            need(!scan.has_match(&tail), "MEMO_PRIVATE_SURFACE_MATCH")?;
            let keep = tail.len().min(max_pattern - 1);
            let start = tail.len() - keep;
            tail.copy_within(start.., 0);
            tail.truncate(keep);
        }
        let after = checked(file.metadata(), "MEMO_SURFACE_METADATA")?;
        let path_after = checked(
            fs::symlink_metadata(&surface.source.path),
            "MEMO_SURFACE_METADATA",
        )?;
        let identity = |m: &fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        let found: Id = digest.finalize().into();
        need(
            bytes == before.len()
                && identity(&before) == identity(&after)
                && identity(&after) == identity(&path_after)
                && found == memo_id(&surface.source.sha256)?,
            "MEMO_SURFACE_CHANGED",
        )?;
        total = total.checked_add(bytes).ok_or("MEMO_TOTAL_BOUND")?;
        need(total <= 512 * 1024 * 1024, "MEMO_TOTAL_BOUND")?;
        *classes.entry(surface.class.clone()).or_default() += 1;
    }
    for class in [
        "node_stdout",
        "node_stderr",
        "engine_stdout",
        "engine_stderr",
    ] {
        need(classes.get(class) == Some(&4), "MEMO_STREAM_CENSUS")?;
    }
    for class in ["api", "metrics", "wallet_output", "export"] {
        need(
            classes.get(class).copied().unwrap_or(0) > 0,
            "MEMO_DEFAULT_SURFACE_MISSING",
        )?;
    }
    memo_bound(marker, 1024 * 1024)?;
    checked(sender.store.check_current(), "MEMO_SENDER_HISTORY_CHANGED")?;
    checked(
        recipient.store.check_current(),
        "MEMO_RECIPIENT_HISTORY_CHANGED",
    )?;
    write_private(
        &job.output,
        &checked(
            serde_json::to_vec(
                &json!({"schema":"cec-native-privacy-memo-surfaces-result-v1","status":"PASS",
        "run_id":material.run_id,"tx_id_hex":hex::encode(material.tx),"scanned_files":paths.len(),"scanned_bytes":total,
        "surface_counts":classes,"nonzero_memo_positive":true,"ovk_positive":4,"unpublished_witness_positive":true,
        "private_values_exported":false,"amount_context":"SEPARATE_REQUIRED","native_gate_promotion":false}),
            ),
            "MEMO_SCAN_RESULT",
        )?,
    )?;
    println!("NATIVE_PRIVACY_MEMO_SURFACES_PASS");
    Ok(())
}
fn memo_redacted(entry: fn() -> Check) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {
        eprintln!("NATIVE_PRIVACY_MEMO_PANIC_REDACTED")
    }));
    let result = std::panic::catch_unwind(entry);
    std::panic::set_hook(previous);
    match result {
        Ok(Ok(())) => (),
        Ok(Err(code)) => panic!("NATIVE_PRIVACY_MEMO_{code}"),
        Err(_) => panic!("NATIVE_PRIVACY_MEMO_PANIC"),
    }
}
#[test]
#[ignore = "new native privacy integration only; fresh bound run, owner-only job, Rayon2, one test thread"]
fn native_privacy_memo_prepare_for_declared_run() {
    memo_redacted(memo_prepare);
}
#[test]
#[ignore = "new stopped privacy integration only; closed marker and exact public surface roster"]
fn native_stopped_memo_witness_surface_scan() {
    memo_redacted(memo_stopped_scan);
}
