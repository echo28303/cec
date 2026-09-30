//! Isolated successor test client: owned sender disappearance and backup rescan.
//! Uses ordinary wallet submission, encrypted backups and authenticated replay.
//! It never signs validator votes, resets history or exports private values.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_core::Id;
use cec_crypto::ProfileArtifacts;
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

type Check<T = ()> = Result<T, &'static str>;
fn checked<T, E>(v: Result<T, E>, code: &'static str) -> Check<T> {
    v.map_err(|_| code)
}
fn need(v: bool, code: &'static str) -> Check {
    if v { Ok(()) } else { Err(code) }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    action: String,
    config: PathBuf,
    private_directory: PathBuf,
    history_directory: Option<PathBuf>,
    height: Option<u64>,
    tx_id_hex: String,
    request: Option<PathBuf>,
    output: PathBuf,
    disconnect_timeout_seconds: Option<u64>,
}

fn owner() -> Check<u32> {
    Ok(checked(fs::metadata("/proc/self"), "OWNER")?.uid())
}
fn private_dir(path: &Path) -> Check {
    let m = checked(fs::symlink_metadata(path), "DIRECTORY_METADATA")?;
    need(
        path.is_absolute()
            && checked(path.canonicalize(), "DIRECTORY_CANONICAL")? == path
            && m.is_dir()
            && m.mode() & 0o077 == 0
            && m.uid() == owner()?,
        "PRIVATE_DIRECTORY",
    )
}
fn read(path: &Path, max: u64) -> Check<Vec<u8>> {
    let before = checked(fs::symlink_metadata(path), "INPUT_METADATA")?;
    need(
        path.is_absolute()
            && checked(path.canonicalize(), "INPUT_CANONICAL")? == path
            && before.is_file()
            && before.nlink() == 1
            && before.uid() == owner()?
            && before.mode() & 0o077 == 0
            && before.len() <= max,
        "PRIVATE_BOUNDED_INPUT",
    )?;
    let mut f = checked(
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(0o400000 | 0o4000)
            .open(path),
        "INPUT_OPEN",
    )?;
    let opened = checked(f.metadata(), "OPEN_METADATA")?;
    need(
        (before.dev(), before.ino(), before.len()) == (opened.dev(), opened.ino(), opened.len()),
        "INPUT_CHANGED",
    )?;
    let mut raw = Vec::new();
    checked((&mut f).take(max + 1).read_to_end(&mut raw), "INPUT_READ")?;
    let after = checked(f.metadata(), "AFTER_METADATA")?;
    need(
        raw.len() as u64 == before.len()
            && (
                opened.len(),
                opened.mtime(),
                opened.mtime_nsec(),
                opened.ctime(),
                opened.ctime_nsec(),
            ) == (
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "INPUT_CHANGED",
    )?;
    Ok(raw)
}
fn write_new(path: &Path, raw: &[u8]) -> Check {
    private_dir(path.parent().ok_or("OUTPUT_PARENT")?)?;
    let mut f = checked(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0o400000)
            .open(path),
        "OUTPUT_NEW",
    )?;
    checked(f.write_all(raw), "OUTPUT_WRITE")?;
    checked(f.sync_all(), "OUTPUT_SYNC")
}
fn id(v: &str) -> Check<Id> {
    checked(hex::decode(v), "ID_HEX")?
        .try_into()
        .map_err(|_| "ID_LENGTH")
}
fn field<'a>(v: &'a Value, k: &str) -> Check<&'a str> {
    v[k].as_str().ok_or("CONFIG_FIELD")
}
fn path(v: &Value, k: &str) -> Check<PathBuf> {
    Ok(PathBuf::from(field(v, k)?))
}
fn profile_read(path: &Path, max: u64) -> Check<Vec<u8>> {
    // Reviewed profile/lock inputs are public. The helper accepts only the
    // existing wallet config's absolute files and ApplicationGenesis checks
    // their native/profile/toolchain bindings before producing a replay token.
    let m = checked(fs::metadata(path), "PROFILE_METADATA")?;
    need(
        path.is_absolute() && m.is_file() && m.len() <= max,
        "PROFILE_BOUND",
    )?;
    checked(fs::read(path), "PROFILE_READ")
}
fn result(job: &Job, value: &Value) -> Check {
    let raw = checked(serde_json::to_vec(value), "RESULT_JSON")?;
    write_new(&job.output, &raw)?;
    println!("{}", value);
    checked(io::stdout().flush(), "RESULT_FLUSH")
}
fn run() -> Check {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    need(args.len() == 2 && args[0] == "--input", "COMMAND")?;
    let job: Job = checked(
        serde_json::from_slice(&read(&PathBuf::from(&args[1]), 65536)?),
        "JOB_JSON",
    )?;
    need(
        job.schema == "cec-a4-successor-wallet-recovery-job-v1",
        "JOB_SCHEMA",
    )?;
    private_dir(&job.private_directory)?;
    let local = checked(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local")
            .canonicalize(),
        "LOCAL_ROOT",
    )?;
    need(
        job.private_directory.starts_with(&local)
            && job.private_directory != local
            && job.output.parent() == Some(job.private_directory.as_path()),
        "PRIVATE_SCOPE",
    )?;
    let config_raw = read(&job.config, 65536)?;
    let config: Value = checked(serde_json::from_slice(&config_raw), "CONFIG_JSON")?;
    need(
        config["schema"] == "cec-wallet-cli-v1",
        "WALLET_CONFIG_SCHEMA",
    )?;
    if matches!(job.action.as_str(), "sender_wait" | "sender_send_wait") {
        let send = job.action == "sender_send_wait";
        need(
            job.history_directory.is_none()
                && job.height.is_none()
                && if send {
                    job.request.is_some() && job.tx_id_hex.is_empty()
                } else {
                    job.request.is_none() && id(&job.tx_id_hex).is_ok()
                },
            "SENDER_JOB_SHAPE",
        )?;
        let timeout = job.disconnect_timeout_seconds.ok_or("SENDER_TIMEOUT")?;
        need((1..=300).contains(&timeout), "SENDER_TIMEOUT_BOUND")?;
        let args = vec![
            if send { "send" } else { "retry" }.into(),
            "--config".into(),
            job.config.to_str().ok_or("CONFIG_PATH")?.into(),
            if send { "--request" } else { "--tx-id" }.into(),
            if send {
                job.request
                    .as_ref()
                    .ok_or("REQUEST")?
                    .to_str()
                    .ok_or("REQUEST_PATH")?
                    .into()
            } else {
                job.tx_id_hex.clone()
            },
        ];
        let outcome = checked(cec_wallet::cli::run(&args), "SENDER_PRODUCTION_COMMAND")?;
        let tx_id_hex = field(&outcome.value, "tx_id_hex")?;
        need(
            outcome.exit_code == 0
                && id(tx_id_hex).is_ok()
                && (send || tx_id_hex == job.tx_id_hex)
                && outcome.value["state"] == "PENDING_UNKNOWN"
                && outcome.value["admission_reported"] == true
                && outcome.value["retry_exact_bytes"] == true
                && outcome.value["code"].is_null(),
            "SENDER_ADMISSION",
        )?;
        result(
            &job,
            &json!({"schema":"cec-a4-successor-sender-admitted-v1","tx_id_hex":tx_id_hex,"state":"PENDING_UNKNOWN",
            "admission_reported":true,"retry_exact_bytes":true,"owned_sender_pid":std::process::id(),"awaiting_explicit_disconnect":true}),
        )?;
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut command = Vec::new();
            let answer = io::stdin()
                .lock()
                .take(1025)
                .read_until(b'\n', &mut command);
            let value = serde_json::from_slice::<Value>(&command).ok();
            let _ = send.send(
                answer.is_ok()
                    && command.len() <= 1024
                    && command.last() == Some(&b'\n')
                    && value
                        == Some(json!({
                "schema":"cec-a4-successor-disconnect-v1","command":"disconnect"})),
            );
        });
        need(
            checked(
                receive.recv_timeout(Duration::from_secs(timeout)),
                "SENDER_DISCONNECT_TIMEOUT",
            )?,
            "SENDER_DISCONNECT_COMMAND",
        )?;
        println!(
            "{{\"schema\":\"cec-a4-successor-sender-disconnected-v1\",\"tx_id_hex\":\"{}\",\"outcome\":\"NORMAL_EXIT\"}}",
            tx_id_hex
        );
        return Ok(());
    }
    need(
        job.action == "backup_rescan" && job.disconnect_timeout_seconds.is_none(),
        "ACTION",
    )?;
    let tx = id(&job.tx_id_hex)?;
    let height = job.height.ok_or("SIGNED_HEIGHT")?;
    need((1..=4096).contains(&height), "SIGNED_HEIGHT_BOUND")?;
    let history = job
        .history_directory
        .as_ref()
        .ok_or("SIGNED_HISTORY_DIRECTORY")?;
    private_dir(history)?;
    let request: Value = checked(
        serde_json::from_slice(&read(
            job.request.as_ref().ok_or("PAYMENT_REQUEST")?,
            65536,
        )?),
        "REQUEST_JSON",
    )?;
    need(
        request
            .as_object()
            .is_some_and(|m| m.len() == 2 && m.contains_key("address") && m.contains_key("amount")),
        "REQUEST_FIELDS",
    )?;
    let engine = path(&config, "engine_genesis_file")?;
    let observer = path(&config, "native_observer")?;
    let profile = profile_read(&path(&config, "crypto_profile")?, 1024 * 1024)?;
    let lock = profile_read(&path(&config, "crypto_lock")?, 1024 * 1024)?;
    let vk = profile_read(&path(&config, "verification_key")?, 1024 * 1024)?;
    let cargo = profile_read(&path(&config, "cargo_lock")?, 4 * 1024 * 1024)?;
    let genesis = checked(
        ApplicationGenesis::load(
            &observer,
            &engine,
            id(field(&config, "expected_engine_sha256")?)?,
            id(field(&config, "expected_config_hash")?)?,
            ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&lock),
                verification_key: Some(&vk),
                cargo_lock: Some(&cargo),
            },
        ),
        "TRUSTED_NATIVE_GENESIS",
    )?;
    let replay = checked(
        VerifiedReplay::replay(&genesis, &observer, &engine, history, height),
        "FULL_AUTHENTICATED_REPLAY",
    )?;
    let request = checked(
        PaymentRequest::from_address(
            field(&request, "address")?,
            &genesis.ledger().context().network,
            request["amount"].as_u64().ok_or("REQUEST_AMOUNT")?,
        ),
        "REQUEST_BINDING",
    )?;
    let wallet_path = path(&config, "wallet_dir")?;
    let keyring_path = path(&config, "keyring_dir")?;
    let mut original = checked(Wallet::open(&wallet_path, &keyring_path), "ORIGINAL_WALLET")?;
    let crypto = genesis.crypto();
    checked(original.scan(&crypto, &replay), "ORIGINAL_VERIFIED_SCAN")?;
    checked(
        original.receive_checkpointed(&tx, &request),
        "ORIGINAL_OWNED_PAYMENT",
    )?;
    let before = checked(original.balances(), "ORIGINAL_PRIVATE_BALANCES")?;
    let original_total =
        before.spendable + before.final_not_yet_spendable + before.pending + before.guarded;
    let archive = job.private_directory.join("secret-backup.age");
    checked(original.export_seed(&archive), "ENCRYPTED_SEED_BACKUP")?;
    let backup = read(&archive, 64 * 1024 * 1024)?;
    drop(original);
    let restored_path = job.private_directory.join("restored-wallet");
    let restored_keyring = job.private_directory.join("restored-keyring");
    let mut restored = checked(
        Wallet::restore_seed(&restored_path, &restored_keyring, &keyring_path, &archive),
        "FRESH_SEED_RESTORE",
    )?;
    checked(restored.scan(&crypto, &replay), "FRESH_FULL_RESCAN")?;
    checked(
        restored.receive_checkpointed(&tx, &request),
        "RESTORED_OWNED_PAYMENT",
    )?;
    let balances = checked(restored.balances(), "RESTORED_PRIVATE_BALANCES")?;
    need(
        original_total
            == balances.spendable
                + balances.final_not_yet_spendable
                + balances.pending
                + balances.guarded,
        "BACKUP_OWNED_VALUE_MISMATCH",
    )?;
    need(
        balances.spendable == 0
            && balances.pending == 0
            && balances.final_not_yet_spendable == 0
            && balances.guarded == original_total
            && restored.pending_ids().count() == 0,
        "SEED_RECOVERY_GUARD_REQUIRED",
    )?;
    result(
        &job,
        &json!({"schema":"cec-a4-successor-wallet-backup-rescan-v1","outcome":"PASS","tx_id_hex":job.tx_id_hex,
        "fresh_wallet_directory":true,"full_history_from_trusted_genesis":true,"verified_height":height,
        "checkpointed_payment_independently_owned":true,"owned_values_match":true,"seed_recovery_guard_preserved":true,
        "backup_sha256":hex::encode(Sha256::digest(&backup)),"backup_mode":"0600","backup_plaintext_exported":false,
        "scope":"actual encrypted secret backup; complete authenticated checkpoint replay; fresh production wallet scan"}),
    )
}
fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1)
    }
}
