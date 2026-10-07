//! Derive a three-height genuine CEC schedule from the exact first receipt of
//! an existing fresh signed_schedule fixture. Public DATA only: the independent
//! native signer/observer and protected WalletV2 test must validate it afterward.
//! This opens no wallet/keyring, signs nothing and dispatches no payment.
use cec_abci::genesis::{EngineAppState, GenesisLimits};
use cec_crypto::{NativeCrypto, ProfileArtifacts};
use cec_ledger::{Ledger, NetworkDescriptor};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::ExitCode,
};
type Result<T> = std::result::Result<T, &'static str>;
const LINE_BYTES: u64 = 2 * 1024 * 1024;
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(code)
    }
}
fn canonical(path: &Path) -> Result<()> {
    require(
        path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            && path.canonicalize().map_err(|_| "SHORT_PATH_IO")? == path,
        "SHORT_CANONICAL_PATH",
    )
}
fn owner_directory(path: &Path) -> Result<()> {
    canonical(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| "SHORT_DIRECTORY_IO")?;
    require(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "SHORT_OWNER_DIRECTORY",
    )
}
fn open(path: &Path, limit: u64, private: bool) -> Result<File> {
    canonical(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "SHORT_FILE_IO")?;
    let metadata = file.metadata().map_err(|_| "SHORT_FILE_IO")?;
    require(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.len() <= limit
            && metadata.mode() & 0o022 == 0
            && (!private || metadata.mode() & 0o777 == 0o600),
        "SHORT_FILE_BOUND_OR_OWNER",
    )?;
    Ok(file)
}
fn read(path: &Path, limit: u64, private: bool) -> Result<Vec<u8>> {
    let mut file = open(path, limit, private)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "SHORT_FILE_IO")?;
    require(bytes.len() as u64 <= limit, "SHORT_FILE_BOUND")?;
    Ok(bytes)
}
fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
    owner_directory(path.parent().ok_or("SHORT_OUTPUT_PARENT")?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "SHORT_OUTPUT_EXISTS_OR_IO")?;
    file.write_all(raw).map_err(|_| "SHORT_OUTPUT_IO")?;
    file.sync_all().map_err(|_| "SHORT_OUTPUT_SYNC")?;
    File::open(path.parent().ok_or("SHORT_OUTPUT_PARENT")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "SHORT_OUTPUT_SYNC")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
impl Pin {
    fn check(&self, limit: u64, private: bool) -> Result<()> {
        require(
            self.sha256.len() == 64
                && self
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "SHORT_PIN_SHAPE",
        )?;
        let mut file = open(&self.path, limit, private)?;
        let original = file.metadata().map_err(|_| "SHORT_PIN_IO")?.len();
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut total = 0u64;
        loop {
            let length = file.read(&mut buffer).map_err(|_| "SHORT_PIN_IO")?;
            if length == 0 {
                break;
            }
            total = total.checked_add(length as u64).ok_or("SHORT_PIN_BOUND")?;
            require(total <= original, "SHORT_PIN_CHANGED")?;
            digest.update(&buffer[..length]);
        }
        require(
            total == original && hex::encode(digest.finalize()) == self.sha256,
            "SHORT_PIN_MISMATCH",
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    fixture_directory: PathBuf,
    app_state: Pin,
    schedule: Pin,
    crypto_profile: Pin,
    crypto_lock: Pin,
    verification_key: Pin,
    cargo_lock: Pin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleRow {
    schema: String,
    height: u64,
    header_app_hash_hex: String,
    post_app_hash_hex: String,
    entries_hex: Vec<String>,
}
fn first_receipt(plan: &Plan) -> Result<Vec<u8>> {
    let mut reader =
        BufReader::with_capacity(65536, open(&plan.schedule.path, 64 * 1024 * 1024, true)?);
    for height in 1..=4095u64 {
        let mut line = Vec::new();
        let mut limited = Read::take(&mut reader, LINE_BYTES + 1);
        limited
            .read_until(b'\n', &mut line)
            .map_err(|_| "SHORT_SCHEDULE_IO")?;
        require(
            !line.is_empty() && line.len() as u64 <= LINE_BYTES && line.last() == Some(&b'\n'),
            "SHORT_SCHEDULE_FRAME_BOUND",
        )?;
        let row: ScheduleRow = serde_json::from_slice(&line).map_err(|_| "SHORT_SCHEDULE_CODEC")?;
        require(
            row.schema == "cec-llwr-signed-schedule-row-v1"
                && row.height == height
                && row.header_app_hash_hex.len() == 64
                && row.post_app_hash_hex.len() == 64,
            "SHORT_SCHEDULE_ORDER",
        )?;
        if height < 4095 {
            require(row.entries_hex.is_empty(), "SHORT_EARLIER_MONETARY_EFFECT")?;
        } else {
            require(
                row.entries_hex.len() == 1 && row.entries_hex[0].len() <= 1024 * 1024,
                "SHORT_FIRST_GENUINE_ENTRY_BOUND",
            )?;
            let bytes = hex::decode(&row.entries_hex[0]).map_err(|_| "SHORT_FIRST_ENTRY_HEX")?;
            require(
                !bytes.is_empty() && bytes.len() <= 512 * 1024,
                "SHORT_FIRST_ENTRY_BOUND",
            )?;
            return Ok(bytes);
        }
    }
    Err("SHORT_FIRST_GENUINE_ENTRY_MISSING")
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    require(args.len() == 2 && args[0] == "--plan", "SHORT_ARGUMENTS")?;
    let path = PathBuf::from(&args[1]);
    let plan: Plan =
        serde_json::from_slice(&read(&path, 65536, true)?).map_err(|_| "SHORT_PLAN_CODEC")?;
    require(
        plan.schema == "cec-llwr-competing-schedule-plan-v1",
        "SHORT_PLAN_SCHEMA",
    )?;
    owner_directory(&plan.fixture_directory)?;
    require(
        plan.app_state.path == plan.fixture_directory.join("app-state.json")
            && plan.schedule.path == plan.fixture_directory.join("schedule.jsonl"),
        "SHORT_SOURCE_SCOPE",
    )?;
    plan.app_state.check(8 * 1024 * 1024, true)?;
    plan.schedule.check(64 * 1024 * 1024, true)?;
    plan.crypto_profile.check(1024 * 1024, false)?;
    plan.crypto_lock.check(1024 * 1024, false)?;
    plan.verification_key.check(1024 * 1024, false)?;
    plan.cargo_lock.check(4 * 1024 * 1024, false)?;
    let profile = read(&plan.crypto_profile.path, 1024 * 1024, false)?;
    let lock = read(&plan.crypto_lock.path, 1024 * 1024, false)?;
    let vk = read(&plan.verification_key.path, 1024 * 1024, false)?;
    let cargo = read(&plan.cargo_lock.path, 4 * 1024 * 1024, false)?;
    let crypto = NativeCrypto::checked_with_profile(
        ProfileArtifacts {
            profile: Some(&profile),
            lock: Some(&lock),
            verification_key: Some(&vk),
            cargo_lock: Some(&cargo),
        },
        &cec_crypto::reference_profile_id(),
    )
    .map_err(|_| "SHORT_GENUINE_PROFILE_CHECK")?;
    let wrapper = EngineAppState::decode(
        &read(&plan.app_state.path, 8 * 1024 * 1024, true)?,
        &profile,
        GenesisLimits {
            app_state_bytes: 8 * 1024 * 1024,
            descriptor_bytes: 1024 * 1024,
            metadata_bytes: 1024 * 1024,
            bundle_bytes: 4 * 1024 * 1024,
        },
    )
    .map_err(|_| "SHORT_APP_STATE_CODEC")?;
    let descriptor =
        NetworkDescriptor::parse(&wrapper.network_descriptor).map_err(|_| "SHORT_DESCRIPTOR")?;
    require(
        descriptor.profile_id() == cec_crypto::reference_profile_id(),
        "SHORT_PROFILE_BINDING",
    )?;
    let mut ledger = Ledger::initialize(
        &crypto,
        &wrapper.network_descriptor,
        &wrapper.genesis_metadata,
        &wrapper.genesis_bundles,
    )
    .map_err(|_| "SHORT_GENUINE_GENESIS_VERIFY")?;
    require(
        ledger.context().config == wrapper.config_hash
            && ledger.height() == 0
            && ledger.issued() == 100
            && ledger.burned() == 0,
        "SHORT_GENESIS_BINDING",
    )?;
    let initial = ledger.state_hash();
    let entry = first_receipt(&plan)?;
    let mut schedule = Vec::with_capacity(2 * 1024 * 1024);
    for height in 1..=3u64 {
        let previous = ledger.state_hash();
        let entries = if height == 1 {
            vec![entry.clone()]
        } else {
            Vec::new()
        };
        let prepared = ledger
            .prepare(&crypto, height, &entries)
            .map_err(|_| "SHORT_REAL_RECEIPT_OR_TRANSITION_REJECTED")?;
        require(
            prepared.payments().len() == usize::from(height == 1),
            "SHORT_ACTUAL_PAYMENT_COUNT",
        )?;
        ledger
            .activate(&prepared)
            .map_err(|_| "SHORT_REAL_ACTIVATION")?;
        serde_json::to_writer(&mut schedule,&json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(previous),"post_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>()})).map_err(|_|"SHORT_OUTPUT_CODEC")?;
        schedule.push(b'\n');
    }
    require(
        ledger.height() == 3
            && ledger.committed_payments().len() == 1
            && ledger.burned() == 1
            && ledger.issued() == 100
            && ledger.tree_size() == 4,
        "SHORT_GENUINE_FINAL_ACCOUNTING",
    )?;
    let schedule_sha = hex::encode(Sha256::digest(&schedule));
    write_new(
        &plan.fixture_directory.join("short-schedule.jsonl"),
        &schedule,
    )?;
    let result=serde_json::to_vec(&json!({"schema":"cec-llwr-competing-short-cec-result-v1","status":"DERIVED_GENUINE_CEC_NOT_NATIVE_SIGNED_OR_WALLET_QUALIFIED","heights":3,"monetary_heights":[1],"monetary_effects":1,"fees_atomic":"1","issued_atomic":"100","tree_size":4,"app_state_sha256":plan.app_state.sha256,"source_schedule_sha256":plan.schedule.sha256,"short_schedule_sha256":schedule_sha,"crypto_profile_sha256":plan.crypto_profile.sha256,"crypto_lock_sha256":plan.crypto_lock.sha256,"verification_key_sha256":plan.verification_key.sha256,"cargo_lock_sha256":plan.cargo_lock.sha256,"chain_id":ledger.chain_id(),"network_id_hex":hex::encode(ledger.context().network),"profile_id_hex":hex::encode(ledger.context().profile),"config_hash_hex":hex::encode(ledger.context().config),"genesis_hex":hex::encode(ledger.genesis_hash()),"genesis_app_hash_hex":hex::encode(initial),"terminal_post_app_hash_hex":hex::encode(ledger.state_hash()),"recipient_amount_per_payment":10,"source_receipt_height":4095,"actual_receipt_commit_height":1,"wallet_or_keyring_opened":false,"recipient_ownership":"requires independent genuine protected WalletV2 trial decryption and witness selection","native_signatures_or_native_chain_verification":false})).map_err(|_|"SHORT_OUTPUT_CODEC")?;
    write_new(
        &plan.fixture_directory.join("short-cec-result.json"),
        &result,
    )?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!("LLWR_GENUINE_COMPETING_SHORT_SCHEDULE_READY");
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}
