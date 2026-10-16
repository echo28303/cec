//! Private, local development check using the maintained wallet verification path.
//! Input: one owner-only JSON job. Output: fixed booleans, never note identities.
use cec_abci::{cli::ProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_wallet::{PaymentRequest, Wallet};
use serde_json::Value;
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

type Result<T> = std::result::Result<T, &'static str>;
fn read(path: &Path) -> Result<Value> {
    let meta = fs::symlink_metadata(path).map_err(|_| "PRIVATE_FILE")?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.len() > 1024 * 1024
    {
        return Err("PRIVATE_FILE");
    }
    serde_json::from_slice(&fs::read(path).map_err(|_| "PRIVATE_FILE")?).map_err(|_| "PRIVATE_JSON")
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or("PRIVATE_FIELD")
}
fn id(value: &str) -> Result<[u8; 32]> {
    cec_api::id(value).map_err(|_| "PRIVATE_ID")
}
fn check(path: &Path) -> Result<()> {
    let job = read(path)?;
    let run = Path::new(text(&job, "run_directory")?);
    let config = read(Path::new(text(&job, "config")?))?;
    let manifest = read(&run.join("manifest.json"))?;
    let profile = ProfileFiles::load(&run.join("profile")).map_err(|_| "PROFILE")?;
    let observer = run.join("bin/cec-engine-observer");
    let genesis_file = run.join("engine-genesis.json");
    let genesis = ApplicationGenesis::load(
        &observer,
        &genesis_file,
        id(text(&manifest, "engine_genesis_sha256")?)?,
        id(text(&manifest, "config_hash_hex")?)?,
        profile.artifacts(),
    )
    .map_err(|_| "GENESIS")?;
    let cache = Path::new(text(&config, "history_cache")?);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(cache.join("cache.lock"))
        .map_err(|_| "CACHE_LOCK")?;
    lock.try_lock().map_err(|_| "CACHE_LOCK")?;
    let height = job["height"]
        .as_u64()
        .filter(|h| (1..=4096).contains(h))
        .ok_or("HEIGHT")?;
    let replay = VerifiedReplay::replay(&genesis, &observer, &genesis_file, cache, height)
        .map_err(|_| "SIGNED_REPLAY")?;
    let request = read(Path::new(text(&job, "prior_request")?))?;
    let request = PaymentRequest::from_address(
        text(&request, "address")?,
        &replay.ledger().context().network,
        request["amount"].as_u64().ok_or("REQUEST")?,
    )
    .map_err(|_| "REQUEST")?;
    let prior = id(text(&job, "prior_tx")?)?;
    let outgoing = id(text(&job, "outgoing_tx")?)?;
    if !replay.ledger().applied().contains_key(&outgoing) {
        return Err("OUTGOING_NOT_CHECKPOINTED");
    }
    let mut wallet = Wallet::open(
        Path::new(text(&config, "wallet_dir")?),
        Path::new(text(&config, "keyring_dir")?),
    )
    .map_err(|_| "WALLET_OPEN")?;
    wallet
        .scan(&genesis.crypto(), &replay)
        .map_err(|_| "WALLET_SCAN")?;
    if !wallet
        .received_spent_by(&genesis.crypto(), &prior, &request, &outgoing)
        .map_err(|_| "DEPENDENT_LINK")?
    {
        return Err("DEPENDENT_INPUT_NOT_CONSUMED");
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let result = if args.len() == 2 {
        check(Path::new(&args[1]))
    } else {
        Err("ARGUMENTS")
    };
    match result {
        Ok(()) => {
            println!("{{\"dependent_input_consumed\":true,\"outgoing_checkpoint_verified\":true}}");
            std::process::ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{code}");
            std::process::ExitCode::FAILURE
        }
    }
}
