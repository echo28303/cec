//! Public-artifact-only monetary audit of a signed history and retained receipts.
//!
//! Usage: monetary_audit RUN BLOCKS HEIGHT RECEIPT_LIST_JSON
//! The bounded list is {"schema":"cec-audit-receipt-list-v0","receipts":[...]},
//! with regular-file paths relative to RUN. It contains no keys or private notes.

use cec_abci::{
    audit::{MAX_RECEIPT_ARTIFACTS, MAX_RECEIPT_BYTES, audit_known_final_receipts},
    genesis::ApplicationGenesis,
    observer::VerifiedReplay,
};
use cec_crypto::ProfileArtifacts;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptList {
    schema: String,
    receipts: Vec<String>,
}

// The base descriptor, every directory component and the final opened object
// stay attached to the inspected tree even if a path is concurrently renamed.
// No-follow plus nonblocking open rejects symlinks and FIFOs before reading.
fn open_beneath(base: &File, path: &Path, directory: bool) -> Result<File> {
    let parts = path.components().collect::<Vec<_>>();
    if parts.is_empty() || parts.len() > 64 || path.as_os_str().len() > 4096 {
        return Err("AUDIT_PUBLIC_PATH_BOUND".into());
    }
    let mut parent = base.try_clone()?;
    for (index, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err("AUDIT_PUBLIC_PATH_COMPONENT".into());
        };
        let name = CString::new(name.as_bytes())?;
        let is_directory = directory || index + 1 < parts.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if is_directory { libc::O_DIRECTORY } else { 0 };
        // SAFETY: parent remains open and name is a valid NUL-terminated
        // component. No O_CREAT is used, so the variadic mode is unnecessary.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful openat returned a new, exclusively owned fd.
        let opened = unsafe { File::from_raw_fd(fd) };
        let metadata = opened.metadata()?;
        if (is_directory && !metadata.is_dir()) || (!is_directory && !metadata.is_file()) {
            return Err("AUDIT_PUBLIC_FILE_TYPE".into());
        }
        parent = opened;
    }
    Ok(parent)
}

fn open_public_path(path: &Path, directory: bool) -> Result<File> {
    let root = File::open("/")?;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if absolute == Path::new("/") && directory {
        return Ok(root);
    }
    open_beneath(&root, absolute.strip_prefix("/")?, directory)
}

fn bounded_read(file: File, maximum: usize) -> Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err("AUDIT_PUBLIC_FILE_BOUND".into());
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err("AUDIT_PUBLIC_FILE_BOUND".into());
    }
    Ok(bytes)
}

// Only public bootstrap files are read. The protocol genesis constructor still
// authenticates the pinned native helper, exact profile, engine genesis and
// configuration, then genuinely verifies every native issuance proof.
fn load_genesis(run: &Path, directory: &File) -> Result<ApplicationGenesis> {
    let metadata = directory.metadata()?;
    // SAFETY: geteuid reads only the calling process's effective uid.
    if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
        return Err("AUDIT_PRIVATE_RUN_REQUIRED".into());
    }
    let read = |name: &str, maximum| {
        bounded_read(open_beneath(directory, Path::new(name), false)?, maximum)
    };
    let sentinel_bytes = read("RUN-SENTINEL.json", 65536)?;
    let sentinel: serde_json::Value = serde_json::from_slice(&sentinel_bytes)?;
    let manifest: serde_json::Value = serde_json::from_slice(&read("manifest.json", 1024 * 1024)?)?;
    let generated: serde_json::Value =
        serde_json::from_slice(&read("generated-public.json", 1024 * 1024)?)?;
    let run_id = manifest["run_id"].as_str().ok_or("AUDIT_RUN_IDENTITY")?;
    if run_id.len() != 32
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || manifest["schema"] != "cec-lab-manifest-v0"
        || generated["schema"] != "cec-lab-generated-v0"
        || sentinel["schema"] != "cec-lab-run-v0"
        || sentinel["canonical_path"].as_str() != run.to_str()
        || manifest["canonical_path"].as_str() != run.to_str()
        || sentinel["run_id"] != manifest["run_id"]
        || manifest["sentinel_sha256"].as_str()
            != Some(hex::encode(Sha256::digest(&sentinel_bytes)).as_str())
        || generated["config_hash_hex"] != manifest["config_hash_hex"]
    {
        return Err("AUDIT_RUN_IDENTITY".into());
    }
    let id = |value: &serde_json::Value| -> Result<[u8; 32]> {
        hex::decode(value.as_str().ok_or("AUDIT_PUBLIC_ID")?)?
            .try_into()
            .map_err(|_| "AUDIT_PUBLIC_ID".into())
    };
    let profile = read("profile/crypto-profile.json", 1024 * 1024)?;
    let lock = read("profile/crypto-lock.json", 1024 * 1024)?;
    let key = read("profile/verification-key.bin", 64 * 1024 * 1024)?;
    let cargo = read("profile/Cargo.lock", 1024 * 1024)?;
    Ok(ApplicationGenesis::load(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        id(&manifest["engine_genesis_sha256"])?,
        id(&manifest["config_hash_hex"])?,
        ProfileArtifacts {
            profile: Some(&profile),
            lock: Some(&lock),
            verification_key: Some(&key),
            cargo_lock: Some(&cargo),
        },
    )?)
}

fn main_result() -> Result<serde_json::Value> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 4 {
        return Err("AUDIT_ARGUMENTS".into());
    }
    let run = Path::new(&args[0]).canonicalize()?;
    let run_directory = open_public_path(&run, true)?;
    let blocks = Path::new(&args[1]).canonicalize()?;
    let height = args[2].parse::<u64>()?;
    let list_bytes = bounded_read(open_public_path(Path::new(&args[3]), false)?, 1024 * 1024)?;
    let list: ReceiptList = serde_json::from_slice(&list_bytes)?;
    if list.schema != "cec-audit-receipt-list-v0" || list.receipts.len() > MAX_RECEIPT_ARTIFACTS {
        return Err("AUDIT_RECEIPT_LIST_BOUND".into());
    }
    let mut total = 0usize;
    let mut receipts = Vec::new();
    let mut artifact_hashes = Vec::new();
    for relative in &list.receipts {
        let relative = Path::new(relative);
        let bytes = bounded_read(
            open_beneath(&run_directory, relative, false)?,
            MAX_RECEIPT_BYTES.saturating_sub(total),
        )?;
        total = total
            .checked_add(bytes.len())
            .ok_or("AUDIT_RECEIPT_BOUND")?;
        artifact_hashes.push(hex::encode(Sha256::digest(&bytes)));
        receipts.push(bytes);
    }
    let genesis = load_genesis(&run, &run_directory)?;
    let replay = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        &blocks,
        height,
    )?;
    let audit = audit_known_final_receipts(&replay, &genesis.crypto(), &receipts)?;
    Ok(serde_json::json!({
        "schema":"cec-monetary-audit-invocation-v0",
        "receipt_list_sha256":hex::encode(Sha256::digest(&list_bytes)),
        "supplied_receipt_sha256":artifact_hashes,
        "receipt_bytes":total,
        "report":audit
    }))
}

fn main() {
    match main_result() {
        Ok(report) => println!("{report}"),
        Err(_) => {
            // Paths, malformed input bytes and private caller data never echo.
            eprintln!("CEC_MONETARY_AUDIT_REJECTED");
            std::process::exit(1);
        }
    }
}
