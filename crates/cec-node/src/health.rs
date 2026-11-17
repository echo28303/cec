//! Public runtime provenance, bounded backlog and filesystem capacity.
use cec_api::{Code, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path, sync::OnceLock};

pub(crate) fn executable_hash() -> Result<&'static str> {
    static EXECUTABLE_HASH: OnceLock<Result<String>> = OnceLock::new();
    EXECUTABLE_HASH
        .get_or_init(hash_running_executable)
        .as_deref()
        .map_err(|code| *code)
}

fn hash_running_executable() -> Result<String> {
    // /proc/self/exe retains the running inode if a separate build replaces the
    // path. The lab additionally freezes each executable before launch.
    let mut executable = File::open("/proc/self/exe").map_err(|_| Code::Unavailable)?;
    let length = executable.metadata().map_err(|_| Code::Unavailable)?.len();
    // Reference release builds retain native debug information and currently
    // exceed 256 MiB. Hash incrementally, with a 1 GiB file bound and 64 KiB RAM.
    if length > 1024 * 1024 * 1024 {
        return Err(Code::Unavailable);
    }
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut consumed = 0_u64;
    loop {
        let read = executable
            .read(&mut buffer)
            .map_err(|_| Code::Unavailable)?;
        if read == 0 {
            break;
        }
        consumed = consumed.checked_add(read as u64).ok_or(Code::Unavailable)?;
        if consumed > length {
            return Err(Code::Unavailable);
        }
        hash.update(&buffer[..read]);
    }
    if consumed != length {
        return Err(Code::Unavailable);
    }
    Ok(hex::encode(hash.finalize()))
}

pub fn provenance() -> Result<Value> {
    provenance_with_observer_lock(include_bytes!("../../../artifacts/abci-observer-lock.json"))
}

pub(crate) fn provenance_with_observer_lock(observer_lock: &[u8]) -> Result<Value> {
    Ok(json!({
        "node_binary_sha256": executable_hash()?,
        "cargo_lock_sha256": hex::encode(Sha256::digest(include_bytes!("../../../Cargo.lock"))),
        "monetary_format": "cec-nam-v1",
        "native_observer_lock_sha256": hex::encode(Sha256::digest(observer_lock)),
        "version": env!("CARGO_PKG_VERSION")
    }))
}

/// Aggregate local observations only. Unknown totals stay null, and a retained
/// receipt is final before checkpointing, not necessarily wallet-spendable.
pub fn payment_backlog(snapshot: cec_store::PaymentBacklogSnapshot) -> Value {
    json!({
        "schema": cec_store::PAYMENT_BACKLOG_SCHEMA,
        "scope": cec_store::PAYMENT_BACKLOG_SCOPE,
        "state": snapshot.state.code(),
        "observation": snapshot.observation,
        "pending_total": snapshot.pending_total,
        "final_total": snapshot.final_total,
        "retained_total": snapshot.retained_total,
        "scanned_keys": snapshot.scanned_keys,
        "unavailable_reason": snapshot.unavailable_reason.map(|reason| reason.code()),
    })
}

pub fn disk(path: &Path) -> Value {
    match rustix::fs::statvfs(path) {
        Ok(s) => json!({
            "available_bytes": s.f_bavail.checked_mul(s.f_frsize),
            "free_bytes": s.f_bfree.checked_mul(s.f_frsize),
            "total_bytes": s.f_blocks.checked_mul(s.f_frsize),
            "scope": "filesystem containing the CEC database; includes other workloads",
            "status": "AVAILABLE"
        }),
        Err(_) => {
            json!({"status":"UNAVAILABLE", "available_bytes":null, "free_bytes":null, "total_bytes":null})
        }
    }
}

pub fn reservation_space(path: &Path, minimum: u64) -> Result<()> {
    let s = rustix::fs::statvfs(path).map_err(|_| Code::StorageFailure)?;
    let available = s
        .f_bavail
        .checked_mul(s.f_frsize)
        .ok_or(Code::StorageFailure)?;
    if available < minimum {
        return Err(Code::Busy);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn current_reservation_disk_guard_refuses_without_filling_the_filesystem() {
    let path = std::env::temp_dir();
    let observed = rustix::fs::statvfs(&path).unwrap();
    let total = observed.f_blocks.checked_mul(observed.f_frsize).unwrap();
    assert!(observed.f_bavail > 0);
    assert_eq!(reservation_space(&path, 1), Ok(()));
    assert_eq!(
        reservation_space(&path, total.checked_add(1).unwrap()),
        Err(Code::Busy)
    );
}
