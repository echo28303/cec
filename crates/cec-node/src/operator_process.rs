//! Process identities and stopped evidence for the selected local node and guard.
use super::selection::{Selection, private_file};
use cec_api::{Code, Result};
use cec_core::Id;
use rustix::process::{
    Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal, test_kill_process_group,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::TcpStream,
    os::{
        fd::OwnedFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(200);
const EVENT_LIMIT: u64 = 8 * 1024 * 1024;
const JOURNAL_LIMIT: u64 = 8 * 1024 * 1024;
const PIDFD_REQUIRED: Code = Code::Unavailable;

pub(super) struct Actor {
    child: Child,
    pid: Pid,
    handle: Option<OwnedFd>,
    stdout: File,
}

impl Actor {
    pub fn node(selection: &Selection, generation: u64) -> Result<Self> {
        let mut command = node_command(selection);
        Self::spawn(&mut command, selection, &format!("s10-node-{generation}"))
    }

    pub fn guard(selection: &Selection, generation: u64) -> Result<Self> {
        let config = &selection.config;
        let mut command = Command::new(selection.root.join("bin/guard"));
        command
            .arg("start")
            .arg("--home")
            .arg(selection.slot.join("engine"))
            .arg("--guard-dir")
            .arg(&config.anchor_sync.guard_directory)
            .arg("--run-id")
            .arg(&config.anchor_sync.run_id)
            .arg("--cec-config-hash")
            .arg(&config.config_hash_hex)
            .arg("--genesis-sha256")
            .arg(&config.engine_genesis_sha256_hex)
            .arg("--a8-authorization-sha256")
            .arg(&selection.authorization_sha256)
            .arg("--a8-source-commit")
            .arg(&selection.source_commit);
        Self::spawn(&mut command, selection, &format!("s10-guard-{generation}"))
    }

    fn spawn(command: &mut Command, selection: &Selection, name: &str) -> Result<Self> {
        let stdout = new_private(&selection.slot.join(format!("{name}.stdout")))?;
        let stderr = selection.slot.join(format!("{name}.stderr"));
        let child = command
            .current_dir(&selection.slot)
            .env_clear()
            .env("GOMAXPROCS", "2")
            .env("RAYON_NUM_THREADS", "2")
            .env("CEC_S10_LOCAL_NODE_OWNER", "1")
            .stdin(Stdio::null())
            .stdout(stdout.try_clone().map_err(|_| Code::StorageFailure)?)
            .stderr(new_private(&stderr)?)
            .process_group(0)
            .spawn()
            .map_err(|_| Code::Unavailable)?;
        let pid = Pid::from_raw(child.id() as i32).ok_or(PIDFD_REQUIRED)?;
        // If acquisition fails after spawn, retain the Child and fence every
        // signal or positive lifecycle result for the original instance.
        let handle = pidfd_open(pid, PidfdFlags::empty()).ok();
        Ok(Self {
            child,
            pid,
            handle,
            stdout,
        })
    }

    pub fn alive(&mut self) -> bool {
        self.handle.is_some() && self.running() == Some(true)
    }

    pub fn running(&mut self) -> Option<bool> {
        self.child.try_wait().ok().map(|status| status.is_none())
    }

    pub fn signal(&mut self, signal: Signal) -> Result<()> {
        if !self.alive() {
            return Err(Code::RecoveryGuarded);
        }
        let handle = self.handle.as_ref().ok_or(Code::RecoveryGuarded)?;
        pidfd_send_signal(handle, signal).map_err(|_| Code::RecoveryGuarded)
    }

    pub fn wait_exit(&mut self, deadline: Instant) -> Result<()> {
        if self.wait_group_exit(deadline)?.success() {
            Ok(())
        } else {
            Err(Code::RecoveryGuarded)
        }
    }

    pub fn wait_group_exit(&mut self, deadline: Instant) -> Result<std::process::ExitStatus> {
        loop {
            if let Some(exit) = self.child.try_wait().map_err(|_| Code::RecoveryGuarded)? {
                if test_kill_process_group(self.pid) == Err(rustix::io::Errno::SRCH) {
                    return Ok(exit);
                }
            }
            if Instant::now() >= deadline {
                return Err(Code::RecoveryGuarded);
            }
            thread::sleep(POLL);
        }
    }

    pub fn event(&self, field: &str, event: &str) -> Result<Option<Value>> {
        use std::os::unix::fs::FileExt;
        let size = self
            .stdout
            .metadata()
            .map_err(|_| Code::StorageFailure)?
            .len();
        let length = usize::try_from(size)
            .ok()
            .filter(|_| size <= EVENT_LIMIT)
            .ok_or(Code::CapacityExhausted)?;
        let mut bytes = vec![0; length];
        self.stdout
            .read_exact_at(&mut bytes, 0)
            .map_err(|_| Code::StorageFailure)?;
        let mut rows = bytes
            .split_inclusive(|b| *b == b'\n')
            .filter(|row| row.last() == Some(&b'\n'))
            .filter_map(|row| serde_json::from_slice::<Value>(row).ok())
            .filter(|row| row[field] == event);
        let first = rows.next();
        if rows.next().is_some() {
            return Err(Code::RecoveryGuarded);
        }
        Ok(first)
    }

    pub fn wait_event(&mut self, field: &str, event: &str, deadline: Instant) -> Result<Value> {
        loop {
            if let Some(row) = self.event(field, event)? {
                return Ok(row);
            }
            if !self.alive() || Instant::now() >= deadline {
                return Err(Code::RecoveryGuarded);
            }
            thread::sleep(POLL);
        }
    }

    pub fn drain_started(&mut self, deadline: Instant) -> Result<Option<Value>> {
        loop {
            if self.event("event", "S10_STARTUP_DRAINED")?.is_some() {
                return Ok(None);
            }
            if let Some(row) = self.event("event", "FINANCIAL_DRAIN_BARRIER")? {
                return Ok(Some(row));
            }
            if !self.alive() || Instant::now() >= deadline {
                return Err(Code::RecoveryGuarded);
            }
            thread::sleep(POLL);
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }
}

fn node_command(selection: &Selection) -> Command {
    let mut command = Command::new(selection.root.join("bin/node"));
    command
        .arg("--config")
        .arg(selection.slot.join("node.json"));
    command
}

pub(super) fn native_preflight(selection: &Selection) -> Result<()> {
    pidfd_open(rustix::process::getpid(), PidfdFlags::empty()).map_err(|_| PIDFD_REQUIRED)?;
    let mut child = node_command(selection)
        .arg("--preflight")
        .current_dir(&selection.slot)
        .env_clear()
        .env("RAYON_NUM_THREADS", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Code::Unavailable)?;
    let deadline = Instant::now() + cec_abci::cli::PUBLIC_NATIVE_WAIT + Duration::from_secs(30);
    loop {
        if let Some(exit) = child.try_wait().map_err(|_| Code::Unavailable)? {
            selection.check()?;
            return if exit.success() {
                Ok(())
            } else {
                Err(Code::WrongProfile)
            };
        }
        if Instant::now() >= deadline {
            // This exact offline preflight has no writer or signing role.
            let _ = child.kill();
            let _ = child.wait();
            return Err(Code::Unavailable);
        }
        thread::sleep(POLL);
    }
}

fn new_private(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| Code::StorageFailure)
}

pub(super) fn unused(selection: &Selection) -> Result<()> {
    match fs::symlink_metadata(selection.slot.join("s10-operator.used")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(Code::RecoveryGuarded),
        Err(_) => Err(Code::StorageFailure),
    }
}

pub(super) fn mark_used(selection: &Selection) -> Result<()> {
    unused(selection)?;
    let marker = selection.slot.join("s10-operator.used");
    let mut file = new_private(&marker)?;
    file.write_all(hex::encode(selection.digest).as_bytes())
        .map_err(|_| Code::StorageFailure)?;
    file.sync_all().map_err(|_| Code::StorageFailure)?;
    File::open(&selection.slot)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Code::StorageFailure)
}

pub(super) fn verify_used(selection: &Selection) -> Result<()> {
    let marker = selection.slot.join("s10-operator.used");
    if private_file(&marker)?.nlink() != 1
        || crate::runtime::private(&marker, 64)? != hex::encode(selection.digest).as_bytes()
    {
        return Err(Code::RecoveryGuarded);
    }
    Ok(())
}

pub(super) fn wait_for_abci(
    node: &mut Actor,
    selection: &Selection,
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<()> {
    let mut published = false;
    loop {
        if cancelled() {
            return Err(Code::LocalAuthRequired);
        }
        if !node.alive() || Instant::now() >= deadline {
            return Err(Code::RecoveryGuarded);
        }
        if !published && let Some(bound) = node.event("event", "S10_ABCI_BOUND")? {
            if bound["abci_address"] != selection.config.abci_address.to_string()
                || bound["config_hash_hex"] != selection.config.config_hash_hex
            {
                return Err(Code::WrongNetwork);
            }
            published = true;
        }
        if published && TcpStream::connect_timeout(&selection.config.abci_address, POLL).is_ok() {
            return Ok(());
        }
        thread::sleep(POLL);
    }
}

pub(super) fn startup_published(node: &Actor, selection: &Selection) -> Result<bool> {
    let Some(ready) = node.event("status", "READY")? else {
        return Ok(false);
    };
    if ready["api_address"] != selection.config.api_address.to_string()
        || ready["config_hash_hex"] != selection.config.config_hash_hex
        || ready["mode"] != "cec"
        || ready["private_api_unix_enabled"].as_bool() != Some(false)
    {
        return Err(Code::WrongNetwork);
    }
    Ok(true)
}

pub(super) fn wait_ready_poll(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(Code::NotReady);
    }
    thread::sleep(POLL);
    Ok(())
}

pub(super) fn endpoints_closed(selection: &Selection) -> Result<()> {
    addresses_closed(&selection.endpoints)
}

pub(super) fn addresses_closed(endpoints: &[std::net::SocketAddr]) -> Result<()> {
    for endpoint in endpoints {
        match TcpStream::connect_timeout(endpoint, POLL) {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
            _ => return Err(Code::RecoveryGuarded),
        }
    }
    Ok(())
}

// Locks are held through stopped inspection and cache removal. The native
// owner locks use flock (also used by File::try_lock on this Linux target).
// RocksDB and the selected native GoLevelDB stores use POSIX record locks.
pub(super) fn native_locks(selection: &Selection, require_databases: bool) -> Result<Vec<File>> {
    let mut held = Vec::new();
    for path in [
        selection.slot.join("guard/owner.lock"),
        selection.slot.join("engine/config/priv_validator_key.json"),
    ] {
        held.push(lock(&path, false)?);
    }
    for name in ["blockstore.db", "state.db", "evidence.db", "tx_index.db"] {
        let path = selection.slot.join("engine/data").join(name).join("LOCK");
        if !require_databases && !path.exists() {
            continue;
        }
        held.push(lock(&path, true)?);
    }
    Ok(held)
}

pub(super) fn writer_locks(selection: &Selection) -> Result<Vec<File>> {
    Ok(vec![
        lock(&selection.config.identity.join("cec-continuity.bin"), false)?,
        lock(&selection.config.database.join("LOCK"), true)?,
    ])
}

fn lock(path: &Path, record_lock: bool) -> Result<File> {
    let m = private_file(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(record_lock)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    let file = opts.open(path).map_err(|_| Code::RecoveryGuarded)?;
    let opened = file.metadata().map_err(|_| Code::RecoveryGuarded)?;
    if m.dev() != opened.dev() || m.ino() != opened.ino() || m.nlink() != 1 {
        return Err(Code::RecoveryGuarded);
    }
    let operation = rustix::fs::FlockOperation::NonBlockingLockExclusive;
    if record_lock {
        rustix::fs::fcntl_lock(&file, operation)
    } else {
        rustix::fs::flock(&file, operation)
    }
    .map_err(|_| Code::RecoveryGuarded)?;
    Ok(file)
}

#[derive(PartialEq, Eq)]
struct FileCut {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileCut {
    fn read(path: &Path) -> Result<Self> {
        let m = private_file(path)?;
        if m.nlink() != 1 {
            return Err(Code::RecoveryGuarded);
        }
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            size: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }
}

/// An observation from the original owned guard, held across Stop and Resume.
pub(super) struct SigningAnchor {
    pub sequence: u64,
    pub tip: Id,
    pub hrs: (u64, u32, u8),
}

pub(super) struct NativeCut {
    pub private_height: u64,
    pub journal_sequence: u64,
    pub journal_sha256: Id,
    files: Vec<(PathBuf, FileCut)>,
}

impl NativeCut {
    pub fn read(selection: &Selection, anchor: Option<&SigningAnchor>) -> Result<Self> {
        let journal = selection.slot.join("guard/journal.bin");
        let file_pv = selection.slot.join("engine/data/priv_validator_state.json");
        let files = inventory([
            journal.clone(),
            file_pv.clone(),
            selection.slot.join("engine/config/priv_validator_key.json"),
            selection
                .slot
                .join("engine/config/cec-native-authority.json"),
        ])?;
        let raw = crate::runtime::private(&journal, JOURNAL_LIMIT)?;
        let state = serde_json::from_slice::<Value>(&crate::runtime::private(&file_pv, 1_048_576)?)
            .map_err(|_| Code::RecoveryGuarded)?;
        let (private_height, journal_sequence) = stopped_guard_cut(&raw, &state, anchor)?;
        let cut = Self {
            private_height,
            journal_sequence,
            journal_sha256: Sha256::digest(raw).into(),
            files,
        };
        cut.check()?;
        Ok(cut)
    }

    pub fn check(&self) -> Result<()> {
        check_inventory(&self.files)
    }
}

// B07 stopped evidence framing and FilePV join. The pinned guard owns full
// semantic/signature validation on reopen; this does not construct authority.
fn stopped_guard_cut(
    mut raw: &[u8],
    state: &Value,
    anchor: Option<&SigningAnchor>,
) -> Result<(u64, u64)> {
    let mut sequence = 0;
    let mut previous = [0_u8; 32];
    let mut last_commit = None;
    let mut pending = false;
    while !raw.is_empty() {
        let length = u32::from_be_bytes(
            raw.get(..4)
                .ok_or(Code::RecoveryGuarded)?
                .try_into()
                .map_err(|_| Code::RecoveryGuarded)?,
        ) as usize;
        let payload_end = 4 + length;
        if length == 0 || length > 1_048_576 || raw.len() < payload_end + 32 {
            return Err(Code::RecoveryGuarded);
        }
        let bytes = &raw[4..payload_end];
        let digest: Id = Sha256::digest(bytes).into();
        let row: Value = serde_json::from_slice(bytes).map_err(|_| Code::RecoveryGuarded)?;
        sequence += 1;
        if digest != raw[payload_end..payload_end + 32]
            || row["sequence"].as_u64() != Some(sequence)
            || row["previous"].as_str() != Some(hex::encode(previous).as_str())
        {
            return Err(Code::RecoveryGuarded);
        }
        if anchor.is_some_and(|anchor| sequence == anchor.sequence && digest != anchor.tip) {
            return Err(Code::RecoveryGuarded);
        }
        match row["kind"].as_str() {
            Some("PREPARE") if !pending => pending = true,
            Some("REJECT") if pending => pending = false,
            Some("COMMIT") if pending => {
                let value = row["data"]["native_state_hex"]
                    .as_str()
                    .ok_or(Code::RecoveryGuarded)?;
                let decoded = hex::decode(value).map_err(|_| Code::RecoveryGuarded)?;
                last_commit = Some(
                    serde_json::from_slice::<Value>(&decoded).map_err(|_| Code::RecoveryGuarded)?,
                );
                pending = false;
            }
            Some("PREPARE" | "REJECT" | "COMMIT") | None => return Err(Code::RecoveryGuarded),
            _ => {}
        }
        previous = digest;
        raw = &raw[payload_end + 32..];
    }
    if pending || last_commit.as_ref() != Some(state) {
        return Err(Code::RecoveryGuarded);
    }
    let height = state["height"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or(Code::RecoveryGuarded)?;
    if let Some(anchor) = anchor {
        let round = state["round"].as_u64().ok_or(Code::RecoveryGuarded)?;
        let step = state["step"].as_u64().ok_or(Code::RecoveryGuarded)?;
        let (floor, prior_round, prior_step) = anchor.hrs;
        if sequence < anchor.sequence
            || (height, round, step) < (floor, prior_round.into(), prior_step.into())
        {
            return Err(Code::RecoveryGuarded);
        }
    }
    Ok((height, sequence))
}

pub(super) struct WriterCut(Vec<(PathBuf, FileCut)>);
impl WriterCut {
    pub fn read(selection: &Selection) -> Result<Self> {
        let directory = &selection.config.identity;
        let mut paths = vec![directory.join("cec-continuity.bin")];
        for entry in fs::read_dir(directory).map_err(|_| Code::RecoveryGuarded)? {
            let entry = entry.map_err(|_| Code::RecoveryGuarded)?;
            if entry.file_name().to_str().is_some_and(|name| {
                name.starts_with("cec-continuity-segment-") && name.ends_with(".bin")
            }) {
                paths.push(entry.path());
                if paths.len() > 64 {
                    return Err(Code::CapacityExhausted);
                }
            }
        }
        Ok(Self(inventory(paths)?))
    }

    pub fn check(&self) -> Result<()> {
        check_inventory(&self.0)
    }
}

fn inventory(paths: impl IntoIterator<Item = PathBuf>) -> Result<Vec<(PathBuf, FileCut)>> {
    paths
        .into_iter()
        .map(|path| Ok((path.clone(), FileCut::read(&path)?)))
        .collect()
}

fn check_inventory(files: &[(PathBuf, FileCut)]) -> Result<()> {
    for (path, expected) in files {
        if FileCut::read(path)? != *expected {
            return Err(Code::RecoveryGuarded);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn append(raw: &mut Vec<u8>, previous: Id, sequence: u64, kind: &str, data: Value) -> Id {
        let body = serde_json::to_vec(&json!({
            "sequence":sequence,"previous":hex::encode(previous),"kind":kind,"data":data,
        }))
        .unwrap();
        let hash: Id = Sha256::digest(&body).into();
        raw.extend_from_slice(&(body.len() as u32).to_be_bytes());
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&hash);
        hash
    }

    #[test]
    fn stopped_history_extends_authenticated_live_anchor() {
        let state = json!({"height":"7","round":1,"step":3});
        let mut raw = Vec::new();
        let prepared = append(&mut raw, [0; 32], 1, "PREPARE", json!({}));
        let tip = append(
            &mut raw,
            prepared,
            2,
            "COMMIT",
            json!({"native_state_hex": hex::encode(serde_json::to_vec(&state).unwrap())}),
        );
        let anchor = SigningAnchor {
            sequence: 2,
            tip,
            hrs: (7, 1, 3),
        };
        assert_eq!(stopped_guard_cut(&raw, &state, Some(&anchor)), Ok((7, 2)));
        let fork = SigningAnchor {
            tip: [9; 32],
            ..anchor
        };
        assert_eq!(
            stopped_guard_cut(&raw, &state, Some(&fork)),
            Err(Code::RecoveryGuarded)
        );
        let rewind = SigningAnchor {
            hrs: (7, 2, 1),
            ..anchor
        };
        assert_eq!(
            stopped_guard_cut(&raw, &state, Some(&rewind)),
            Err(Code::RecoveryGuarded)
        );
    }

    #[test]
    fn native_barrier_requires_complete_joined_private_file_pv() {
        let state = json!({"height":"7","round":0,"step":3});
        let mut raw = Vec::new();
        let prepared = append(&mut raw, [0; 32], 1, "PREPARE", json!({}));
        assert_eq!(
            stopped_guard_cut(&raw, &state, None),
            Err(Code::RecoveryGuarded)
        );
        append(
            &mut raw,
            prepared,
            2,
            "COMMIT",
            json!({
                "native_state_hex":hex::encode(serde_json::to_vec(&state).unwrap()),
            }),
        );
        assert_eq!(stopped_guard_cut(&raw, &state, None), Ok((7, 2)));
        assert!(stopped_guard_cut(&raw, &json!({"height":"8"}), None).is_err());
        assert!(stopped_guard_cut(&raw[..raw.len() - 1], &state, None).is_err());
        raw[6] ^= 1;
        assert!(stopped_guard_cut(&raw, &state, None).is_err());
    }
}
