//! Bounded portable local-actor recovery. Standard vault encryption only.
//! The outer archive is useless without its separately retained recovery keyring.
//! No node database, counterparty key, executable, or new payment is exported.
use super::{ActorConfig, ActorState, Operation, PublicActor, Result, check, digest, policy};
use cec_swap_core::{Hash, engine::SwapEngine, store::EncryptedJournal, terms::Role};
use cec_wallet::{
    Wallet,
    runtime_daemon::{RuntimeArchiveSnapshot, RuntimeEnvironment},
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const SCHEMA: &str = "cec-local-pair-recovery-bundle-v1";
// Hex encoding keeps JSON expansion predictable under the existing 16MiB vault cap.
const MAX_BINARY: usize = 6 * 1024 * 1024;
const MAX_FILES: usize = 1024;
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_OBSERVER: u64 = 512 * 1024 * 1024;
// Measured native ancestry archives exceed the hex-encoded outer vault cap.
// Keep their existing encrypted objects in one manifest-authenticated sidecar.
const MAX_NATIVE_ARCHIVE: u64 = 32 * 1024 * 1024;
const NATIVE_SIDECAR: &str = "native.age";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    directory: PathBuf,
    recovery_keyring: PathBuf,
    #[serde(default)]
    operation_files: Vec<PathBuf>,
    #[serde(default)]
    native_observer: Option<PathBuf>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableFile {
    name: String,
    sha256: Hash,
    hex: String,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeHistory {
    height: u64,
    private_generation: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeSidecar {
    name: String,
    bytes: u64,
    sha256: Hash,
}
fn native_source(path: &Path) -> Result<File> {
    no_symlinks(path)?;
    let before = fs::symlink_metadata(path)?;
    check(
        before.is_file()
            && before.uid() == fs::metadata("/proc/self")?.uid()
            && before.mode() & 0o777 == 0o600,
        "SWAP_BUNDLE_PERMISSIONS",
    )?;
    check(
        before.len() > 0 && before.len() <= MAX_NATIVE_ARCHIVE,
        "SWAP_BUNDLE_SIZE",
    )?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)?;
    let after = file.metadata()?;
    check(
        before.dev() == after.dev() && before.ino() == after.ino() && before.len() == after.len(),
        "SWAP_BUNDLE_FILE_CHANGED",
    )?;
    Ok(file)
}
impl NativeSidecar {
    fn capture(path: &Path) -> Result<Self> {
        let mut file = native_source(path)?;
        let expected = file.metadata()?.len();
        let mut sha = Sha256::new();
        let mut length = 0u64;
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            length = length.checked_add(n as u64).ok_or("SWAP_BUNDLE_SIZE")?;
            check(length <= MAX_NATIVE_ARCHIVE, "SWAP_BUNDLE_SIZE")?;
            sha.update(&chunk[..n]);
        }
        check(
            length == expected && file.metadata()?.len() == expected,
            "SWAP_BUNDLE_FILE_CHANGED",
        )?;
        Ok(Self {
            name: NATIVE_SIDECAR.into(),
            bytes: length,
            sha256: sha.finalize().into(),
        })
    }
    fn validate(&self) -> Result<()> {
        check(
            self.name == NATIVE_SIDECAR && self.bytes > 0 && self.bytes <= MAX_NATIVE_ARCHIVE,
            "SWAP_BUNDLE_NATIVE_SIDECAR",
        )
    }
    fn check_file(&self, directory: &Path) -> Result<()> {
        self.validate()?;
        let actual = Self::capture(&directory.join(NATIVE_SIDECAR))?;
        check(
            actual.bytes == self.bytes && actual.sha256 == self.sha256,
            "SWAP_BUNDLE_MEMBER_HASH",
        )
    }
    fn copy_fresh(&self, directory: &Path, destination: &Path) -> Result<()> {
        self.check_file(directory)?;
        no_symlinks(destination)?;
        let mut input = native_source(&directory.join(NATIVE_SIDECAR))?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0x20000)
            .open(destination)?;
        let mut sha = Sha256::new();
        let mut length = 0u64;
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = input.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            length = length.checked_add(n as u64).ok_or("SWAP_BUNDLE_SIZE")?;
            check(
                length <= self.bytes && length <= MAX_NATIVE_ARCHIVE,
                "SWAP_BUNDLE_SIZE",
            )?;
            output.write_all(&chunk[..n])?;
            sha.update(&chunk[..n]);
        }
        check(
            length == self.bytes && <Hash>::from(sha.finalize()) == self.sha256,
            "SWAP_BUNDLE_MEMBER_HASH",
        )?;
        output.sync_all()?;
        File::open(destination.parent().ok_or("SWAP_BUNDLE_PARENT")?)?.sync_all()?;
        self.check_file(directory)?;
        Ok(())
    }
}
// Match the maintained CacheLock protocol. Keep this lease through capture,
// source-byte rechecks and final native selected/current-head checks.
struct HistoryCapture {
    lock: File,
    source: PathBuf,
}
impl HistoryCapture {
    fn open(source: &Path) -> Result<Self> {
        private_entries(source)?;
        let path = source.join("cache.lock");
        no_symlinks(&path)?;
        let before = fs::symlink_metadata(&path)?;
        check(
            before.is_file()
                && before.mode() & 0o777 == 0o600
                && before.uid() == fs::metadata("/proc/self")?.uid()
                && before.len() == 0,
            "SWAP_BUNDLE_HISTORY_LOCK",
        )?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(0x20000 | 0x800)
            .open(path)?;
        let after = lock.metadata()?;
        check(
            before.dev() == after.dev() && before.ino() == after.ino(),
            "SWAP_BUNDLE_FILE_CHANGED",
        )?;
        lock.try_lock().map_err(|_| "SWAP_BUNDLE_HISTORY_BUSY")?;
        Ok(Self {
            lock,
            source: source.to_path_buf(),
        })
    }
}
impl Drop for HistoryCapture {
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NativeFormat {
    #[default]
    Legacy,
    Joint,
}
impl NativeFormat {
    fn for_actor(c: &ActorConfig) -> Self {
        if c.actor_socket.is_some() {
            Self::Joint
        } else {
            Self::Legacy
        }
    }
    fn validate_head(self, head: &[u8]) -> Result<()> {
        let prefix = match self {
            Self::Legacy => b"CEC-WALLET-HEAD-v1\n".as_slice(),
            Self::Joint => b"CEC-WALLET-JOINT-HEAD-v2\n".as_slice(),
        };
        check(head.starts_with(prefix), "SWAP_BUNDLE_NATIVE_FORMAT")
    }
}
enum NativeCapture {
    Legacy(Wallet),
    Joint(RuntimeArchiveSnapshot),
}
impl NativeCapture {
    fn check(&mut self, directory: &Path, keys: &Path, bundle: &Bundle) -> Result<()> {
        match self {
            Self::Legacy(wallet) => {
                let checked = directory.join("native-check.age");
                wallet.export_journal(&checked)?;
                check(
                    private_read(&checked, MAX_BINARY, true)? == bundle.get("native/wallet.age")?,
                    "SWAP_BUNDLE_NATIVE_CHANGED",
                )?;
            }
            Self::Joint(snapshot) => {
                snapshot.check_current()?;
                check(
                    private_read(&keys.join("current-head"), 4096, true)?
                        == bundle.get("native/keyring/current-head")?,
                    "SWAP_BUNDLE_NATIVE_CHANGED",
                )?;
            }
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    role: Role,
    pair: String,
    agreement: Hash,
    observer_sha256: Hash,
    // Absent only in existing legacy archives. Never infer Joint authority from
    // an actor socket or reinterpret a legacy archive as a rooted store.
    #[serde(default)]
    native_format: NativeFormat,
    // Missing only in retained legacy bundles. Joint requires the exact original
    // raw public prefix, never a later semantically equivalent quorum response.
    #[serde(default)]
    native_history: Option<NativeHistory>,
    #[serde(default)]
    native_sidecar: Option<NativeSidecar>,
    files: Vec<PortableFile>,
}

// These OS constants match this repository's Linux/Unix file contract. Check
// descriptor identity too, before reading, rather than following a raced link.
fn private_read(path: &Path, limit: usize, private: bool) -> Result<Vec<u8>> {
    no_symlinks(path)?;
    let before = fs::symlink_metadata(path)?;
    check(before.is_file(), "SWAP_BUNDLE_REGULAR_FILE")?;
    if private {
        check(
            before.mode() & 0o077 == 0 && before.uid() == fs::metadata("/proc/self")?.uid(),
            "SWAP_BUNDLE_PERMISSIONS",
        )?;
    }
    check(before.len() <= limit as u64, "SWAP_BUNDLE_SIZE")?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)?;
    let after = f.metadata()?;
    check(
        after.is_file() && before.dev() == after.dev() && before.ino() == after.ino(),
        "SWAP_BUNDLE_FILE_CHANGED",
    )?;
    let mut b = Vec::new();
    f.take((limit + 1) as u64).read_to_end(&mut b)?;
    check(b.len() <= limit, "SWAP_BUNDLE_SIZE")?;
    Ok(b)
}
fn no_symlinks(path: &Path) -> Result<()> {
    check(path.is_absolute(), "SWAP_BUNDLE_ABSOLUTE_PATH")?;
    let mut at = PathBuf::new();
    for part in path.components() {
        check(
            matches!(part, Component::RootDir | Component::Normal(_)),
            "SWAP_BUNDLE_PATH",
        )?;
        at.push(part);
        match fs::symlink_metadata(&at) {
            Ok(m) => check(!m.file_type().is_symlink(), "SWAP_BUNDLE_SYMLINK")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn new_dir(path: &Path) -> Result<()> {
    no_symlinks(path)?;
    DirBuilder::new().mode(0o700).create(path)?;
    File::open(path.parent().ok_or("SWAP_BUNDLE_PARENT")?)?.sync_all()?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    write_new_mode(path, bytes, 0o600)
}
fn write_new_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    no_symlinks(path)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(0x20000)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    File::open(path.parent().ok_or("SWAP_BUNDLE_PARENT")?)?.sync_all()?;
    Ok(())
}
fn request(path: &Path) -> Result<Request> {
    let r: Request = serde_json::from_slice(&private_read(path, MAX_CONFIG, true)?)?;
    no_symlinks(&r.directory)?;
    no_symlinks(&r.recovery_keyring)?;
    check(
        !r.directory.starts_with(&r.recovery_keyring)
            && !r.recovery_keyring.starts_with(&r.directory),
        "SWAP_BUNDLE_KEY_SEPARATION",
    )?;
    check(r.operation_files.len() <= 128, "SWAP_BUNDLE_OPERATIONS")?;
    Ok(r)
}
fn journal_name(name: &str) -> bool {
    name.strip_suffix(".age").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}
fn hash_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn retained_head_hash(name: &str) -> Option<&str> {
    name.strip_prefix("retained-head-").filter(|h| hash_name(h))
}
fn migration_stage_hash(name: &str) -> Option<&str> {
    name.strip_prefix("llwr-migration-stage-")
        .and_then(|n| n.strip_suffix(".json"))
        .filter(|h| hash_name(h))
}
fn retained_head_alias(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".retained-head-") else {
        return false;
    };
    let parts: Vec<_> = rest.split('-').collect();
    parts.len() == 3
        && parts[0]
            .parse::<u32>()
            .is_ok_and(|n| n.to_string() == parts[0])
        && parts[1]
            .parse::<u128>()
            .is_ok_and(|n| n.to_string() == parts[1])
        && parts[2]
            .parse::<u64>()
            .is_ok_and(|n| n.to_string() == parts[2])
}
fn joint_history_member(name: &str) -> bool {
    retained_head_hash(name).is_some()
        || retained_head_alias(name)
        || migration_stage_hash(name).is_some()
}
fn public_history_name(name: &str) -> Option<(bool, u64)> {
    let (block, suffix) = if let Some(s) = name.strip_prefix("block-") {
        (true, s)
    } else {
        (false, name.strip_prefix("commit-")?)
    };
    let number = suffix.strip_suffix(".json")?;
    let height = number.parse::<u64>().ok()?;
    (height > 0 && height.to_string() == number).then_some((block, height))
}
fn check_public_history_bytes(name: &str, bytes: &[u8]) -> Result<()> {
    let (block, height) = public_history_name(name).ok_or("SWAP_BUNDLE_HISTORY_MEMBER")?;
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "SWAP_BUNDLE_HISTORY_JSON")?;
    let actual = if block {
        &v["result"]["block"]["header"]["height"]
    } else {
        &v["result"]["signed_header"]["header"]["height"]
    };
    check(
        actual.as_str() == Some(height.to_string().as_str()),
        "SWAP_BUNDLE_HISTORY_HEIGHT",
    )
}
fn check_joint_history_bytes(name: &str, bytes: &[u8]) -> Result<()> {
    check(!bytes.is_empty() && bytes.len() <= 4096, "SWAP_BUNDLE_SIZE")?;
    if let Some(expected) = retained_head_hash(name) {
        check(
            hex::encode(digest(bytes)) == expected,
            "SWAP_BUNDLE_MEMBER_HASH",
        )?;
    }
    Ok(())
}
fn allowed(name: &str) -> bool {
    if let Some((prefix, leaf)) = name.rsplit_once('/') {
        match prefix {
            "actor/private" | "adapter/private" => return journal_name(leaf),
            "actor/keyring" | "adapter/keyring" | "engine/keyring" | "native/keyring" => {
                return matches!(leaf, "identity.txt" | "current-head" | "writer.lock")
                    || prefix == "native/keyring"
                        && (leaf == "llwr-wallet-id" || joint_history_member(leaf));
            }
            "native/keyring/export-jobs-v1/records" | "native/keyring/export-jobs-v1/active" => {
                return hash_name(leaf);
            }
            "native/history" => return public_history_name(leaf).is_some(),
            "metadata/operations" => {
                return leaf.strip_suffix(".json").is_some_and(|n| {
                    !n.is_empty() && n.len() <= 3 && n.bytes().all(|c| c.is_ascii_digit())
                });
            }
            _ => (),
        }
    }
    matches!(
        name,
        "actor/public.json"
            | "native/wallet.age"
            | "engine/archive.age"
            | "metadata/actor-config.json"
            | "metadata/wallet-config.json"
            | "metadata/peers.json"
            | "metadata/lock.bin"
            | "metadata/engine-genesis.json"
            | "metadata/crypto-profile.json"
            | "metadata/crypto-lock.json"
            | "metadata/verification-key.bin"
            | "metadata/cargo-lock"
    )
}
fn private_entries(source: &Path) -> Result<Vec<fs::DirEntry>> {
    no_symlinks(source)?;
    let m = fs::symlink_metadata(source)?;
    check(
        m.is_dir() && m.mode() & 0o077 == 0 && m.uid() == fs::metadata("/proc/self")?.uid(),
        "SWAP_BUNDLE_PERMISSIONS",
    )?;
    let mut entries: Vec<_> = fs::read_dir(source)?
        .take(MAX_FILES + 1)
        .collect::<std::io::Result<_>>()?;
    check(entries.len() <= MAX_FILES, "SWAP_BUNDLE_FILES")?;
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}
impl Bundle {
    fn capture_history(&mut self, capture: &HistoryCapture) -> Result<()> {
        let h = self.native_history.ok_or("SWAP_BUNDLE_HISTORY_REQUIRED")?;
        check(h.height <= (MAX_FILES / 2) as u64, "SWAP_BUNDLE_FILES")?;
        check(
            h.height as usize * 2 <= MAX_FILES - self.files.len(),
            "SWAP_BUNDLE_FILES",
        )?;
        for height in 1..=h.height {
            for kind in ["block", "commit"] {
                let name = format!("{kind}-{height}.json");
                let path = capture.source.join(&name);
                check(
                    fs::symlink_metadata(&path)?.mode() & 0o777 == 0o600,
                    "SWAP_BUNDLE_PERMISSIONS",
                )?;
                let bytes = private_read(&path, MAX_BINARY, true)?;
                check_public_history_bytes(&name, &bytes)?;
                self.push(format!("native/history/{name}"), bytes)?;
            }
        }
        Ok(())
    }
    fn check_history_source(&self, capture: &HistoryCapture) -> Result<()> {
        for f in &self.files {
            if let Some(name) = f.name.strip_prefix("native/history/") {
                let path = capture.source.join(name);
                check(
                    fs::symlink_metadata(&path)?.mode() & 0o777 == 0o600,
                    "SWAP_BUNDLE_PERMISSIONS",
                )?;
                check(
                    private_read(&path, MAX_BINARY, true)? == self.get(&f.name)?,
                    "SWAP_BUNDLE_HISTORY_CHANGED",
                )?;
            }
        }
        Ok(())
    }
    fn validate_history(&self) -> Result<()> {
        let rows: Vec<_> = self
            .files
            .iter()
            .filter_map(|f| f.name.strip_prefix("native/history/").map(|name| (name, f)))
            .collect();
        if self.native_format == NativeFormat::Legacy {
            return check(
                self.native_history.is_none() && rows.is_empty(),
                "SWAP_BUNDLE_HISTORY_FORMAT",
            );
        }
        let h = self.native_history.ok_or("SWAP_BUNDLE_HISTORY_REQUIRED")?;
        check(
            h.height <= (MAX_FILES / 2) as u64 && rows.len() == h.height as usize * 2,
            "SWAP_BUNDLE_HISTORY_INCOMPLETE",
        )?;
        for (name, f) in rows {
            let (_, height) = public_history_name(name).ok_or("SWAP_BUNDLE_HISTORY_MEMBER")?;
            check(height <= h.height, "SWAP_BUNDLE_HISTORY_HEIGHT")?;
            check_public_history_bytes(name, &self.get(&f.name)?)?;
        }
        for height in 1..=h.height {
            self.get(&format!("native/history/block-{height}.json"))?;
            self.get(&format!("native/history/commit-{height}.json"))?;
        }
        Ok(())
    }
    fn history_report(&self) -> Result<Value> {
        let Some(h) = self.native_history else {
            return Ok(Value::Null);
        };
        let files = self
            .files
            .iter()
            .filter_map(|f| {
                f.name.strip_prefix("native/history/")
            .map(|name| json!({"name":name,"bytes":f.hex.len()/2,"sha256":hex::encode(f.sha256)}))
            })
            .collect::<Vec<_>>();
        Ok(
            json!({"height":h.height,"private_generation":h.private_generation,"files":files,
            "source":"ORIGINAL_PROTECTED_PUBLIC_PREFIX"}),
        )
    }
    fn check_history_generation(&self) -> Result<()> {
        if let Some(h) = self.native_history {
            let head = self.get("native/keyring/current-head")?;
            let bytes = head
                .strip_prefix(b"CEC-WALLET-JOINT-HEAD-v2\n")
                .ok_or("SWAP_BUNDLE_NATIVE_FORMAT")?;
            let value: Value =
                serde_json::from_slice(bytes).map_err(|_| "SWAP_BUNDLE_HISTORY_BINDING")?;
            check(
                value["generation"].as_u64() == Some(h.private_generation),
                "SWAP_BUNDLE_HISTORY_BINDING",
            )?;
        }
        Ok(())
    }
    fn push(&mut self, name: String, b: Vec<u8>) -> Result<()> {
        check(allowed(&name), "SWAP_BUNDLE_MEMBER")?;
        check(
            !self.files.iter().any(|f| f.name == name),
            "SWAP_BUNDLE_DUPLICATE",
        )?;
        check(self.files.len() < MAX_FILES, "SWAP_BUNDLE_FILES")?;
        let total: usize = self.files.iter().map(|f| f.hex.len() / 2).sum();
        check(
            b.len() <= MAX_BINARY.saturating_sub(total),
            "SWAP_BUNDLE_SIZE",
        )?;
        self.files.push(PortableFile {
            name,
            sha256: digest(&b),
            hex: hex::encode(b),
        });
        Ok(())
    }
    fn add_file(&mut self, name: &str, source: &Path, private: bool) -> Result<()> {
        self.push(name.into(), private_read(source, MAX_BINARY, private)?)
    }
    fn add_directory(&mut self, prefix: &str, source: &Path) -> Result<()> {
        for entry in private_entries(source)? {
            let leaf = entry
                .file_name()
                .into_string()
                .map_err(|_| "SWAP_BUNDLE_MEMBER")?;
            self.add_file(&format!("{prefix}/{leaf}"), &entry.path(), true)?;
        }
        Ok(())
    }
    // Joint export jobs have private durable append records outside the object
    // archive. Retain this one exact reviewed layout, including inactive records;
    // unfamiliar directories or incomplete job stores are never skipped.
    fn add_native_keyring(&mut self, source: &Path) -> Result<()> {
        for entry in private_entries(source)? {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "SWAP_BUNDLE_MEMBER")?;
            if name == "export-jobs-v1" {
                check(
                    self.native_format == NativeFormat::Joint,
                    "SWAP_BUNDLE_MEMBER",
                )?;
                let children = private_entries(&entry.path())?;
                check(
                    children.len() == 2
                        && children
                            .iter()
                            .all(|e| matches!(e.file_name().to_str(), Some("records" | "active"))),
                    "SWAP_BUNDLE_INCOMPLETE",
                )?;
                for child in children {
                    let leaf = child
                        .file_name()
                        .into_string()
                        .map_err(|_| "SWAP_BUNDLE_MEMBER")?;
                    self.add_directory(
                        &format!("native/keyring/export-jobs-v1/{leaf}"),
                        &child.path(),
                    )?;
                }
            } else {
                if joint_history_member(&name) {
                    check(
                        self.native_format == NativeFormat::Joint,
                        "SWAP_BUNDLE_MEMBER",
                    )?;
                    let immutable =
                        retained_head_hash(&name).is_some() || retained_head_alias(&name);
                    check(
                        fs::symlink_metadata(entry.path())?.mode() & 0o777
                            == if immutable { 0o400 } else { 0o600 },
                        "SWAP_BUNDLE_PERMISSIONS",
                    )?;
                    let bytes = private_read(&entry.path(), 4096, true)?;
                    check_joint_history_bytes(&name, &bytes)?;
                    self.push(format!("native/keyring/{name}"), bytes)?;
                } else {
                    self.add_file(&format!("native/keyring/{name}"), &entry.path(), true)?;
                }
            }
        }
        Ok(())
    }
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        let f = self
            .files
            .iter()
            .find(|f| f.name == name)
            .ok_or("SWAP_BUNDLE_INCOMPLETE")?;
        let b = hex::decode(&f.hex)?;
        check(digest(&b) == f.sha256, "SWAP_BUNDLE_MEMBER_HASH")?;
        Ok(b)
    }
    fn validate(&self) -> Result<()> {
        check(
            self.schema == SCHEMA && matches!(self.pair.as_str(), "btc" | "base"),
            "SWAP_BUNDLE_SCHEMA",
        )?;
        check(self.files.len() <= MAX_FILES, "SWAP_BUNDLE_FILES")?;
        check(
            self.files.len() + usize::from(self.native_sidecar.is_some()) <= MAX_FILES,
            "SWAP_BUNDLE_FILES",
        )?;
        if let Some(sidecar) = &self.native_sidecar {
            sidecar.validate()?;
            check(
                self.native_format == NativeFormat::Joint
                    && !self.files.iter().any(|f| f.name == "native/wallet.age"),
                "SWAP_BUNDLE_NATIVE_SIDECAR",
            )?;
        } else {
            self.get("native/wallet.age")?;
        }
        let mut names = BTreeSet::new();
        let mut total = 0usize;
        for f in &self.files {
            check(
                allowed(&f.name) && names.insert(&f.name),
                "SWAP_BUNDLE_MEMBER",
            )?;
            check(f.hex.len().is_multiple_of(2), "SWAP_BUNDLE_ENCODING")?;
            total = total
                .checked_add(f.hex.len() / 2)
                .ok_or("SWAP_BUNDLE_SIZE")?;
            check(total <= MAX_BINARY, "SWAP_BUNDLE_SIZE")?;
            self.get(&f.name)?;
        }
        self.validate_history()?;
        for name in [
            "actor/public.json",
            "engine/archive.age",
            "metadata/actor-config.json",
            "metadata/wallet-config.json",
            "metadata/peers.json",
            "metadata/lock.bin",
            "metadata/engine-genesis.json",
            "metadata/crypto-profile.json",
            "metadata/crypto-lock.json",
            "metadata/verification-key.bin",
            "metadata/cargo-lock",
        ] {
            self.get(name)?;
        }
        for prefix in [
            "actor/keyring",
            "adapter/keyring",
            "engine/keyring",
            "native/keyring",
        ] {
            for leaf in ["identity.txt", "current-head", "writer.lock"] {
                self.get(&format!("{prefix}/{leaf}"))?;
            }
        }
        for prefix in ["actor/private/", "adapter/private/"] {
            check(
                self.files.iter().any(|f| f.name.starts_with(prefix)),
                "SWAP_BUNDLE_INCOMPLETE",
            )?;
        }
        self.native_format
            .validate_head(&self.get("native/keyring/current-head")?)?;
        self.check_history_generation()?;
        for f in &self.files {
            if let Some(leaf) = f.name.strip_prefix("native/keyring/") {
                if joint_history_member(leaf) {
                    check(
                        self.native_format == NativeFormat::Joint,
                        "SWAP_BUNDLE_MEMBER",
                    )?;
                    check_joint_history_bytes(leaf, &self.get(&f.name)?)?;
                }
            }
        }
        if self.native_format == NativeFormat::Joint {
            check(
                self.get("native/keyring/llwr-wallet-id")?.len() == 32,
                "SWAP_BUNDLE_NATIVE_IDENTITY",
            )?;
            for f in &self.files {
                if let Some(id) = f.name.strip_prefix("native/keyring/export-jobs-v1/active/") {
                    check(
                        self.get(&f.name)?.as_slice() == [1],
                        "SWAP_BUNDLE_INCOMPLETE",
                    )?;
                    check(
                        !self
                            .get(&format!("native/keyring/export-jobs-v1/records/{id}"))?
                            .is_empty(),
                        "SWAP_BUNDLE_INCOMPLETE",
                    )?;
                }
            }
        } else {
            check(
                !self
                    .files
                    .iter()
                    .any(|f| f.name.starts_with("native/keyring/export-jobs-v1/")),
                "SWAP_BUNDLE_MEMBER",
            )?;
        }
        Ok(())
    }
    fn restore_directory(&self, prefix: &str, destination: &Path) -> Result<()> {
        new_dir(destination)?;
        for f in &self.files {
            if let Some(leaf) = f.name.strip_prefix(&format!("{prefix}/")) {
                check(!leaf.contains('/'), "SWAP_BUNDLE_MEMBER")?;
                write_new(&destination.join(leaf), &self.get(&f.name)?)?;
            }
        }
        Ok(())
    }
    fn restore_native_keyring(&self, destination: &Path) -> Result<()> {
        new_dir(destination)?;
        for f in &self.files {
            if let Some(leaf) = f.name.strip_prefix("native/keyring/") {
                if !leaf.contains('/') {
                    let immutable = retained_head_hash(leaf).is_some() || retained_head_alias(leaf);
                    write_new_mode(
                        &destination.join(leaf),
                        &self.get(&f.name)?,
                        if immutable { 0o400 } else { 0o600 },
                    )?;
                }
            }
        }
        if self
            .files
            .iter()
            .any(|f| f.name.starts_with("native/keyring/export-jobs-v1/"))
        {
            let jobs = destination.join("export-jobs-v1");
            new_dir(&jobs)?;
            for leaf in ["records", "active"] {
                self.restore_directory(
                    &format!("native/keyring/export-jobs-v1/{leaf}"),
                    &jobs.join(leaf),
                )?;
            }
        }
        Ok(())
    }
}
fn native_path(config: &Value, field: &str) -> Result<PathBuf> {
    let p = PathBuf::from(config[field].as_str().ok_or("SWAP_BUNDLE_NATIVE_CONFIG")?);
    no_symlinks(&p)?;
    Ok(p)
}
fn paths(c: &ActorConfig) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    (
        c.run.join("wallets").join(c.name()),
        c.run.join("keyrings").join(c.name()),
        c.engine_directory
            .clone()
            .unwrap_or_else(|| c.directory.join("engine")),
        c.engine_keyring
            .clone()
            .unwrap_or_else(|| c.directory.join("engine-keyring")),
    )
}
fn disjoint(a: &Path, b: &Path) -> Result<()> {
    check(
        !a.starts_with(b) && !b.starts_with(a),
        "SWAP_BUNDLE_PATH_OVERLAP",
    )
}
fn observer_hash(path: &Path) -> Result<Hash> {
    use sha2::{Digest, Sha256};
    no_symlinks(path)?;
    let meta = fs::symlink_metadata(path)?;
    check(
        meta.is_file() && meta.len() <= MAX_OBSERVER,
        "SWAP_BUNDLE_OBSERVER",
    )?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)?;
    let actual = f.metadata()?;
    check(
        actual.dev() == meta.dev() && actual.ino() == meta.ino(),
        "SWAP_BUNDLE_OBSERVER",
    )?;
    let mut h = Sha256::new();
    let mut r = f.take(MAX_OBSERVER + 1);
    let mut total = 0u64;
    let mut buf = [0; 65536];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        check(total <= MAX_OBSERVER, "SWAP_BUNDLE_OBSERVER")?;
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

/// Capture the four current stores while every original writer lease is held.
/// Export request: {directory: new absolute private path, recovery_keyring: new
/// separate absolute path, operation_files: optional own retained requests}.
pub(super) fn export_bundle(
    config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
) -> Result<Value> {
    let r = request(request_path)?;
    check(
        !r.directory.try_exists()? && !r.recovery_keyring.try_exists()?,
        "SWAP_BUNDLE_FRESH_DESTINATION",
    )?;
    check(r.native_observer.is_none(), "SWAP_BUNDLE_EXPORT_REQUEST")?;
    let (native_dir, native_keys, engine_dir, engine_keys) = paths(c);
    let stores = [
        c.directory.join("private"),
        c.directory.join("keyring"),
        native_dir.clone(),
        native_keys.clone(),
        engine_dir.clone(),
        engine_keys.clone(),
        c.directory.join("adapter"),
        c.directory.join("adapter-keyring"),
    ];
    for (i, source) in stores.iter().enumerate() {
        no_symlinks(source)?;
        disjoint(source, &r.directory)?;
        disjoint(source, &r.recovery_keyring)?;
        for other in &stores[..i] {
            disjoint(source, other)?;
        }
    }
    let (actor, actor_raw) = EncryptedJournal::open(&stores[0], &stores[1])?;
    let s: ActorState = serde_json::from_slice(&actor_raw)?;
    let q = s.quote.as_ref().ok_or("SWAP_BUNDLE_QUOTE_REQUIRED")?;
    let agreement = q.verify()?;
    check(
        matches!(
            (&q.terms.external, c.pair.as_str()),
            (cec_swap_core::terms::ExternalNetwork::Bitcoin { .. }, "btc")
                | (
                    cec_swap_core::terms::ExternalNetwork::BaseUsdc { .. },
                    "base"
                )
        ),
        "SWAP_BUNDLE_PAIR",
    )?;
    let public_bytes = private_read(&c.directory.join("public.json"), MAX_CONFIG, true)?;
    let public: PublicActor = serde_json::from_slice(&public_bytes)?;
    check(
        public.role == c.role
            && public.identity
                == SigningKey::from_bytes(s.signing.as_bytes())
                    .verifying_key()
                    .to_bytes(),
        "SWAP_BUNDLE_ACTOR_IDENTITY",
    )?;
    check(
        match c.role {
            Role::CecContributor => {
                s.secret
                    .as_ref()
                    .is_some_and(|v| v.hashlock() == q.terms.hashlock)
                    && public.identity == q.terms.cec_identity
            }
            Role::ExternalContributor => public.identity == q.terms.external_identity,
        },
        "SWAP_BUNDLE_ROLE",
    )?;
    let engine = SwapEngine::open(&engine_dir, &engine_keys, policy(&q.terms))?;
    check(
        engine.list()?.len() == 1 && engine.status(agreement)?.role == c.role,
        "SWAP_BUNDLE_ENGINE_SCOPE",
    )?;
    let (adapter, adapter_raw) = EncryptedJournal::open(&stores[6], &stores[7])?;
    let recovery: Value = serde_json::from_slice(&adapter_raw)?;
    check(
        recovery["agreement"] == serde_json::to_value(agreement)?,
        "SWAP_BUNDLE_ADAPTER_AGREEMENT",
    )?;
    let wallet_bytes = private_read(&c.wallet_config(), MAX_CONFIG, true)?;
    let native: Value = serde_json::from_slice(&wallet_bytes)?;
    check(
        native_path(&native, "wallet_dir")? == native_dir
            && native_path(&native, "keyring_dir")? == native_keys,
        "SWAP_BUNDLE_NATIVE_CONFIG",
    )?;
    let observer = observer_hash(&native_path(&native, "native_observer")?)?;
    let native_format = NativeFormat::for_actor(c);
    native_format.validate_head(&private_read(
        &native_keys.join("current-head"),
        4096,
        true,
    )?)?;
    let inner_native = r.directory.join("native.age");
    let mut native_capture = match native_format {
        NativeFormat::Legacy => NativeCapture::Legacy(Wallet::open(&native_dir, &native_keys)?),
        NativeFormat::Joint => {
            // The original daemon must have stopped. The existing maintained
            // archive path opens its exact protected Joint selection and retains
            // the native writer lease across all keyring/bundle reads below.
            let deadline = Instant::now() + Duration::from_secs(1800);
            let environment = RuntimeEnvironment::load_until(&c.wallet_config(), deadline)?;
            let ledger = environment.validated_genesis().ledger();
            check(
                (
                    ledger.genesis_hash(),
                    ledger.context().network,
                    ledger.context().config,
                    ledger.context().profile,
                ) == (
                    q.terms.cec_genesis,
                    q.terms.cec_network,
                    q.terms.cec_configuration,
                    q.terms.native_profile,
                ),
                "SWAP_BUNDLE_NATIVE_CONTEXT",
            )?;
            new_dir(&r.directory)?;
            NativeCapture::Joint(environment.export_archive_locked(
                &c.wallet_config(),
                &inner_native,
                deadline,
            )?)
        }
    };
    let native_history = match &native_capture {
        NativeCapture::Legacy(_) => None,
        NativeCapture::Joint(snapshot) => Some(NativeHistory {
            height: snapshot.report().verified_height,
            private_generation: snapshot.report().private_generation,
        }),
    };
    let history_capture = if native_history.is_some() {
        let source = native_path(&native, "history_cache")?;
        for store in &stores {
            disjoint(&source, store)?;
        }
        disjoint(&source, &r.directory)?;
        disjoint(&source, &r.recovery_keyring)?;
        Some(HistoryCapture::open(&source)?)
    } else {
        None
    };
    let mut bundle = Bundle {
        schema: SCHEMA.into(),
        role: c.role,
        pair: c.pair.clone(),
        agreement,
        observer_sha256: observer,
        native_format,
        native_history,
        native_sidecar: if native_format == NativeFormat::Joint {
            Some(NativeSidecar::capture(&inner_native)?)
        } else {
            None
        },
        files: vec![],
    };
    // Private keys are nested inside the outer standard encrypted vault only.
    bundle.add_directory("actor/private", &stores[0])?;
    bundle.add_directory("actor/keyring", &stores[1])?;
    bundle.push("actor/public.json".into(), public_bytes)?;
    bundle.add_directory("adapter/private", &stores[6])?;
    bundle.add_directory("adapter/keyring", &stores[7])?;
    bundle.add_directory("engine/keyring", &engine_keys)?;
    bundle.add_native_keyring(&native_keys)?;
    let original_config = private_read(config_path, MAX_CONFIG, true)?;
    let original: ActorConfig = serde_json::from_slice(&original_config)?;
    check(
        serde_json::to_value(&original)? == serde_json::to_value(c)?,
        "SWAP_BUNDLE_ACTOR_CONFIG",
    )?;
    bundle.push("metadata/actor-config.json".into(), original_config)?;
    bundle.push("metadata/wallet-config.json".into(), wallet_bytes)?;
    bundle.add_file("metadata/peers.json", &c.run.join("swap-peers.json"), true)?;
    bundle.add_file("metadata/lock.bin", &c.run.join("swap-lock.bin"), true)?;
    for (field, name) in [
        ("engine_genesis_file", "engine-genesis.json"),
        ("crypto_profile", "crypto-profile.json"),
        ("crypto_lock", "crypto-lock.json"),
        ("verification_key", "verification-key.bin"),
        ("cargo_lock", "cargo-lock"),
    ] {
        bundle.add_file(
            &format!("metadata/{name}"),
            &native_path(&native, field)?,
            false,
        )?;
    }
    for (i, path) in r.operation_files.iter().enumerate() {
        let b = private_read(path, MAX_CONFIG, true)?;
        let op: Operation = serde_json::from_slice(&b)?;
        check(
            op.intent.is_some()
                && op.fault.is_none()
                && matches!(
                    op.action.as_str(),
                    "accept" | "fund-cec" | "fund-external" | "claim" | "refund"
                ),
            "SWAP_BUNDLE_OPERATION",
        )?;
        bundle.push(format!("metadata/operations/{i}.json"), b)?;
    }
    // These inner archives stay encrypted. No decrypted snapshot is staged on disk.
    if native_format == NativeFormat::Legacy {
        new_dir(&r.directory)?;
    }
    let inner_engine = r.directory.join("engine.age");
    if let NativeCapture::Legacy(wallet) = &native_capture {
        wallet.export_journal(&inner_native)?;
    }
    engine.export_recovery(&inner_engine)?;
    if bundle.native_sidecar.is_none() {
        bundle.add_file("native/wallet.age", &inner_native, true)?;
    }
    bundle.add_file("engine/archive.age", &inner_engine, true)?;
    if let Some(capture) = &history_capture {
        bundle.capture_history(capture)?;
    }
    bundle.validate()?;
    actor.check_current()?;
    adapter.check_current()?;
    engine.status(agreement)?;
    native_capture.check(&r.directory, &native_keys, &bundle)?;
    if let Some(capture) = &history_capture {
        bundle.check_history_source(capture)?;
        native_capture.check(&r.directory, &native_keys, &bundle)?;
    }
    let raw = serde_json::to_vec(&bundle)?;
    check(
        raw.len() <= cec_swap_core::store::MAX_PLAINTEXT,
        "SWAP_BUNDLE_SIZE",
    )?;
    let wrapping = EncryptedJournal::create(
        &r.directory.join("recovery-vault"),
        &r.recovery_keyring,
        SCHEMA.as_bytes(),
    )?;
    wrapping.export(&r.directory.join("bundle.age"), &raw)?;
    if let Some(sidecar) = &bundle.native_sidecar {
        sidecar.check_file(&r.directory)?;
    }
    write_new(
        &r.directory.join("complete.json"),
        &serde_json::to_vec(&json!({
        "schema":SCHEMA,"archive_sha256":hex::encode(digest(&private_read(&r.directory.join("bundle.age"),
            cec_swap_core::store::MAX_PLAINTEXT + 1024*1024,true)?)),"agreement":hex::encode(agreement)}))?,
    )?;
    Ok(
        json!({"state":"PORTABLE_ROLE_BUNDLE_EXPORTED","schema":SCHEMA,"role":c.role,
        "native_format":native_format,"native_archive_sidecar":bundle.native_sidecar.as_ref().map(|s|s.name.as_str()),
        "recovery_key_required":true,"native_observer_included":false,"external_signer_references_only":c.pair=="base"}),
    )
}

/// Fresh private destinations only. The caller MUST reconcile through the actual
/// pair before returning restored status or allowing any financial action.
pub(super) fn import_bundle(
    _config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
) -> Result<Value> {
    let r = request(request_path)?;
    check(r.operation_files.is_empty(), "SWAP_BUNDLE_IMPORT_REQUEST")?;
    let dir_meta = fs::symlink_metadata(&r.directory)?;
    check(
        dir_meta.is_dir()
            && dir_meta.mode() & 0o077 == 0
            && dir_meta.uid() == fs::metadata("/proc/self")?.uid(),
        "SWAP_BUNDLE_PERMISSIONS",
    )?;
    let archive = r.directory.join("bundle.age");
    let complete: Value = serde_json::from_slice(&private_read(
        &r.directory.join("complete.json"),
        MAX_CONFIG,
        true,
    )?)?;
    check(
        complete["schema"] == SCHEMA
            && complete["archive_sha256"]
                == hex::encode(digest(&private_read(
                    &archive,
                    cec_swap_core::store::MAX_PLAINTEXT + 1024 * 1024,
                    true,
                )?)),
        "SWAP_BUNDLE_INCOMPLETE_EXPORT",
    )?;
    let raw = EncryptedJournal::read_archive(&r.recovery_keyring, &archive)?;
    let bundle: Bundle = serde_json::from_slice(&raw)?;
    bundle.validate()?;
    if let Some(sidecar) = &bundle.native_sidecar {
        sidecar.check_file(&r.directory)?;
    }
    check(
        complete["agreement"] == hex::encode(bundle.agreement),
        "SWAP_BUNDLE_QUOTE",
    )?;
    check(
        bundle.role == c.role && bundle.pair == c.pair,
        "SWAP_BUNDLE_ROLE",
    )?;
    check(
        bundle.native_format == NativeFormat::for_actor(c),
        "SWAP_BUNDLE_NATIVE_FORMAT",
    )?;
    if let Some(socket) = &c.actor_socket {
        no_symlinks(socket)?;
        check(!socket.try_exists()?, "SWAP_BUNDLE_FRESH_SOCKET")?;
    }
    let source_config: ActorConfig =
        serde_json::from_slice(&bundle.get("metadata/actor-config.json")?)?;
    check(
        source_config.role == c.role
            && source_config.pair == c.pair
            && source_config.confirmations == c.confirmations
            && serde_json::to_value(&source_config.base_identity)?
                == serde_json::to_value(&c.base_identity)?
            && source_config.base_address == c.base_address,
        "SWAP_BUNDLE_NETWORK_SIGNER",
    )?;
    check(
        bundle.native_format == NativeFormat::for_actor(&source_config),
        "SWAP_BUNDLE_NATIVE_FORMAT",
    )?;
    let mut native: Value = serde_json::from_slice(&bundle.get("metadata/wallet-config.json")?)?;
    let selected_observer = match &r.native_observer {
        Some(path) => path.clone(),
        None => native_path(&native, "native_observer")?,
    };
    check(
        observer_hash(&selected_observer)? == bundle.observer_sha256,
        "SWAP_BUNDLE_OBSERVER_CHANGED",
    )?;
    let (native_dir, native_keys, engine_dir, engine_keys) = paths(c);
    let sources = [
        source_config.run.as_path(),
        source_config.directory.as_path(),
        r.directory.as_path(),
        r.recovery_keyring.as_path(),
    ];
    for destination in [&c.run, &c.directory, &engine_dir, &engine_keys] {
        no_symlinks(destination)?;
        check(!destination.try_exists()?, "SWAP_BUNDLE_FRESH_DESTINATION")?;
        for source in sources {
            disjoint(destination, source)?;
        }
    }
    disjoint(&engine_dir, &engine_keys)?;
    check(c.run != c.directory, "SWAP_BUNDLE_PATH_OVERLAP")?;
    check(!c.run.starts_with(&c.directory), "SWAP_BUNDLE_PATH_OVERLAP")?;
    // All import outputs are private and deliberately retained on failure. There
    // is no automatic cleanup/retry or replacement of a partial destination.
    new_dir(&c.run)?;
    new_dir(&c.run.join("wallets"))?;
    new_dir(&c.run.join("keyrings"))?;
    if c.directory.parent().is_some_and(|p| !p.exists()) {
        return Err("SWAP_BUNDLE_ACTOR_PARENT".into());
    }
    new_dir(&c.directory)?;
    bundle.restore_directory("actor/private", &c.directory.join("private"))?;
    bundle.restore_directory("actor/keyring", &c.directory.join("keyring"))?;
    write_new(
        &c.directory.join("public.json"),
        &bundle.get("actor/public.json")?,
    )?;
    let (actor, actor_raw) =
        EncryptedJournal::open(&c.directory.join("private"), &c.directory.join("keyring"))?;
    let state: ActorState = serde_json::from_slice(&actor_raw)?;
    let q = state.quote.as_ref().ok_or("SWAP_BUNDLE_QUOTE_REQUIRED")?;
    check(q.verify()? == bundle.agreement, "SWAP_BUNDLE_QUOTE")?;
    let public: PublicActor = serde_json::from_slice(&bundle.get("actor/public.json")?)?;
    check(
        public.role == c.role
            && public.identity
                == SigningKey::from_bytes(state.signing.as_bytes())
                    .verifying_key()
                    .to_bytes(),
        "SWAP_BUNDLE_ACTOR_IDENTITY",
    )?;
    bundle.restore_native_keyring(&native_keys)?;
    let native_archive = c.run.join("native-original.age");
    if let Some(sidecar) = &bundle.native_sidecar {
        sidecar.copy_fresh(&r.directory, &native_archive)?;
    } else {
        write_new(&native_archive, &bundle.get("native/wallet.age")?)?;
    }
    let wallet = match bundle.native_format {
        NativeFormat::Legacy => {
            let mut wallet = Wallet::restore_journal(&native_dir, &native_keys, &native_archive)?;
            wallet.mark_imported_swaps_uncertain()?;
            Some(wallet)
        }
        NativeFormat::Joint => {
            new_dir(&native_dir)?;
            None
        }
    };
    bundle.restore_directory("adapter/private", &c.directory.join("adapter"))?;
    bundle.restore_directory("adapter/keyring", &c.directory.join("adapter-keyring"))?;
    let (adapter, adapter_raw) = EncryptedJournal::open(
        &c.directory.join("adapter"),
        &c.directory.join("adapter-keyring"),
    )?;
    let recovery: Value = serde_json::from_slice(&adapter_raw)?;
    check(
        recovery["agreement"] == serde_json::to_value(bundle.agreement)?,
        "SWAP_BUNDLE_ADAPTER_AGREEMENT",
    )?;
    let old_engine_keys = c.directory.join("engine-source-keyring");
    bundle.restore_directory("engine/keyring", &old_engine_keys)?;
    let engine_archive = c.directory.join("engine-original.age");
    write_new(&engine_archive, &bundle.get("engine/archive.age")?)?;
    let engine = SwapEngine::import_recovery(
        &engine_dir,
        &engine_keys,
        &old_engine_keys,
        &engine_archive,
        policy(&q.terms),
    )?;
    check(
        engine.list()?.len() == 1 && engine.status(bundle.agreement)?.role == c.role,
        "SWAP_BUNDLE_ENGINE_SCOPE",
    )?;
    let metadata = c.run.join("recovery-metadata");
    new_dir(&metadata)?;
    for (field, name) in [
        ("engine_genesis_file", "engine-genesis.json"),
        ("crypto_profile", "crypto-profile.json"),
        ("crypto_lock", "crypto-lock.json"),
        ("verification_key", "verification-key.bin"),
        ("cargo_lock", "cargo-lock"),
    ] {
        let destination = metadata.join(name);
        write_new(&destination, &bundle.get(&format!("metadata/{name}"))?)?;
        native[field] = json!(destination);
    }
    native["native_observer"] = json!(selected_observer);
    native["wallet_dir"] = json!(native_dir);
    native["keyring_dir"] = json!(native_keys);
    native["history_cache"] = json!(c.run.join("history-recovery"));
    if bundle.native_format == NativeFormat::Joint {
        bundle.restore_directory("native/history", &c.run.join("history-recovery"))?;
    }
    native["public_pages_v2"] = match bundle.native_format {
        NativeFormat::Legacy => Value::Null,
        NativeFormat::Joint => json!(c.run.join("native-public-recovery")),
    };
    write_new(&c.wallet_config(), &serde_json::to_vec(&native)?)?;
    write_new(
        &c.run.join("swap-peers.json"),
        &bundle.get("metadata/peers.json")?,
    )?;
    write_new(
        &c.run.join("swap-lock.bin"),
        &bundle.get("metadata/lock.bin")?,
    )?;
    let operations = c.run.join("recovered-operations");
    new_dir(&operations)?;
    for f in &bundle.files {
        if let Some(name) = f.name.strip_prefix("metadata/operations/") {
            write_new(&operations.join(name), &bundle.get(&f.name)?)?;
        }
    }
    let native_report = if bundle.native_format == NativeFormat::Joint {
        let deadline = Instant::now() + Duration::from_secs(1800);
        let environment = RuntimeEnvironment::load_until(&c.wallet_config(), deadline)?;
        let ledger = environment.validated_genesis().ledger();
        check(
            (
                ledger.genesis_hash(),
                ledger.context().network,
                ledger.context().config,
                ledger.context().profile,
            ) == (
                q.terms.cec_genesis,
                q.terms.cec_network,
                q.terms.cec_configuration,
                q.terms.native_profile,
            ),
            "SWAP_BUNDLE_NATIVE_CONTEXT",
        )?;
        // Existing exact archive/current-head/identity/context validation is
        // authoritative. A missing public cache is reported for explicit repair;
        // this function starts no daemon and grants no reconciliation authority.
        let report =
            environment.restore_swap_archive(&c.wallet_config(), &native_archive, deadline)?;
        let expected = bundle
            .native_history
            .ok_or("SWAP_BUNDLE_HISTORY_REQUIRED")?;
        // Exact archive/current-head restore already verified the captured source
        // generation. Durable restore guards may advance private generation;
        // they cannot change the protected public height or its original bytes.
        check(
            report.verified_height == expected.height
                && report.private_generation >= expected.private_generation,
            "SWAP_BUNDLE_HISTORY_BINDING",
        )?;
        Some(serde_json::to_value(report)?)
    } else {
        None
    };
    actor.check_current()?;
    adapter.check_current()?;
    if let Some(wallet) = &wallet {
        check(
            wallet.imported_swaps_uncertain(),
            "SWAP_BUNDLE_NATIVE_GUARD",
        )?;
    }
    write_new(
        &c.directory.join("restore-uncertain.json"),
        &serde_json::to_vec(&json!({
        "schema":SCHEMA,"agreement":hex::encode(bundle.agreement),"engine":"RestoreUncertain",
        "native_format":bundle.native_format,"native_disclosure_uncertain":true,
        "native_restart_required":bundle.native_format==NativeFormat::Joint,
        "reconciliation_required":true}))?,
    )?;
    let mut native_history_report = bundle.history_report()?;
    if let Some(report) = &native_report {
        native_history_report["private_generation"] = report["private_generation"].clone();
    }
    Ok(
        json!({"state":if bundle.native_format==NativeFormat::Joint {
            "PORTABLE_ROOTED_ROLE_BUNDLE_IMPORTED_RESTART_RECONCILIATION_REQUIRED"
        } else {"PORTABLE_ROLE_BUNDLE_IMPORTED_RECONCILIATION_REQUIRED"},"schema":SCHEMA,
        "native_format":bundle.native_format,"native_report":native_report,"native_history":native_history_report,
        "role":c.role,"native_disclosure_uncertain":true,"engine_disclosure":"RestoreUncertain"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_swap_core::{Secret, engine::DisclosureState, terms::*};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;

    struct Fixture {
        root: PathBuf,
        config_path: PathBuf,
        config: ActorConfig,
        quote: SignedAgreement,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                fs::remove_dir_all(&self.root).unwrap();
            }
        }
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "cec-bundle-test-{}-{}",
                std::process::id(),
                hex::encode(Secret::generate().unwrap().as_bytes())
            ));
            new_dir(&root).unwrap();
            let run = root.join("original");
            new_dir(&run).unwrap();
            new_dir(&run.join("wallets")).unwrap();
            new_dir(&run.join("keyrings")).unwrap();
            let directory = run.join("actor-A");
            new_dir(&directory).unwrap();
            let config = ActorConfig {
                run: run.clone(),
                directory: directory.clone(),
                role: Role::CecContributor,
                pair: "btc".into(),
                bitcoin_cli: None,
                bitcoin_datadir: None,
                bitcoin_port: None,
                base_endpoint: None,
                base_identity: None,
                base_address: None,
                confirmations: 1,
                engine_directory: None,
                engine_keyring: None,
                actor_socket: None,
            };
            let config_path = root.join("original-config.json");
            write_new(&config_path, &serde_json::to_vec(&config).unwrap()).unwrap();
            let wallet = Wallet::create(
                &run.join("wallets/A"),
                &run.join("keyrings/A"),
                [2; 32],
                cec_crypto::reference_profile_id(),
            )
            .unwrap();
            drop(wallet);
            let a = SigningKey::from_bytes(&[1; 32]);
            let b = SigningKey::from_bytes(&[2; 32]);
            let secret = Secret::from_bytes([7; 32]);
            let salt = Secret::from_bytes([8; 32]);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let external = ExternalNetwork::Bitcoin {
                genesis: hex::decode(
                    "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f",
                )
                .unwrap()
                .try_into()
                .unwrap(),
                script_template: [4; 32],
            };
            let terms = Agreement {
                schema: 1,
                protocol: 1,
                cec_genesis: [1; 32],
                cec_network: [2; 32],
                cec_configuration: [3; 32],
                native_suite: 1,
                native_profile: cec_crypto::reference_profile_id(),
                external,
                cec_gross: 100,
                cec_min_receive: 99,
                external_gross: 1000,
                external_min_receive: 900,
                fees: FeePolicy {
                    cec_native_fee: 1,
                    external_funding_max: 10,
                    external_claim_max: 10,
                    external_refund_max: 10,
                    cec_payer: Role::CecContributor,
                    external_payer: Role::ExternalContributor,
                },
                cec_claim_destination: vec![1; 43],
                cec_refund_destination: vec![2; 43],
                external_claim_destination: vec![3; 22],
                external_refund_destination: vec![4; 22],
                hashlock: secret.hashlock(),
                cec_expiry: now + 1200,
                cec_activation_cutoff: now + 50,
                cec_minimum_remaining: 400,
                cec_fee_policy: [5; 32],
                external_expiry: now + 300,
                quote_expiry: now + 50,
                confirmation_policy: [5; 32],
                deadlines: super::super::local_deadlines(true, now + 300, now + 1200).unwrap(),
                nonce: [6; 32],
                cec_identity: a.verifying_key().to_bytes(),
                external_identity: b.verifying_key().to_bytes(),
                adapter_version: 1,
            };
            let quote = SignedAgreement::sign(terms, &a, &b).unwrap();
            let id = quote.verify().unwrap();
            let state = ActorState {
                signing: Secret::from_bytes([1; 32]),
                bitcoin: Secret::from_bytes([3; 32]),
                secret: Some(secret.clone()),
                salt: Some(salt.clone()),
                quote: Some(quote.clone()),
                nonce: [6; 32],
            };
            let actor = EncryptedJournal::create(
                &directory.join("private"),
                &directory.join("keyring"),
                &serde_json::to_vec(&state).unwrap(),
            )
            .unwrap();
            drop(actor);
            let public = PublicActor {
                role: config.role,
                identity: a.verifying_key().to_bytes(),
                receiver: vec![2; 43],
                bitcoin_key: vec![3; 33],
                base_address: None,
            };
            write_new(
                &directory.join("public.json"),
                &serde_json::to_vec(&public).unwrap(),
            )
            .unwrap();
            // Storage-format fixture only: dummy branch bytes below carry no
            // cryptographic/native authority. Actual pair restore is exercised
            // separately by the genuine chain harness before acceptance.
            let lock = vec![3; 96];
            let record = json!({"quote":quote,"role":config.role,"secret":secret,"salt":salt,
                "private_commitment":quote.terms.private_commitment(&salt).unwrap(),
                "branches":{"claim":vec![1;32],"refund":vec![2;32],"lock":lock},
                "signers":super::super::signers(&config),"disclosure":"PossibleExposure","public_evidence":null,
                "observation":null,"outbox":[],"events":["FIXTURE_ONLY"],"cancelled":false});
            let engine_raw =
                serde_json::to_vec(&json!({"schema":1,"records":[[id,record]],"intents":[]}))
                    .unwrap();
            let engine = EncryptedJournal::create(
                &directory.join("engine"),
                &directory.join("engine-keyring"),
                &engine_raw,
            )
            .unwrap();
            drop(engine);
            let adapter_raw = serde_json::to_vec(
                &json!({"agreement":id,"original_locator":[11,12,13],"original_nonce":17}),
            )
            .unwrap();
            let adapter = EncryptedJournal::create(
                &directory.join("adapter"),
                &directory.join("adapter-keyring"),
                &adapter_raw,
            )
            .unwrap();
            drop(adapter);
            write_new(&run.join("swap-lock.bin"), &lock).unwrap();
            write_new(&run.join("swap-peers.json"), b"[]").unwrap();
            let observer = root.join("observer");
            write_new(&observer, b"pinned-public-executable-fixture").unwrap();
            let mut native = json!({"schema":"cec-wallet-cli-v1","wallet_dir":run.join("wallets/A"),"keyring_dir":run.join("keyrings/A"),
                "native_observer":observer,"history_cache":run.join("history"),"public_pages_v2":null});
            for (field, name) in [
                ("engine_genesis_file", "genesis.json"),
                ("crypto_profile", "profile.json"),
                ("crypto_lock", "lock.json"),
                ("verification_key", "vk.bin"),
                ("cargo_lock", "Cargo.lock"),
            ] {
                let path = root.join(name);
                write_new(&path, b"public-format-fixture").unwrap();
                native[field] = json!(path);
            }
            write_new(
                &config.wallet_config(),
                &serde_json::to_vec(&native).unwrap(),
            )
            .unwrap();
            Self {
                root,
                config_path,
                config,
                quote,
            }
        }
        fn export(&self, label: &str) -> PathBuf {
            let req = self.root.join(format!("{label}-request.json"));
            write_new(&req,&serde_json::to_vec(&json!({"directory":self.root.join(label),"recovery_keyring":self.root.join(format!("{label}-key"))})).unwrap()).unwrap();
            export_bundle(&self.config_path, &self.config, &req).unwrap();
            req
        }
        fn destination(&self, label: &str) -> ActorConfig {
            let mut c = self.config.clone();
            c.run = self.root.join(label);
            c.directory = c.run.join("actor-A");
            c
        }
    }

    #[test]
    fn portable_full_restore_preserves_identities_and_marks_both_stores_uncertain() {
        let f = Fixture::new();
        let req = f.export("full");
        let original_actor =
            private_read(&f.config.directory.join("keyring/identity.txt"), 256, true).unwrap();
        let original_native =
            private_read(&f.config.run.join("keyrings/A/identity.txt"), 256, true).unwrap();
        let original_engine_head = private_read(
            &f.config.directory.join("engine-keyring/current-head"),
            256,
            true,
        )
        .unwrap();
        let detached = f.root.join("source-unavailable");
        fs::rename(&f.config.run, &detached).unwrap();
        assert!(!f.config.run.exists());
        let relocated_observer = f.root.join("reviewed-observer");
        fs::rename(f.root.join("observer"), &relocated_observer).unwrap();
        let recovery = request(&req).unwrap();
        let relocated_request = f.root.join("relocated-import.json");
        write_new(
            &relocated_request,
            &serde_json::to_vec(&json!({
            "directory":recovery.directory,"recovery_keyring":recovery.recovery_keyring,
            "native_observer":relocated_observer}))
            .unwrap(),
        )
        .unwrap();
        let wrong_observer = f.root.join("wrong-observer");
        write_new(&wrong_observer, b"different executable").unwrap();
        let wrong_request = f.root.join("wrong-observer-import.json");
        write_new(
            &wrong_request,
            &serde_json::to_vec(&json!({
            "directory":recovery.directory,"recovery_keyring":recovery.recovery_keyring,
            "native_observer":wrong_observer}))
            .unwrap(),
        )
        .unwrap();
        let refused = f.destination("wrong-observer-fresh");
        assert!(import_bundle(&f.config_path, &refused, &wrong_request).is_err());
        assert!(!refused.run.exists());
        let c = f.destination("fresh");
        let result = import_bundle(&f.config_path, &c, &relocated_request).unwrap();
        assert_eq!(
            result["state"],
            "PORTABLE_ROLE_BUNDLE_IMPORTED_RECONCILIATION_REQUIRED"
        );
        assert_eq!(
            private_read(&c.directory.join("keyring/identity.txt"), 256, true).unwrap(),
            original_actor
        );
        assert_eq!(
            private_read(&c.run.join("keyrings/A/identity.txt"), 256, true).unwrap(),
            original_native
        );
        let wallet = Wallet::open(&c.run.join("wallets/A"), &c.run.join("keyrings/A")).unwrap();
        assert!(wallet.imported_swaps_uncertain());
        drop(wallet);
        let e = SwapEngine::open(
            &c.directory.join("engine"),
            &c.directory.join("engine-keyring"),
            policy(&f.quote.terms),
        )
        .unwrap();
        let status = e.status(f.quote.verify().unwrap()).unwrap();
        assert_eq!(status.disclosure, DisclosureState::RestoreUncertain);
        assert!(status.secret_exposed);
        assert!(status.cec_cursor.is_none());
        drop(e);
        let (_adapter, raw) = EncryptedJournal::open(
            &c.directory.join("adapter"),
            &c.directory.join("adapter-keyring"),
        )
        .unwrap();
        let restored: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(restored["original_nonce"], 17);
        assert_eq!(
            private_read(
                &detached.join("actor-A/engine-keyring/current-head"),
                256,
                true
            )
            .unwrap(),
            original_engine_head
        );
        assert!(import_bundle(&f.config_path, &c, &req).is_err());
    }
    #[test]
    fn stale_bundle_is_conservative_without_overwriting_current_source() {
        let f = Fixture::new();
        let req = f.export("old");
        let (mut adapter, raw) = EncryptedJournal::open(
            &f.config.directory.join("adapter"),
            &f.config.directory.join("adapter-keyring"),
        )
        .unwrap();
        let mut latest: Value = serde_json::from_slice(&raw).unwrap();
        latest["original_nonce"] = json!(18);
        adapter
            .append(adapter.sequence(), &serde_json::to_vec(&latest).unwrap())
            .unwrap();
        drop(adapter);
        let (mut actor, raw) = EncryptedJournal::open(
            &f.config.directory.join("private"),
            &f.config.directory.join("keyring"),
        )
        .unwrap();
        actor.append(actor.sequence(), &raw).unwrap();
        let current_actor_head = actor.head();
        drop(actor);
        let c = f.destination("stale-fresh");
        import_bundle(&f.config_path, &c, &req).unwrap();
        let (_adapter, raw) = EncryptedJournal::open(
            &c.directory.join("adapter"),
            &c.directory.join("adapter-keyring"),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap()["original_nonce"],
            17
        );
        let (current, _) = EncryptedJournal::open(
            &f.config.directory.join("private"),
            &f.config.directory.join("keyring"),
        )
        .unwrap();
        assert_eq!(current.head(), current_actor_head);
        let engine = SwapEngine::open(
            &c.directory.join("engine"),
            &c.directory.join("engine-keyring"),
            policy(&f.quote.terms),
        )
        .unwrap();
        assert_eq!(
            engine.status(f.quote.verify().unwrap()).unwrap().disclosure,
            DisclosureState::RestoreUncertain
        );
        let wallet = Wallet::open(&c.run.join("wallets/A"), &c.run.join("keyrings/A")).unwrap();
        assert!(wallet.imported_swaps_uncertain());
    }
    #[test]
    fn export_refuses_writer_conflict_symlink_oversize_and_partial_state() {
        let f = Fixture::new();
        let req = f.root.join("bad-request.json");
        write_new(
            &req,
            &serde_json::to_vec(
                &json!({"directory":f.root.join("bad"),"recovery_keyring":f.root.join("bad-key")}),
            )
            .unwrap(),
        )
        .unwrap();
        let (lease, _) = EncryptedJournal::open(
            &f.config.directory.join("private"),
            &f.config.directory.join("keyring"),
        )
        .unwrap();
        assert!(export_bundle(&f.config_path, &f.config, &req).is_err());
        assert!(!f.root.join("bad").exists());
        drop(lease);
        let lock = f.config.run.join("swap-lock.bin");
        let moved = f.root.join("lock-original");
        fs::rename(&lock, &moved).unwrap();
        symlink(&moved, &lock).unwrap();
        assert!(export_bundle(&f.config_path, &f.config, &req).is_err());
        assert!(!f.root.join("bad").exists());
        fs::remove_file(&lock).unwrap();
        fs::rename(&moved, &lock).unwrap();
        let oversized = f.root.join("oversized");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&oversized)
            .unwrap();
        file.set_len((MAX_BINARY + 1) as u64).unwrap();
        assert!(private_read(&oversized, MAX_BINARY, true).is_err());
        fs::remove_file(f.config.run.join("swap-peers.json")).unwrap();
        assert!(export_bundle(&f.config_path, &f.config, &req).is_err());
        assert!(!f.root.join("bad").exists());
    }
    #[test]
    fn directory_census_refuses_overflow_before_materializing_members() {
        let f = Fixture::new();
        let directory = f.root.join("too-many-members");
        new_dir(&directory).unwrap();
        for n in 0..=MAX_FILES {
            write_new(&directory.join(format!("{n:064x}.age")), b"").unwrap();
        }
        let mut bundle = Bundle {
            schema: SCHEMA.into(),
            role: f.config.role,
            pair: "btc".into(),
            agreement: f.quote.verify().unwrap(),
            observer_sha256: [0; 32],
            native_format: NativeFormat::Legacy,
            native_history: None,
            native_sidecar: None,
            files: vec![],
        };
        assert!(bundle.add_directory("adapter/private", &directory).is_err());
        assert!(bundle.files.is_empty());
    }

    #[test]
    fn captured_legacy_format_defaults_but_cannot_be_reinterpreted_as_joint() {
        let f = Fixture::new();
        let req = request(&f.export("legacy-format")).unwrap();
        let raw = EncryptedJournal::read_archive(
            &req.recovery_keyring,
            &req.directory.join("bundle.age"),
        )
        .unwrap();
        let mut old_wire: Value = serde_json::from_slice(&raw).unwrap();
        old_wire.as_object_mut().unwrap().remove("native_format");
        let mut bundle: Bundle = serde_json::from_value(old_wire.clone()).unwrap();
        assert!(bundle.native_format == NativeFormat::Legacy);
        bundle.validate().unwrap();
        bundle.native_format = NativeFormat::Joint;
        assert!(bundle.validate().is_err());
        old_wire["native_format"] = json!("unknown");
        assert!(serde_json::from_value::<Bundle>(old_wire).is_err());
        assert!(
            NativeFormat::Legacy
                .validate_head(b"CEC-WALLET-JOINT-HEAD-v2\n")
                .is_err()
        );
        assert!(
            NativeFormat::Joint
                .validate_head(b"CEC-WALLET-HEAD-v1\n")
                .is_err()
        );
    }

    #[test]
    fn native_sidecar_streams_large_encrypted_bytes_and_refuses_ambiguous_or_changed_inputs() {
        let f = Fixture::new();
        let directory = f.root.join("sidecar-source");
        new_dir(&directory).unwrap();
        // Genuine standard vault ciphertext, transport fixture only. It is not
        // represented as a validated Joint native archive or financial authority.
        let keys = f.root.join("sidecar-vault-keys");
        let vault =
            EncryptedJournal::create(&f.root.join("sidecar-vault"), &keys, b"fixture").unwrap();
        let payload = vec![7u8; MAX_BINARY + 1024];
        let source = directory.join(NATIVE_SIDECAR);
        vault.export(&source, &payload).unwrap();
        drop(vault);
        let descriptor = NativeSidecar::capture(&source).unwrap();
        assert!(descriptor.bytes > MAX_BINARY as u64);
        descriptor.check_file(&directory).unwrap();
        let restored = f.root.join("sidecar-restored.age");
        descriptor.copy_fresh(&directory, &restored).unwrap();
        assert_eq!(
            NativeSidecar::capture(&restored).unwrap().sha256,
            descriptor.sha256
        );
        assert_eq!(
            EncryptedJournal::read_archive(&keys, &restored)
                .unwrap()
                .as_slice(),
            payload.as_slice()
        );
        assert_eq!(fs::metadata(&restored).unwrap().mode() & 0o777, 0o600);
        assert!(descriptor.copy_fresh(&directory, &restored).is_err());
        let mut wrong = descriptor.clone();
        wrong.name = "../native.age".into();
        assert!(wrong.check_file(&directory).is_err());
        wrong = descriptor.clone();
        wrong.bytes += 1;
        assert!(wrong.check_file(&directory).is_err());
        wrong = descriptor.clone();
        wrong.sha256[0] ^= 1;
        assert!(wrong.check_file(&directory).is_err());
        OpenOptions::new()
            .append(true)
            .open(&source)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        let refused = f.root.join("sidecar-changed-refused.age");
        assert!(descriptor.copy_fresh(&directory, &refused).is_err());
        assert!(!refused.exists());
        OpenOptions::new()
            .write(true)
            .open(&source)
            .unwrap()
            .set_len(descriptor.bytes)
            .unwrap();
        descriptor.check_file(&directory).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(descriptor.check_file(&directory).is_err());
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        let held = f.root.join("sidecar-held.age");
        fs::rename(&source, &held).unwrap();
        assert!(descriptor.check_file(&directory).is_err());
        symlink(&held, &source).unwrap();
        assert!(descriptor.check_file(&directory).is_err());
        fs::remove_file(&source).unwrap();
        fs::rename(held, &source).unwrap();
        let oversized = f.root.join("sidecar-oversized.age");
        write_new(&oversized, &[1]).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&oversized)
            .unwrap()
            .set_len(MAX_NATIVE_ARCHIVE + 1)
            .unwrap();
        assert!(NativeSidecar::capture(&oversized).is_err());
        let mut ambiguous = Bundle {
            schema: SCHEMA.into(),
            role: f.config.role,
            pair: "btc".into(),
            agreement: f.quote.verify().unwrap(),
            observer_sha256: [0; 32],
            native_format: NativeFormat::Joint,
            native_history: None,
            native_sidecar: Some(descriptor),
            files: vec![],
        };
        ambiguous.push("native/wallet.age".into(), vec![1]).unwrap();
        assert!(ambiguous.validate().is_err());
        ambiguous.files.clear();
        ambiguous.native_format = NativeFormat::Legacy;
        assert!(ambiguous.validate().is_err());
    }

    #[test]
    fn exact_public_prefix_is_leased_preserved_and_refuses_partial_or_changed_sources() {
        let f = Fixture::new();
        let directory = f.root.join("original-public-history");
        new_dir(&directory).unwrap();
        write_new(&directory.join("cache.lock"), &[]).unwrap();
        for height in 1..=2 {
            for kind in ["block", "commit"] {
                let bytes = if kind == "block" {
                    format!(
                        " {{\"result\":{{\"block\":{{\"header\":{{\"height\":\"{height}\"}}}}}}}} "
                    )
                } else {
                    format!(
                        "{{\"result\":{{\"signed_header\":{{\"header\":{{\"height\":\"{height}\"}}}}}}}}\n"
                    )
                };
                write_new(
                    &directory.join(format!("{kind}-{height}.json")),
                    bytes.as_bytes(),
                )
                .unwrap();
            }
        }
        let empty = || Bundle {
            schema: SCHEMA.into(),
            role: f.config.role,
            pair: "btc".into(),
            agreement: f.quote.verify().unwrap(),
            observer_sha256: [0; 32],
            native_format: NativeFormat::Joint,
            native_history: Some(NativeHistory {
                height: 2,
                private_generation: 7,
            }),
            native_sidecar: None,
            files: vec![],
        };
        let lease = HistoryCapture::open(&directory).unwrap();
        assert!(HistoryCapture::open(&directory).is_err());
        let mut bundle = empty();
        bundle.capture_history(&lease).unwrap();
        bundle.validate_history().unwrap();
        bundle.check_history_source(&lease).unwrap();
        assert_eq!(bundle.files.len(), 4);
        assert_eq!(
            bundle.history_report().unwrap()["source"],
            "ORIGINAL_PROTECTED_PUBLIC_PREFIX"
        );
        let restored = f.root.join("fresh-public-history");
        bundle
            .restore_directory("native/history", &restored)
            .unwrap();
        assert!(
            bundle
                .restore_directory("native/history", &restored)
                .is_err()
        );
        for row in bundle.history_report().unwrap()["files"]
            .as_array()
            .unwrap()
        {
            let name = row["name"].as_str().unwrap();
            assert_eq!(
                private_read(&restored.join(name), MAX_BINARY, true).unwrap(),
                private_read(&directory.join(name), MAX_BINARY, true).unwrap()
            );
            assert_eq!(
                fs::metadata(restored.join(name)).unwrap().mode() & 0o777,
                0o600
            );
        }
        // Structural JSON only; no synthetic fixture becomes replay authority.
        bundle
            .push(
                "native/keyring/current-head".into(),
                b"CEC-WALLET-JOINT-HEAD-v2\n{\"generation\":7}".to_vec(),
            )
            .unwrap();
        bundle.check_history_generation().unwrap();
        bundle.native_history.as_mut().unwrap().private_generation = 8;
        assert!(bundle.check_history_generation().is_err());
        bundle.native_history.as_mut().unwrap().private_generation = 7;
        let original = private_read(&directory.join("commit-1.json"), MAX_BINARY, true).unwrap();
        let mut changed = original.clone();
        changed.push(b' ');
        fs::write(directory.join("commit-1.json"), &changed).unwrap();
        assert!(bundle.check_history_source(&lease).is_err());
        fs::write(directory.join("commit-1.json"), &original).unwrap();
        let missing = directory.join("commit-2.json");
        let held = f.root.join("held-commit.json");
        fs::rename(&missing, &held).unwrap();
        assert!(empty().capture_history(&lease).is_err());
        symlink(&held, &missing).unwrap();
        assert!(empty().capture_history(&lease).is_err());
        fs::remove_file(&missing).unwrap();
        fs::rename(&held, &missing).unwrap();
        fs::set_permissions(&missing, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(empty().capture_history(&lease).is_err());
        fs::set_permissions(&missing, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&missing, b"not JSON").unwrap();
        assert!(empty().capture_history(&lease).is_err());
        fs::write(
            &missing,
            b"{\"result\":{\"signed_header\":{\"header\":{\"height\":\"1\"}}}}",
        )
        .unwrap();
        assert!(empty().capture_history(&lease).is_err());
        OpenOptions::new()
            .write(true)
            .open(&missing)
            .unwrap()
            .set_len((MAX_BINARY + 1) as u64)
            .unwrap();
        assert!(empty().capture_history(&lease).is_err());
        let mut incomplete = empty();
        incomplete.files = bundle.files[..3].to_vec();
        assert!(incomplete.validate_history().is_err());
        let mut legacy = empty();
        legacy.native_format = NativeFormat::Legacy;
        assert!(legacy.validate_history().is_err());
        let mut unbounded = empty();
        unbounded.native_history.as_mut().unwrap().height = 513;
        assert!(unbounded.capture_history(&lease).is_err());
        let mut zero = empty();
        zero.native_history.as_mut().unwrap().height = 0;
        zero.validate_history().unwrap();
        zero.capture_history(&lease).unwrap();
        assert!(!allowed("native/history/block-01.json"));
        assert!(!allowed("native/history/commit-0.json"));
        assert!(!allowed("native/history/cache.lock"));
        drop(lease);
        fs::set_permissions(
            directory.join("cache.lock"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        assert!(HistoryCapture::open(&directory).is_err());
    }

    #[test]
    fn exact_joint_protected_history_roundtrips_and_refuses_invalid_members() {
        let f = Fixture::new();
        let (_, keyring, _, _) = paths(&f.config);
        let head = private_read(&keyring.join("current-head"), 4096, true).unwrap();
        let canonical = format!("retained-head-{}", hex::encode(digest(&head)));
        let alias = ".retained-head-123-1791709263836110708-31";
        let stage = format!("llwr-migration-stage-{}.json", hex::encode(digest(&head)));
        write_new_mode(&keyring.join(&canonical), &head, 0o400).unwrap();
        write_new_mode(&keyring.join(alias), &head, 0o400).unwrap();
        write_new(&keyring.join(&stage), b"{\"version\":1}").unwrap();
        let empty = || Bundle {
            schema: SCHEMA.into(),
            role: f.config.role,
            pair: "btc".into(),
            agreement: f.quote.verify().unwrap(),
            observer_sha256: [0; 32],
            native_format: NativeFormat::Joint,
            native_history: None,
            native_sidecar: None,
            files: vec![],
        };
        // Exact production member-layout regression only. This fixture's head
        // remains legacy and is never accepted as Joint replay authority.
        let mut bundle = empty();
        bundle.add_native_keyring(&keyring).unwrap();
        let restored = f.root.join("protected-history-restored");
        bundle.restore_native_keyring(&restored).unwrap();
        for name in [&canonical, alias, &stage] {
            assert_eq!(
                private_read(&restored.join(name), 4096, true).unwrap(),
                private_read(&keyring.join(name), 4096, true).unwrap()
            );
            assert_eq!(
                fs::symlink_metadata(restored.join(name)).unwrap().mode() & 0o777,
                if name == &stage { 0o600 } else { 0o400 }
            );
        }
        let mut legacy = empty();
        legacy.native_format = NativeFormat::Legacy;
        assert!(legacy.add_native_keyring(&keyring).is_err());
        let wrong_hash = format!("retained-head-{}", hex::encode([42; 32]));
        write_new_mode(&keyring.join(&wrong_hash), &head, 0o400).unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
        fs::remove_file(keyring.join(wrong_hash)).unwrap();
        fs::set_permissions(keyring.join(alias), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
        fs::set_permissions(keyring.join(alias), fs::Permissions::from_mode(0o400)).unwrap();
        let held = f.root.join("protected-alias-held");
        fs::rename(keyring.join(alias), &held).unwrap();
        symlink(&held, keyring.join(alias)).unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
        fs::remove_file(keyring.join(alias)).unwrap();
        fs::rename(held, keyring.join(alias)).unwrap();
        let oversize = format!("llwr-migration-stage-{}.json", hex::encode([43; 32]));
        write_new(&keyring.join(&oversize), &[0; 4097]).unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
        fs::remove_file(keyring.join(oversize)).unwrap();
        for name in [
            "retained-head-invalid",
            ".retained-head-01-1-1",
            ".retained-head-1-1-18446744073709551616",
            "llwr-migration-stage-invalid.json",
            ".selected-head-1-1-1",
        ] {
            assert!(!allowed(&format!("native/keyring/{name}")));
        }
        write_new(&keyring.join("retained-head-invalid"), b"retained").unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
    }

    #[test]
    fn exact_joint_keyring_job_layout_roundtrips_encrypted_files_and_refuses_partial_links() {
        let f = Fixture::new();
        let req = request(&f.export("job-layout")).unwrap();
        let encrypted = private_read(&req.directory.join("native.age"), MAX_BINARY, true).unwrap();
        let (_, keyring, _, _) = paths(&f.config);
        let jobs = keyring.join("export-jobs-v1");
        new_dir(&jobs).unwrap();
        new_dir(&jobs.join("records")).unwrap();
        new_dir(&jobs.join("active")).unwrap();
        let job = hex::encode([21; 32]);
        write_new(&jobs.join("records").join(&job), &encrypted).unwrap();
        write_new(&jobs.join("active").join(&job), &[1]).unwrap();
        let empty = || Bundle {
            schema: SCHEMA.into(),
            role: f.config.role,
            pair: "btc".into(),
            agreement: f.quote.verify().unwrap(),
            observer_sha256: [0; 32],
            native_format: NativeFormat::Joint,
            native_history: None,
            native_sidecar: None,
            files: vec![],
        };
        let mut bundle = empty();
        // Structural capture only. These are actual encrypted age bytes but this
        // fixture head is legacy: no call accepts it as Joint replay authority.
        bundle.add_native_keyring(&keyring).unwrap();
        let restored = f.root.join("job-keyring-restored");
        bundle.restore_native_keyring(&restored).unwrap();
        assert_eq!(
            private_read(&restored.join("current-head"), 4096, true).unwrap(),
            private_read(&keyring.join("current-head"), 4096, true).unwrap()
        );
        assert_eq!(
            private_read(
                &restored.join("export-jobs-v1/records").join(&job),
                MAX_BINARY,
                true
            )
            .unwrap(),
            encrypted
        );
        assert_eq!(
            private_read(&restored.join("export-jobs-v1/active").join(&job), 1, true).unwrap(),
            [1]
        );
        let mut legacy = empty();
        legacy.native_format = NativeFormat::Legacy;
        assert!(legacy.add_native_keyring(&keyring).is_err());
        let active = jobs.join("active");
        let held = f.root.join("job-active-retained");
        fs::rename(&active, &held).unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
        symlink(&held, &active).unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
        fs::remove_file(&active).unwrap();
        fs::rename(&held, &active).unwrap();
        write_new(&jobs.join("unsupported"), b"private").unwrap();
        assert!(empty().add_native_keyring(&keyring).is_err());
    }

    #[test]
    fn socket_route_refuses_legacy_capture_and_import_before_creating_application_state() {
        let f = Fixture::new();
        let captured = f.export("capture-before-socket");
        let mut source = f.config.clone();
        source.actor_socket = Some(f.root.join("source.sock"));
        let export_request = f.root.join("wrong-route-export.json");
        let export_dir = f.root.join("wrong-route-export");
        write_new(
            &export_request,
            &serde_json::to_vec(&json!({
                "directory":export_dir,"recovery_keyring":f.root.join("wrong-route-recovery-key")
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(export_bundle(&f.config_path, &source, &export_request).is_err());
        assert!(!export_dir.exists());
        let mut target = f.destination("wrong-route-import");
        target.actor_socket = Some(f.root.join("target.sock"));
        assert!(import_bundle(&f.config_path, &target, &captured).is_err());
        assert!(!target.run.exists());
        assert!(!target.directory.exists());
    }

    #[test]
    fn malformed_members_and_missing_recovery_key_refuse_before_destination_creation() {
        let f = Fixture::new();
        let req = f.export("bundle");
        let request = request(&req).unwrap();
        let raw = EncryptedJournal::read_archive(
            &request.recovery_keyring,
            &request.directory.join("bundle.age"),
        )
        .unwrap();
        let mut b: Bundle = serde_json::from_slice(&raw).unwrap();
        b.files[0].name = "../escape".into();
        assert!(b.validate().is_err());
        let mut b: Bundle = serde_json::from_slice(&raw).unwrap();
        b.files.push(PortableFile {
            name: b.files[0].name.clone(),
            sha256: b.files[0].sha256,
            hex: b.files[0].hex.clone(),
        });
        assert!(b.validate().is_err());
        let mut b: Bundle = serde_json::from_slice(&raw).unwrap();
        b.files[0].sha256 = [0; 32];
        assert!(b.validate().is_err());
        let missing = f.root.join("missing-key-request.json");
        write_new(&missing,&serde_json::to_vec(&json!({"directory":request.directory,"recovery_keyring":f.root.join("missing-key")})).unwrap()).unwrap();
        let c = f.destination("no-import");
        assert!(import_bundle(&f.config_path, &c, &missing).is_err());
        assert!(!c.run.exists());
    }
}
