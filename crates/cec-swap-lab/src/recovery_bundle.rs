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
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

const SCHEMA: &str = "cec-local-pair-recovery-bundle-v1";
// BTC/Base archives retain their v1 encoding and interpretation. Native ETH
// requires the new lane and the actor's encrypted software EOA signing key.
const ETH_SCHEMA: &str = "cec-local-pair-recovery-bundle-v2";
const PUBLIC_SCHEMA: &str = super::public_recovery::SCHEMA;
fn schema_for_pair(pair: &str) -> Result<&'static str> {
    match pair {
        "btc" | "base" => Ok(SCHEMA),
        "eth" => Ok(ETH_SCHEMA),
        _ => Err("SWAP_BUNDLE_PAIR".into()),
    }
}

fn check_actor_lane(c: &ActorConfig, s: &ActorState, public: &PublicActor) -> Result<()> {
    use cec_swap_core::terms::ExternalNetwork;
    let q = s.quote.as_ref().ok_or("SWAP_BUNDLE_QUOTE_REQUIRED")?;
    match (&q.terms.external, c.pair.as_str()) {
        (ExternalNetwork::Bitcoin { .. }, "btc") | (ExternalNetwork::BaseUsdc { .. }, "base") => {
            check(
                c.eth_identity.is_none()
                    && c.eth_endpoint.is_none()
                    && c.eth_address.is_none()
                    && s.eth_signing.is_none()
                    && public.eth_address.is_none(),
                "SWAP_BUNDLE_PAIR",
            )?;
        }
        (
            ExternalNetwork::EthereumEth {
                chain_id,
                genesis,
                contract,
                bytecode,
                template,
            },
            "eth",
        ) => {
            let identity = c.eth_identity.as_ref().ok_or("SWAP_BUNDLE_ETH_CONFIG")?;
            if c.public_profile.is_some() {
                public_policy_for(&q.terms).accepts(&q.terms)?;
                check(
                    identity.chain == cec_swap_core::public_policy::CHAIN_ID
                        && identity.genesis == cec_swap_core::public_policy::GENESIS
                        && identity.escrow_code_hash == cec_swap_core::public_policy::RUNTIME_HASH
                        && !identity.local_fixture,
                    "PUBLIC_RECOVERY_NETWORK",
                )?;
            } else {
                identity.validate()?;
            }
            check(
                (c.public_profile.is_some()
                    || c.eth_endpoint.is_some_and(|e| e.ip().is_loopback()))
                    && c.base_identity.is_none()
                    && c.base_endpoint.is_none()
                    && c.base_address.is_none()
                    && public.base_address.is_none()
                    && q.terms.schema == 2
                    && *chain_id == identity.chain
                    && *genesis == identity.genesis
                    && *contract == identity.escrow
                    && *bytecode == identity.escrow_code_hash
                    && *template == cec_swap_eth::domain(),
                "SWAP_BUNDLE_ETH_NETWORK",
            )?;
            let key = s.eth_signing.as_ref().ok_or("SWAP_BUNDLE_ETH_SIGNING")?;
            let address = cec_swap_base::transaction::address_for_key(key.as_bytes())
                .map_err(|_| "SWAP_BUNDLE_ETH_SIGNING")?;
            let beneficiary = match c.role {
                Role::CecContributor => &q.terms.external_claim_destination,
                Role::ExternalContributor => &q.terms.external_refund_destination,
            };
            check(
                public.eth_address == Some(address)
                    && c.eth_address.is_none_or(|configured| configured == address)
                    && beneficiary.as_slice() == address,
                "SWAP_BUNDLE_ETH_SIGNER",
            )?;
        }
        _ => return Err("SWAP_BUNDLE_PAIR".into()),
    }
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
    )
}

fn check_adapter_lane(
    c: &ActorConfig,
    public: &PublicActor,
    q: &cec_swap_core::terms::SignedAgreement,
    raw: &[u8],
) -> Result<()> {
    if c.pair == "eth" {
        let identity = c.eth_identity.as_ref().ok_or("SWAP_BUNDLE_ETH_CONFIG")?;
        let address = public.eth_address.ok_or("SWAP_BUNDLE_ETH_SIGNER")?;
        let terms = cec_swap_eth::Terms {
            funder: q.terms.external_refund_destination.as_slice().try_into()?,
            recipient: q.terms.external_claim_destination.as_slice().try_into()?,
            refund_recipient: q.terms.external_refund_destination.as_slice().try_into()?,
            amount: q.terms.external_gross,
            hashlock: q.terms.hashlock,
            refund_at: q.terms.external_expiry,
            nonce: q.terms.nonce,
            offer: q.verify()?,
        };
        let mut signer_config = c.clone();
        signer_config.eth_address = Some(address);
        if c.public_profile.is_some() {
            let recovered: cec_swap_eth::public_adapter::AdapterRecovery =
                serde_json::from_slice(raw)?;
            cec_swap_eth::public_adapter::validate_public_recovery(
                raw,
                &q.terms,
                &recovered.pins,
                &signer_config.signer(),
                address,
            )?;
            return Ok(());
        }
        cec_swap_eth::pair::validate_recovery(
            raw,
            identity,
            &terms,
            &signer_config.signer(),
            address,
            terms.offer,
        )
        .map_err(|_| "SWAP_BUNDLE_ETH_ADAPTER_IDENTITY")?;
    }
    Ok(())
}
// Hex encoding keeps JSON expansion predictable under the existing 16MiB vault cap.
const MAX_BINARY: usize = 6 * 1024 * 1024;
const MAX_FILES: usize = 1024;
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_OBSERVER: u64 = 512 * 1024 * 1024;
// Measured native ancestry archives exceed the hex-encoded outer vault cap.
// Keep their existing encrypted objects in one manifest-authenticated sidecar.
const MAX_NATIVE_ARCHIVE: u64 = 32 * 1024 * 1024;
const NATIVE_SIDECAR: &str = "native.age";
const ADAPTER_SIDECAR: &str = "adapter-history";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
    #[serde(skip)]
    source: Option<PathBuf>,
    #[serde(skip)]
    identity: Option<zeroize::Zeroizing<Vec<u8>>>,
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
        Self::capture_named(path, NATIVE_SIDECAR)
    }
    fn capture_named(path: &Path, name: &str) -> Result<Self> {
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
            name: name.into(),
            bytes: length,
            sha256: sha.finalize().into(),
        })
    }
    fn validate(&self) -> Result<()> {
        self.validate_named(NATIVE_SIDECAR)
    }
    fn validate_named(&self, expected: &str) -> Result<()> {
        check(
            self.name == expected && self.bytes > 0 && self.bytes <= MAX_NATIVE_ARCHIVE,
            "SWAP_BUNDLE_NATIVE_SIDECAR",
        )
    }
    fn check_file(&self, directory: &Path) -> Result<()> {
        self.check_named_file(directory, NATIVE_SIDECAR)
    }
    fn check_named_file(&self, directory: &Path, expected: &str) -> Result<()> {
        self.validate_named(expected)?;
        let actual = Self::capture_named(&directory.join(expected), expected)?;
        check(
            actual.bytes == self.bytes && actual.sha256 == self.sha256,
            "SWAP_BUNDLE_MEMBER_HASH",
        )
    }
    fn copy_fresh(&self, directory: &Path, destination: &Path) -> Result<()> {
        self.copy_named_fresh(directory, NATIVE_SIDECAR, destination)
    }
    fn copy_named_fresh(&self, directory: &Path, expected: &str, destination: &Path) -> Result<()> {
        self.check_named_file(directory, expected)?;
        no_symlinks(destination)?;
        let mut input = native_source(&directory.join(expected))?;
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
        self.check_named_file(directory, expected)?;
        Ok(())
    }
}
// ETH observation journals retain every immutable encrypted snapshot. Keep that
// exact ancestry outside JSON hex expansion, using the native sidecar's bounded
// streaming/hash/copy checks. No state is decrypted, compacted or re-created.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdapterSidecar {
    files: Vec<NativeSidecar>,
}
impl AdapterSidecar {
    fn validate(&self) -> Result<()> {
        check(
            !self.files.is_empty() && self.files.len() <= MAX_FILES,
            "SWAP_BUNDLE_FILES",
        )?;
        let mut names = BTreeSet::new();
        let mut bytes = 0u64;
        for member in &self.files {
            check(
                journal_name(&member.name) && names.insert(&member.name),
                "SWAP_BUNDLE_MEMBER",
            )?;
            member.validate_named(&member.name)?;
            bytes = bytes.checked_add(member.bytes).ok_or("SWAP_BUNDLE_SIZE")?;
            check(bytes <= MAX_NATIVE_ARCHIVE, "SWAP_BUNDLE_SIZE")?;
        }
        Ok(())
    }
    fn capture(source: &Path, directory: &Path) -> Result<Self> {
        let entries = private_entries(source)?;
        let mut files = Vec::new();
        let mut bytes = 0u64;
        // Census and aggregate bound before creating or copying a sidecar.
        for entry in entries {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "SWAP_BUNDLE_MEMBER")?;
            check(journal_name(&name), "SWAP_BUNDLE_MEMBER")?;
            let meta = fs::symlink_metadata(entry.path())?;
            check(
                meta.is_file() && !meta.file_type().is_symlink(),
                "SWAP_BUNDLE_REGULAR_FILE",
            )?;
            bytes = bytes.checked_add(meta.len()).ok_or("SWAP_BUNDLE_SIZE")?;
            check(bytes <= MAX_NATIVE_ARCHIVE, "SWAP_BUNDLE_SIZE")?;
            files.push(NativeSidecar::capture_named(&entry.path(), &name)?);
        }
        let sidecar = Self { files };
        sidecar.validate()?;
        sidecar.copy_directory(source, &directory.join(ADAPTER_SIDECAR))?;
        Ok(sidecar)
    }
    fn check_directory(&self, directory: &Path) -> Result<()> {
        self.validate()?;
        let entries = private_entries(directory)?;
        check(entries.len() == self.files.len(), "SWAP_BUNDLE_INCOMPLETE")?;
        let expected: BTreeSet<_> = self.files.iter().map(|m| m.name.as_str()).collect();
        for entry in entries {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "SWAP_BUNDLE_MEMBER")?;
            check(expected.contains(name.as_str()), "SWAP_BUNDLE_MEMBER")?;
        }
        for member in &self.files {
            member.check_named_file(directory, &member.name)?;
        }
        Ok(())
    }
    fn copy_directory(&self, source: &Path, destination: &Path) -> Result<()> {
        self.check_directory(source)?;
        new_dir(destination)?;
        for member in &self.files {
            member.copy_named_fresh(source, &member.name, &destination.join(&member.name))?;
        }
        self.check_directory(source)?;
        self.check_directory(destination)
    }
    fn check_file(&self, directory: &Path) -> Result<()> {
        self.check_directory(&directory.join(ADAPTER_SIDECAR))
    }
    fn restore(&self, directory: &Path, destination: &Path) -> Result<()> {
        self.copy_directory(&directory.join(ADAPTER_SIDECAR), destination)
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
                let first = directory.join("native-check.age");
                let checked = if first.try_exists()? {
                    directory.join(format!(
                        "native-check-{}.age",
                        hex::encode(super::random()?)
                    ))
                } else {
                    first
                };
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
    // Absent in all v1 and original inline v2 archives; their interpretation stays unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adapter_sidecar: Option<AdapterSidecar>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retained_objects: BTreeMap<String, (Hash, cec_swap_core::public_store::Usage)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    budget_files: BTreeMap<String, (String, Hash, cec_swap_core::public_store::Usage)>,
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
            "actor/private" | "adapter/private" | "engine/private" | "budget/private"
            | "monitor/private" => {
                return journal_name(leaf);
            }
            "actor/keyring" | "adapter/keyring" | "engine/keyring" | "native/keyring"
            | "budget/keyring" | "monitor/keyring" => {
                return matches!(leaf, "identity.txt" | "current-head" | "writer.lock")
                    || prefix == "native/keyring"
                        && (leaf == "llwr-wallet-id" || joint_history_member(leaf));
            }
            "native/keyring/export-jobs-v1/records" | "native/keyring/export-jobs-v1/active" => {
                return hash_name(leaf);
            }
            "native/history" => return public_history_name(leaf).is_some(),
            "metadata/operations" | "metadata/destinations" => {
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
            | "metadata/public-policy.json"
            | "metadata/native-live-census.json"
            | "metadata/public-deployment.json"
            | "metadata/original-operation-paths.json"
    )
}
fn private_entries(source: &Path) -> Result<Vec<fs::DirEntry>> {
    private_entries_bounded(source, MAX_FILES)
}
fn private_entries_bounded(source: &Path, limit: usize) -> Result<Vec<fs::DirEntry>> {
    no_symlinks(source)?;
    let m = fs::symlink_metadata(source)?;
    check(
        m.is_dir() && m.mode() & 0o077 == 0 && m.uid() == fs::metadata("/proc/self")?.uid(),
        "SWAP_BUNDLE_PERMISSIONS",
    )?;
    let mut entries: Vec<_> = fs::read_dir(source)?
        .take(limit + 1)
        .collect::<std::io::Result<_>>()?;
    check(entries.len() <= limit, "SWAP_BUNDLE_FILES")?;
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}
impl Bundle {
    fn member_allowed(&self, name: &str) -> bool {
        if self.is_public() && self.retained_objects.contains_key(name) {
            if let Some(relative) = name.strip_prefix("budget-retained/") {
                return !relative.is_empty()
                    && relative.split('/').all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    });
            }
            return ["engine/private/", "adapter/private/", "monitor/private/"]
                .iter()
                .any(|prefix| {
                    name.strip_prefix(prefix).is_some_and(|leaf| {
                        !leaf.is_empty()
                            && leaf != "."
                            && leaf != ".."
                            && !leaf.contains('/')
                            && leaf
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    })
                });
        }
        if self.is_public()
            && ["metadata/operations/", "metadata/destinations/"]
                .iter()
                .any(|p| name.starts_with(p))
        {
            return name
                .rsplit('/')
                .next()
                .and_then(|n| n.strip_suffix(".json"))
                .and_then(|n| n.parse::<usize>().ok())
                .is_some_and(|i| i < 4096);
        }
        allowed(name)
            && (self.is_public()
                || !(name.starts_with("engine/private/")
                    || name.starts_with("budget/")
                    || name.starts_with("monitor/")
                    || name.starts_with("metadata/public-")
                    || name == "metadata/original-operation-paths.json"
                    || name == "metadata/native-live-census.json"
                    || name.starts_with("metadata/destinations/")))
    }
    fn is_public(&self) -> bool {
        self.schema == PUBLIC_SCHEMA
    }
    fn member_limit(&self, name: &str) -> usize {
        if !self.is_public() {
            return MAX_BINARY;
        }
        if self.retained_objects.contains_key(name) {
            return 8 * 1024 * 1024 * 1024;
        }
        if name == "native/wallet.age" {
            return 8 * 1024 * 1024 * 1024;
        }
        if name.starts_with("native/history/block-") {
            return 48 * 1024 * 1024;
        }
        if name.starts_with("native/history/commit-") {
            return 4 * 1024 * 1024;
        }
        cec_swap_core::store::MAX_PLAINTEXT + 1024 * 1024
    }
    fn file_limit(&self) -> usize {
        if self.is_public() { 131072 } else { MAX_FILES }
    }
    fn height_limit(&self) -> u64 {
        if self.is_public() {
            65536
        } else {
            (MAX_FILES / 2) as u64
        }
    }
    fn capture_history(&mut self, capture: &HistoryCapture) -> Result<()> {
        let h = self.native_history.ok_or("SWAP_BUNDLE_HISTORY_REQUIRED")?;
        check(h.height <= self.height_limit(), "SWAP_BUNDLE_FILES")?;
        check(
            h.height as usize * 2 <= self.file_limit() - self.files.len(),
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
                let limit = self.member_limit(&format!("native/history/{name}"));
                let bytes = private_read(&path, limit, true)?;
                check_public_history_bytes(&name, &bytes)?;
                if self.is_public() {
                    self.add_file(&format!("native/history/{name}"), &path, true)?;
                } else {
                    self.push(format!("native/history/{name}"), bytes)?;
                }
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
                    private_read(&path, self.member_limit(&f.name), true)? == self.get(&f.name)?,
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
            h.height <= self.height_limit() && rows.len() == h.height as usize * 2,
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
            .map(|name| json!({"name":name,"bytes":f.bytes.unwrap_or((f.hex.len()/2) as u64),"sha256":hex::encode(f.sha256)}))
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
        check(self.member_allowed(&name), "SWAP_BUNDLE_MEMBER")?;
        check(
            !self.files.iter().any(|f| f.name == name),
            "SWAP_BUNDLE_DUPLICATE",
        )?;
        check(self.files.len() < self.file_limit(), "SWAP_BUNDLE_FILES")?;
        let total: usize = self.files.iter().map(|f| f.hex.len() / 2).sum();
        check(
            self.is_public() || b.len() <= MAX_BINARY.saturating_sub(total),
            "SWAP_BUNDLE_SIZE",
        )?;
        self.files.push(PortableFile {
            name,
            sha256: digest(&b),
            hex: hex::encode(b),
            bytes: None,
            source: None,
            identity: None,
        });
        Ok(())
    }
    fn add_file(&mut self, name: &str, source: &Path, private: bool) -> Result<()> {
        if !self.is_public() {
            return self.push(name.into(), private_read(source, MAX_BINARY, private)?);
        }
        if !private {
            return self.push(
                name.into(),
                private_read(source, self.member_limit(name), false)?,
            );
        }
        check(
            self.member_allowed(name) && !self.files.iter().any(|f| f.name == name),
            "SWAP_BUNDLE_MEMBER",
        )?;
        check(self.files.len() < self.file_limit(), "SWAP_BUNDLE_FILES")?;
        no_symlinks(source)?;
        let before = fs::symlink_metadata(source)?;
        check(
            before.is_file() && (!private || before.mode() & 0o077 == 0),
            "SWAP_BUNDLE_PERMISSIONS",
        )?;
        check(
            before.len() <= self.member_limit(name) as u64,
            "SWAP_BUNDLE_SIZE",
        )?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000 | 0x800)
            .open(source)?;
        let after = file.metadata()?;
        check(
            before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.len() == after.len(),
            "SWAP_BUNDLE_FILE_CHANGED",
        )?;
        let mut sha = Sha256::new();
        let mut reader = file.take(before.len() + 1);
        let mut b = [0; 65536];
        let mut length = 0u64;
        loop {
            let n = reader.read(&mut b)?;
            if n == 0 {
                break;
            }
            sha.update(&b[..n]);
            length += n as u64;
        }
        check(length == before.len(), "SWAP_BUNDLE_FILE_CHANGED")?;
        self.files.push(PortableFile {
            name: name.into(),
            sha256: sha.finalize().into(),
            hex: String::new(),
            bytes: Some(length),
            source: Some(source.into()),
            identity: None,
        });
        Ok(())
    }
    fn add_directory(&mut self, prefix: &str, source: &Path) -> Result<()> {
        for entry in private_entries_bounded(source, self.file_limit())? {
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
        for entry in private_entries_bounded(source, self.file_limit())? {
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
        let b = match &f.source {
            Some(p) => private_read(p, self.member_limit(name), true)?,
            None => match &f.identity {
                Some(bytes) => bytes.to_vec(),
                None => hex::decode(&f.hex)?,
            },
        };
        if let Some(length) = f.bytes {
            check(b.len() as u64 == length, "SWAP_BUNDLE_MEMBER_LENGTH")?;
        }
        check(digest(&b) == f.sha256, "SWAP_BUNDLE_MEMBER_HASH")?;
        Ok(b)
    }
    fn validate(&self) -> Result<()> {
        check(
            self.schema == schema_for_pair(&self.pair)? || self.is_public() && self.pair == "eth",
            "SWAP_BUNDLE_SCHEMA",
        )?;
        check(self.files.len() <= self.file_limit(), "SWAP_BUNDLE_FILES")?;
        check(
            self.files.len()
                + usize::from(self.native_sidecar.is_some())
                + self.adapter_sidecar.as_ref().map_or(0, |s| s.files.len())
                <= self.file_limit(),
            "SWAP_BUNDLE_FILES",
        )?;
        if let Some(sidecar) = &self.adapter_sidecar {
            check(
                self.schema == ETH_SCHEMA
                    && self.pair == "eth"
                    && !self
                        .files
                        .iter()
                        .any(|f| f.name.starts_with("adapter/private/")),
                "SWAP_BUNDLE_ADAPTER_SIDECAR",
            )?;
            sidecar.validate()?;
        }
        if let Some(sidecar) = &self.native_sidecar {
            sidecar.validate()?;
            check(
                self.native_format == NativeFormat::Joint
                    && !self.files.iter().any(|f| f.name == "native/wallet.age"),
                "SWAP_BUNDLE_NATIVE_SIDECAR",
            )?;
        } else {
            if self.is_public() {
                check(
                    self.files.iter().any(|f| f.name == "native/wallet.age"),
                    "SWAP_BUNDLE_INCOMPLETE",
                )?;
            } else {
                self.get("native/wallet.age")?;
            }
        }
        let mut names = BTreeSet::new();
        let mut total = 0usize;
        for f in &self.files {
            check(
                self.member_allowed(&f.name) && names.insert(&f.name),
                "SWAP_BUNDLE_MEMBER",
            )?;
            check(
                f.hex.len().is_multiple_of(2)
                    && (self.is_public() || f.bytes.is_none() && f.source.is_none()),
                "SWAP_BUNDLE_ENCODING",
            )?;
            total = total
                .checked_add(f.hex.len() / 2)
                .ok_or("SWAP_BUNDLE_SIZE")?;
            check(self.is_public() || total <= MAX_BINARY, "SWAP_BUNDLE_SIZE")?;
            if !self.is_public()
                || f.name != "native/wallet.age" && !self.retained_objects.contains_key(&f.name)
            {
                self.get(&f.name)?;
            }
        }
        check(
            self.is_public() || self.retained_objects.is_empty(),
            "SWAP_BUNDLE_MEMBER",
        )?;
        check(
            self.is_public() || self.budget_files.is_empty(),
            "SWAP_BUNDLE_MEMBER",
        )?;
        for (relative, (name, hash, usage)) in &self.budget_files {
            check(
                !relative.is_empty()
                    && !Path::new(relative).is_absolute()
                    && Path::new(relative)
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "PUBLIC_RECOVERY_EXTERNAL_FILE_BINDING",
            )?;
            let file = self
                .files
                .iter()
                .find(|file| &file.name == name)
                .ok_or("PUBLIC_RECOVERY_EXTERNAL_FILE_BINDING")?;
            check(
                file.sha256 == *hash
                    && file.bytes == Some(usage.total_bytes()?)
                    && usage.files == 1,
                "PUBLIC_RECOVERY_EXTERNAL_FILE_BINDING",
            )?;
            usage.validate(cec_swap_core::public_store::WriteClass::EssentialRecovery)?;
        }

        for (name, (hash, usage)) in &self.retained_objects {
            let file = self
                .files
                .iter()
                .find(|file| &file.name == name)
                .ok_or("SWAP_BUNDLE_INCOMPLETE")?;
            usage.validate(cec_swap_core::public_store::WriteClass::EssentialRecovery)?;
            check(
                file.sha256 == *hash
                    && file.bytes == Some(usage.total_bytes()?)
                    && usage.files == 1
                    && [
                        usage.observation_bytes,
                        usage.snapshot_bytes,
                        usage.native_bytes,
                        usage.metadata_bytes,
                    ]
                    .into_iter()
                    .filter(|n| *n > 0)
                    .count()
                        == 1
                    && usage.snapshots == 0
                    && usage.observation_records == u64::from(usage.observation_bytes > 0)
                    && usage.audit_entries == 0,
                "PUBLIC_RECOVERY_OBJECT_BINDING",
            )?;
        }
        self.validate_history()?;
        for name in [
            "actor/public.json",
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
        if self.is_public() {
            check(
                self.files
                    .iter()
                    .any(|f| f.name.starts_with("engine/private/")),
                "SWAP_BUNDLE_INCOMPLETE",
            )?;
            let original_paths: BTreeMap<String, PathBuf> =
                serde_json::from_slice(&self.get("metadata/original-operation-paths.json")?)?;
            let mut names = BTreeSet::new();
            let operations: Vec<_> = self
                .files
                .iter()
                .filter_map(|file| file.name.strip_prefix("metadata/operations/"))
                .collect();
            check(
                operations.len() == original_paths.len(),
                "PUBLIC_RECOVERY_OPERATION_PATH",
            )?;
            for member in operations {
                let path = original_paths
                    .get(member)
                    .ok_or("PUBLIC_RECOVERY_OPERATION_PATH")?;
                let leaf = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("PUBLIC_RECOVERY_OPERATION_PATH")?;
                check(
                    path.is_absolute()
                        && path
                            .components()
                            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
                        && !leaf.is_empty()
                        && names.insert(leaf),
                    "PUBLIC_RECOVERY_OPERATION_PATH",
                )?;
            }
        } else {
            self.get("engine/archive.age")?;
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
                (prefix == "adapter/private/" && self.adapter_sidecar.is_some())
                    || self.files.iter().any(|f| f.name.starts_with(prefix)),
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
    fn export_public(
        &self,
        directory: &Path,
        keyring: &Path,
        budget: Option<&cec_swap_core::public_store::SharedRoleBudget>,
    ) -> Result<super::public_recovery::Counters> {
        use super::public_recovery::{Domain, Input, Source};
        check(self.is_public(), "PUBLIC_RECOVERY_SCHEMA")?;
        let mut metadata = serde_json::to_value(self)?;
        let rows = metadata["files"]
            .as_array_mut()
            .ok_or("PUBLIC_RECOVERY_METADATA")?;
        let allocations = budget
            .map(|b| b.allocations())
            .transpose()?
            .unwrap_or_default();
        let mut inputs = Vec::with_capacity(self.files.len());
        for (row, file) in rows.iter_mut().zip(&self.files) {
            let source = match &file.source {
                Some(p) => Source::File(p.clone()),
                None => Source::Bytes(self.get(&file.name)?),
            };
            let bytes = match &source {
                Source::File(p) => fs::metadata(p)?.len(),
                Source::Bytes(b) => b.len() as u64,
            };
            row["hex"] = json!("");
            row["bytes"] = json!(bytes);
            let allocated = allocations
                .iter()
                .find(|(_, sequence, hash, _)| *sequence > 0 && *hash == file.sha256)
                .map(|(_, _, _, usage)| usage);
            let object = self
                .retained_objects
                .get(&file.name)
                .map(|(_, usage)| usage);
            let domain = if let Some(u) = object {
                if u.observation_bytes > 0 {
                    Domain::ObservationObject
                } else if u.snapshot_bytes > 0 {
                    Domain::SnapshotObject
                } else if u.native_bytes > 0 {
                    Domain::Native
                } else {
                    Domain::Metadata
                }
            } else if let Some(u) = allocated {
                if u.files > 1 && u.snapshots == 0 {
                    // A RetainedObject ticket debits its metadata record plus
                    // the separately manifested exact evidence object.
                    Domain::Metadata
                } else if u.observation_records > 0 {
                    Domain::Observation
                } else if u.snapshots > 0 {
                    Domain::Snapshot
                } else {
                    Domain::Metadata
                }
            } else if file.name.starts_with("native/") {
                Domain::Native
            } else if file.name.starts_with("metadata/")
                || file.name.starts_with("budget/")
                || file.name.ends_with("identity.txt")
                || file.name.ends_with("current-head")
                || file.name.ends_with("writer.lock")
            {
                Domain::Metadata
            } else {
                Domain::Snapshot
            };
            let immutable = file
                .name
                .strip_prefix("native/keyring/")
                .is_some_and(|n| retained_head_hash(n).is_some() || retained_head_alias(n));
            inputs.push(Input {
                name: file.name.clone(),
                domain,
                source,
                mode: if immutable
                    || file
                        .source
                        .as_ref()
                        .is_some_and(|p| fs::metadata(p).is_ok_and(|m| m.mode() & 0o777 == 0o400))
                {
                    0o400
                } else {
                    0o600
                },
                expected_sha256: Some(file.sha256),
            });
        }
        if let Some(budget) = budget {
            super::public_recovery::export_with_budget(directory, keyring, metadata, inputs, budget)
        } else {
            super::public_recovery::export(directory, keyring, metadata, inputs)
        }
    }
    fn copy_original(&self, name: &str, destination: &Path) -> Result<()> {
        let f = self
            .files
            .iter()
            .find(|f| f.name == name)
            .ok_or("SWAP_BUNDLE_INCOMPLETE")?;
        let source = f.source.as_ref().ok_or("PUBLIC_RECOVERY_SOURCE")?;
        no_symlinks(source)?;
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000 | 0x800)
            .open(source)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(if fs::metadata(source)?.mode() & 0o777 == 0o400 {
                0o400
            } else {
                0o600
            })
            .custom_flags(0x20000 | 0x800)
            .open(destination)?;
        let mut sha = Sha256::new();
        let mut bytes = 0u64;
        let mut b = [0; 65536];
        loop {
            let n = input.read(&mut b)?;
            if n == 0 {
                break;
            }
            sha.update(&b[..n]);
            bytes = bytes.checked_add(n as u64).ok_or("SWAP_BUNDLE_SIZE")?;
            check(Some(bytes) <= f.bytes, "SWAP_BUNDLE_MEMBER_LENGTH")?;
            output.write_all(&b[..n])?;
        }
        check(
            Some(bytes) == f.bytes && <Hash>::from(sha.finalize()) == f.sha256,
            "SWAP_BUNDLE_MEMBER_HASH",
        )?;
        output.sync_all()?;
        File::open(destination.parent().ok_or("SWAP_BUNDLE_PARENT")?)?.sync_all()?;
        Ok(())
    }
    fn restore_directory(&self, prefix: &str, destination: &Path) -> Result<()> {
        new_dir(destination)?;
        for f in &self.files {
            if let Some(leaf) = f.name.strip_prefix(&format!("{prefix}/")) {
                check(!leaf.contains('/'), "SWAP_BUNDLE_MEMBER")?;
                if self.retained_objects.contains_key(&f.name) {
                    self.copy_original(&f.name, &destination.join(leaf))?;
                } else {
                    write_new(&destination.join(leaf), &self.get(&f.name)?)?;
                }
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
/// Count the complete retained native workspace while its original writer
/// lease is held. A portable archive does not replace the live file census.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NativeLiveCensus {
    pub(super) usage: cec_swap_core::public_store::Usage,
    pub(super) roots: Vec<(String, bool)>,
    pub(super) domains: BTreeMap<String, (u64, u64)>,
    pub(super) unique_file_inodes: u64,
}
fn native_live_census(
    role_root: &Path,
    native: &Value,
    verified_height: u64,
) -> Result<NativeLiveCensus> {
    use cec_swap_core::public_store::{NativeCensusDomain, NativeCensusRoot};
    let mut roots = Vec::new();
    for (field, domain) in [
        ("keyring_dir", NativeCensusDomain::Metadata),
        ("wallet_dir", NativeCensusDomain::Native),
        ("history_cache", NativeCensusDomain::Native),
        ("public_pages_v2", NativeCensusDomain::Native),
    ] {
        if field == "public_pages_v2" && native[field].is_null() {
            continue;
        }
        let path = native_path(native, field)?;
        let relative = path
            .strip_prefix(role_root)
            .map_err(|_| "PUBLIC_RECOVERY_RELATIVE_LAYOUT")?;
        check(
            !relative.as_os_str().is_empty()
                && relative
                    .components()
                    .all(|p| matches!(p, Component::Normal(_))),
            "PUBLIC_RECOVERY_RELATIVE_LAYOUT",
        )?;
        roots.push(NativeCensusRoot {
            member: relative
                .to_str()
                .ok_or("PUBLIC_RECOVERY_RELATIVE_LAYOUT")?
                .into(),
            domain,
        });
    }
    let measured = cec_swap_core::public_store::measure_live_native_census(
        role_root,
        &roots,
        verified_height,
    )?;
    Ok(NativeLiveCensus {
        usage: measured.usage,
        roots: measured
            .roots
            .into_iter()
            .map(|r| (r.member, r.domain == NativeCensusDomain::Metadata))
            .collect(),
        domains: measured.domains,
        unique_file_inodes: measured.unique_file_inodes,
    })
}
fn create_private_tree(root: &Path, directory: &Path) -> Result<()> {
    let relative = directory
        .strip_prefix(root)
        .map_err(|_| "PUBLIC_RECOVERY_RELATIVE_LAYOUT")?;
    let mut path = root.to_path_buf();
    for part in relative.components() {
        check(
            matches!(part, Component::Normal(_)),
            "PUBLIC_RECOVERY_RELATIVE_LAYOUT",
        )?;
        path.push(part);
        no_symlinks(&path)?;
        if !path.try_exists()? {
            new_dir(&path)?;
        }
        let m = fs::symlink_metadata(&path)?;
        check(
            m.is_dir() && m.mode() & 0o077 == 0 && m.uid() == fs::metadata("/proc/self")?.uid(),
            "PUBLIC_RECOVERY_PERMISSIONS",
        )?;
    }
    Ok(())
}
fn hash_private_file(path: &Path, expected: u64) -> Result<Hash> {
    no_symlinks(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)?;
    let m = file.metadata()?;
    check(
        m.is_file()
            && m.len() == expected
            && m.mode() & 0o077 == 0
            && m.uid() == fs::metadata("/proc/self")?.uid(),
        "PUBLIC_RECOVERY_EXTERNAL_FILE_CHANGED",
    )?;
    let mut sha = Sha256::new();
    let mut length = 0u64;
    let mut bytes = [0u8; 65536];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        length += n as u64;
        check(length <= expected, "PUBLIC_RECOVERY_EXTERNAL_FILE_CHANGED")?;
        sha.update(&bytes[..n]);
    }
    check(length == expected, "PUBLIC_RECOVERY_EXTERNAL_FILE_CHANGED")?;
    Ok(sha.finalize().into())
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

fn public_policy_for(
    a: &cec_swap_core::terms::Agreement,
) -> cec_swap_core::public_policy::PublicPolicy {
    cec_swap_core::public_policy::PublicPolicy {
        cec_genesis: a.cec_genesis,
        cec_network: a.cec_network,
        cec_configuration: a.cec_configuration,
        native_profile: a.native_profile,
        external: a.external.clone(),
    }
}
fn budget_paths(c: &ActorConfig) -> (PathBuf, PathBuf) {
    (
        c.directory.join("public-budget"),
        c.directory.join("public-budget-keyring"),
    )
}
enum EngineCapture {
    Local(SwapEngine),
    Public(cec_swap_core::engine::PublicRecoverySnapshot),
}
impl EngineCapture {
    fn list(&self) -> Result<Vec<Hash>> {
        Ok(match self {
            Self::Local(e) => e.list()?.into_iter().map(|status| status.swap_id).collect(),
            Self::Public(e) => e.swaps(),
        })
    }
    fn status(&self, id: Hash) -> Result<cec_swap_core::engine::Status> {
        Ok(match self {
            Self::Local(e) => e.status(id)?,
            Self::Public(e) => e.status(id)?,
        })
    }
    fn retained_objects(&self) -> Result<Vec<(String, Hash, cec_swap_core::public_store::Usage)>> {
        match self {
            Self::Local(_) => Ok(vec![]),
            Self::Public(e) => Ok(e.retained_object_members()?),
        }
    }
    fn export(&self, path: &Path) -> Result<()> {
        match self {
            Self::Local(e) => Ok(e.export_recovery(path)?),
            Self::Public(_) => Err("PUBLIC_RECOVERY_REQUIRES_V3".into()),
        }
    }
}
enum AdapterCapture {
    Local(EncryptedJournal),
    Public(cec_swap_eth::public_adapter::PublicAdapterPersistence),
}
impl AdapterCapture {
    fn retained_objects(&self) -> Result<Vec<(String, Hash, cec_swap_core::public_store::Usage)>> {
        match self {
            Self::Local(_) => Ok(vec![]),
            Self::Public(e) => Ok(e.retained_object_members()),
        }
    }
    fn check_current(&self) -> Result<()> {
        match self {
            Self::Local(j) => Ok(j.check_current()?),
            Self::Public(j) => Ok(cec_swap_eth::public_adapter::AdapterPersistence::check(j)?),
        }
    }
}

/// Capture the four current stores while every original writer lease is held.
/// Export request: {directory: new absolute private path, recovery_keyring: new
/// separate absolute path, operation_files: optional own retained requests}.
pub(super) fn export_bundle(
    config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
) -> Result<Value> {
    export_bundle_inner(config_path, c, request_path, false)
}
pub(super) fn export_public_bundle(
    config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
) -> Result<Value> {
    check(c.pair == "eth", "PUBLIC_RECOVERY_ETH_ONLY")?;
    if matches!(
        c.public_profile,
        Some(super::PublicExecutionProfile::Mainnet)
    ) {
        return Err(cec_swap_core::Error::ProductionDisabled.into());
    }
    export_bundle_inner(config_path, c, request_path, true)
}
fn export_bundle_inner(
    config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
    public_v3: bool,
) -> Result<Value> {
    let r = request(request_path)?;
    let capture_directory = if public_v3 {
        r.directory
            .parent()
            .ok_or("PUBLIC_RECOVERY_PARENT")?
            .join(format!(
                ".public-v3-capture-{}",
                hex::encode(super::random()?)
            ))
    } else {
        r.directory.clone()
    };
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
    let public_bytes = private_read(&c.directory.join("public.json"), MAX_CONFIG, true)?;
    let public: PublicActor = serde_json::from_slice(&public_bytes)?;
    check_actor_lane(c, &s, &public)?;
    let public_budget = if c.public_profile.is_some() {
        check(public_v3, "PUBLIC_RECOVERY_REQUIRES_V3")?;
        let (dir, keys) = budget_paths(c);
        Some(cec_swap_core::public_store::SharedRoleBudget::open(
            &c.run,
            &dir,
            &keys,
            cec_swap_core::public_policy::policy_digest(),
            cec_swap_core::public_store::RoleLease::acquire(
                cec_swap_core::public_policy::CHAIN_ID,
                public.eth_address.ok_or("PUBLIC_RECOVERY_SIGNER")?,
            )?,
            agreement,
        )?)
    } else {
        None
    };
    let engine = if let Some(budget) = &public_budget {
        EngineCapture::Public(SwapEngine::capture_public_recovery(
            &engine_dir,
            &engine_keys,
            public_policy_for(&q.terms),
            budget.clone(),
        )?)
    } else {
        EngineCapture::Local(SwapEngine::open(
            &engine_dir,
            &engine_keys,
            policy(&q.terms),
        )?)
    };
    check(
        engine.list()?.len() == 1 && engine.status(agreement)?.role == c.role,
        "SWAP_BUNDLE_ENGINE_SCOPE",
    )?;
    let (adapter, adapter_raw) = if let Some(budget) = &public_budget {
        let (journal, _) = cec_swap_eth::public_adapter::PublicAdapterPersistence::open(
            &stores[6],
            &stores[7],
            budget.clone(),
        )?;
        let raw = zeroize::Zeroizing::new(journal.recovery_bytes()?);
        (AdapterCapture::Public(journal), raw)
    } else {
        let (journal, raw) = EncryptedJournal::open(&stores[6], &stores[7])?;
        (AdapterCapture::Local(journal), raw)
    };
    let recovery: Value = serde_json::from_slice(&adapter_raw)?;
    check(
        recovery["agreement"] == serde_json::to_value(agreement)?,
        "SWAP_BUNDLE_ADAPTER_AGREEMENT",
    )?;
    check_adapter_lane(c, &public, q, &adapter_raw)?;
    let monitor = if let Some(budget) = &public_budget {
        let dir = c.directory.join("public-monitor");
        let keys = c.directory.join("public-monitor-keyring");
        if dir.try_exists()? || keys.try_exists()? {
            Some(cec_swap_eth::public_monitor::EncryptedMonitorStore::open(
                &dir,
                &keys,
                cec_swap_core::public_policy::policy_digest(),
                budget.clone(),
            )?)
        } else {
            None
        }
    } else {
        None
    };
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
    let inner_native = capture_directory.join("native.age");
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
            new_dir(&capture_directory)?;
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
    let native_live = if let (Some(budget), Some(protected)) = (&public_budget, &native_history) {
        let census = native_live_census(&c.run, &native, protected.height)?;
        // Retain a private diagnostic even when the measured original workspace
        // refuses admission/export. It contains aggregate counts, no key bytes.
        write_new(
            &capture_directory.join("native-live-census.json"),
            &serde_json::to_vec(&census)?,
        )?;
        if let NativeCapture::Joint(snapshot) = &mut native_capture {
            snapshot.check_current()?;
        }
        let roots: Vec<_> = census
            .roots
            .iter()
            .map(
                |(member, metadata)| cec_swap_core::public_store::NativeCensusRoot {
                    member: member.clone(),
                    domain: if *metadata {
                        cec_swap_core::public_store::NativeCensusDomain::Metadata
                    } else {
                        cec_swap_core::public_store::NativeCensusDomain::Native
                    },
                },
            )
            .collect();
        let binding = budget.native_census_binding(&q.terms, &roots)?;
        budget.observe_live_native_census(
            census.usage,
            binding,
            &roots,
            cec_swap_core::public_store::WriteClass::EssentialRecovery,
        )?;
        Some(census)
    } else {
        None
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
    if native_format == NativeFormat::Legacy && c.pair == "eth" {
        new_dir(&capture_directory)?;
    }
    let mut bundle = Bundle {
        schema: if public_v3 {
            PUBLIC_SCHEMA
        } else {
            schema_for_pair(&c.pair)?
        }
        .into(),
        role: c.role,
        pair: c.pair.clone(),
        agreement,
        observer_sha256: observer,
        native_format,
        native_history,
        native_sidecar: if native_format == NativeFormat::Joint && !public_v3 {
            Some(NativeSidecar::capture(&inner_native)?)
        } else {
            None
        },
        adapter_sidecar: if c.pair == "eth" && !public_v3 {
            Some(AdapterSidecar::capture(&stores[6], &r.directory)?)
        } else {
            None
        },
        retained_objects: BTreeMap::new(),
        budget_files: BTreeMap::new(),
        files: vec![],
    };
    for (prefix, objects) in [
        ("engine/private", engine.retained_objects()?),
        ("adapter/private", adapter.retained_objects()?),
    ] {
        for (name, hash, usage) in objects {
            check(
                bundle
                    .retained_objects
                    .insert(format!("{prefix}/{name}"), (hash, usage))
                    .is_none(),
                "PUBLIC_RECOVERY_OBJECT_DUPLICATE",
            )?;
        }
    }
    // Private keys are nested inside the outer standard encrypted vault only.
    bundle.add_directory("actor/private", &stores[0])?;
    bundle.add_directory("actor/keyring", &stores[1])?;
    bundle.push("actor/public.json".into(), public_bytes)?;
    if bundle.adapter_sidecar.is_none() {
        bundle.add_directory("adapter/private", &stores[6])?;
    }
    bundle.add_directory("adapter/keyring", &stores[7])?;
    bundle.add_directory("engine/keyring", &engine_keys)?;
    if public_budget.is_some() {
        let (dir, keys) = budget_paths(c);
        bundle.add_directory("budget/private", &dir)?;
        bundle.add_directory("budget/keyring", &keys)?;
        bundle.push(
            "metadata/public-policy.json".into(),
            serde_json::to_vec(&public_policy_for(&q.terms))?,
        )?;
        let adapter_state: cec_swap_eth::public_adapter::AdapterRecovery =
            serde_json::from_slice(&adapter_raw)?;
        bundle.push(
            "metadata/public-deployment.json".into(),
            serde_json::to_vec(&adapter_state.pins)?,
        )?;
    }
    if monitor.is_some() {
        bundle.add_directory("monitor/private", &c.directory.join("public-monitor"))?;
        bundle.add_directory(
            "monitor/keyring",
            &c.directory.join("public-monitor-keyring"),
        )?;
    }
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
    let mut original_operation_paths = BTreeMap::new();
    for (i, path) in r.operation_files.iter().enumerate() {
        if public_v3 {
            original_operation_paths.insert(format!("{i}.json"), path.clone());
        }
        let b = private_read(path, MAX_CONFIG, true)?;
        let op: Operation = serde_json::from_slice(&b)?;
        check(
            op.intent.is_some()
                && op.fault.is_none()
                && matches!(
                    op.action.as_str(),
                    "accept"
                        | "fund-cec"
                        | "fund-external"
                        | "claim"
                        | "refund"
                        | "withdraw"
                        | "withdraw-to"
                ),
            "SWAP_BUNDLE_OPERATION",
        )?;
        if public_v3 {
            if let Some(request) = &op.request {
                let destination = private_read(request, MAX_CONFIG, true)?;
                check(
                    op.action == "withdraw-to",
                    "PUBLIC_RECOVERY_OPERATION_REQUEST",
                )?;
                let value: Value = serde_json::from_slice(&destination)?;
                check(
                    value
                        .as_object()
                        .is_some_and(|o| o.len() == 1 && o.get("destination").is_some()),
                    "PUBLIC_RECOVERY_DESTINATION_REQUEST",
                )?;
                bundle.push(format!("metadata/destinations/{i}.json"), destination)?;
            }
        }
        bundle.push(format!("metadata/operations/{i}.json"), b)?;
    }
    if public_v3 {
        bundle.push(
            "metadata/original-operation-paths.json".into(),
            serde_json::to_vec(&original_operation_paths)?,
        )?;
    }
    // These inner archives stay encrypted. No decrypted snapshot is staged on disk.
    if native_format == NativeFormat::Legacy && c.pair != "eth" {
        new_dir(&capture_directory)?;
    }
    let inner_engine = capture_directory.join("engine.age");
    if let NativeCapture::Legacy(wallet) = &native_capture {
        wallet.export_journal(&inner_native)?;
    }
    if public_v3 {
        bundle.add_directory("engine/private", &engine_dir)?;
    } else {
        engine.export(&inner_engine)?;
    }
    if bundle.native_sidecar.is_none() {
        bundle.add_file("native/wallet.age", &inner_native, true)?;
    }
    if !public_v3 {
        bundle.add_file("engine/archive.age", &inner_engine, true)?;
    }
    if let Some(capture) = &history_capture {
        bundle.capture_history(capture)?;
    }
    if let Some(budget) = &public_budget {
        let (root, _, _) = budget.paths()?;
        for (relative, sequence, hash, usage) in budget.allocations()? {
            if sequence != 0 {
                continue;
            }
            let source = root.join(&relative);
            let name = if let Some(file) = bundle
                .files
                .iter()
                .find(|file| file.source.as_ref() == Some(&source) && file.sha256 == hash)
            {
                file.name.clone()
            } else {
                let name = format!("budget-retained/{relative}");
                check(
                    bundle
                        .retained_objects
                        .insert(name.clone(), (hash, usage))
                        .is_none(),
                    "PUBLIC_RECOVERY_OBJECT_DUPLICATE",
                )?;
                bundle.add_file(&name, &source, true)?;
                name
            };
            check(
                bundle
                    .budget_files
                    .insert(relative, (name, hash, usage))
                    .is_none(),
                "PUBLIC_RECOVERY_OBJECT_DUPLICATE",
            )?;
        }
    }
    if let Some(census) = &native_live {
        bundle.push(
            "metadata/native-live-census.json".into(),
            serde_json::to_vec(census)?,
        )?;
    }
    bundle.validate()?;
    actor.check_current()?;
    adapter.check_current()?;
    if let Some(sidecar) = &bundle.adapter_sidecar {
        sidecar.check_directory(&stores[6])?;
        sidecar.check_file(&r.directory)?;
    }
    engine.status(agreement)?;
    native_capture.check(&capture_directory, &native_keys, &bundle)?;
    if let Some(capture) = &history_capture {
        bundle.check_history_source(capture)?;
        native_capture.check(&capture_directory, &native_keys, &bundle)?;
    }
    if public_v3 {
        new_dir(&r.directory)?;
        if let Some(monitor) = &monitor {
            monitor.check_current()?;
        }
        let counters = bundle.export_public(
            &r.directory.join("v3"),
            &r.recovery_keyring,
            public_budget.as_ref(),
        )?;
        actor.check_current()?;
        adapter.check_current()?;
        engine.status(agreement)?;
        native_capture.check(&capture_directory, &native_keys, &bundle)?;
        if let Some(monitor) = &monitor {
            monitor.check_current()?;
        }
        if let Some(capture) = &history_capture {
            bundle.check_history_source(capture)?;
        }
        write_new(
            &r.directory.join("complete.json"),
            &serde_json::to_vec(
                &json!({"schema":PUBLIC_SCHEMA,"agreement":hex::encode(agreement)}),
            )?,
        )?;
        return Ok(
            json!({"state":"PUBLIC_V3_ROLE_BUNDLE_EXPORTED","schema":PUBLIC_SCHEMA,"role":c.role,"native_format":native_format,"counters":counters,"recovery_key_required":true,"public_execution_enabled":false}),
        );
    }
    let raw = serde_json::to_vec(&bundle)?;
    check(
        raw.len() <= cec_swap_core::store::MAX_PLAINTEXT,
        "SWAP_BUNDLE_SIZE",
    )?;
    let wrapping = EncryptedJournal::create(
        &r.directory.join("recovery-vault"),
        &r.recovery_keyring,
        bundle.schema.as_bytes(),
    )?;
    wrapping.export(&r.directory.join("bundle.age"), &raw)?;
    if let Some(sidecar) = &bundle.adapter_sidecar {
        sidecar.check_file(&r.directory)?;
    }
    if let Some(sidecar) = &bundle.native_sidecar {
        sidecar.check_file(&r.directory)?;
    }
    write_new(
        &r.directory.join("complete.json"),
        &serde_json::to_vec(&json!({
        "schema":bundle.schema,"archive_sha256":hex::encode(digest(&private_read(&r.directory.join("bundle.age"),
            cec_swap_core::store::MAX_PLAINTEXT + 1024*1024,true)?)),"agreement":hex::encode(agreement)}))?,
    )?;
    Ok(
        json!({"state":"PORTABLE_ROLE_BUNDLE_EXPORTED","schema":bundle.schema,"role":c.role,
        "native_format":native_format,"native_archive_sidecar":bundle.native_sidecar.as_ref().map(|s|s.name.as_str()),
        "recovery_key_required":true,"native_observer_included":false,"external_signer_references_only":c.pair=="base"}),
    )
}

/// Fresh private destinations only. The caller MUST reconcile through the actual
/// pair before returning restored status or allowing any financial action.
pub(super) fn import_bundle(
    config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
) -> Result<Value> {
    import_bundle_inner(config_path, c, request_path, false)
}
pub(super) fn import_public_bundle(
    config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
) -> Result<Value> {
    check(c.pair == "eth", "PUBLIC_RECOVERY_ETH_ONLY")?;
    if matches!(
        c.public_profile,
        Some(super::PublicExecutionProfile::Mainnet)
    ) {
        return Err(cec_swap_core::Error::ProductionDisabled.into());
    }
    import_bundle_inner(config_path, c, request_path, true)
}
fn import_bundle_inner(
    _config_path: &Path,
    c: &ActorConfig,
    request_path: &Path,
    public_v3: bool,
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
    let bundle: Bundle = if public_v3 {
        check(
            complete["schema"] == PUBLIC_SCHEMA,
            "PUBLIC_RECOVERY_SCHEMA",
        )?;
        let entries = private_entries_bounded(&r.directory, 3)?;
        let names: BTreeSet<_> = entries
            .iter()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        check(
            names == BTreeSet::from(["complete.json".to_string(), "v3".to_string()]),
            "PUBLIC_RECOVERY_EXTRA_OR_MISSING",
        )?;
        let parent = c.run.parent().ok_or("PUBLIC_RECOVERY_PARENT")?;
        let staging = parent.join(format!(".public-restore-{}", hex::encode(super::random()?)));
        let restored =
            super::public_recovery::import(&r.directory.join("v3"), &r.recovery_keyring, &staging)?;
        let mut bundle: Bundle = serde_json::from_value(restored.metadata)?;
        check(bundle.schema == PUBLIC_SCHEMA, "PUBLIC_RECOVERY_SCHEMA")?;
        let mut members = restored.files;
        let mut identities = restored.identities;
        for f in &mut bundle.files {
            check(
                f.hex.is_empty() && f.bytes.is_some(),
                "PUBLIC_RECOVERY_ENCODING",
            )?;
            if let Some(bytes) = identities.remove(&f.name) {
                f.identity = Some(bytes);
            } else {
                f.source = Some(members.remove(&f.name).ok_or("PUBLIC_RECOVERY_MEMBER")?);
            }
        }
        check(
            members.is_empty() && identities.is_empty(),
            "PUBLIC_RECOVERY_EXTRA_OR_MISSING",
        )?;
        bundle
    } else {
        check(
            complete["schema"] == schema_for_pair(&c.pair)?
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
        bundle
    };
    bundle.validate()?;
    check(complete["schema"] == bundle.schema, "SWAP_BUNDLE_SCHEMA")?;
    if let Some(sidecar) = &bundle.adapter_sidecar {
        sidecar.check_file(&r.directory)?;
    }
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
            && serde_json::to_value(source_config.public_profile)?
                == serde_json::to_value(c.public_profile)?
            && serde_json::to_value(&source_config.base_identity)?
                == serde_json::to_value(&c.base_identity)?
            && source_config.base_address == c.base_address
            && source_config.eth_identity == c.eth_identity
            && source_config.eth_address == c.eth_address,
        "SWAP_BUNDLE_NETWORK_SIGNER",
    )?;
    check(
        bundle.native_format == NativeFormat::for_actor(&source_config),
        "SWAP_BUNDLE_NATIVE_FORMAT",
    )?;
    if c.public_profile.is_some() {
        check(
            public_v3
                && source_config.directory.strip_prefix(&source_config.run)?
                    == c.directory.strip_prefix(&c.run)?,
            "PUBLIC_RECOVERY_RELATIVE_LAYOUT",
        )?;
        let recovered_policy: cec_swap_core::public_policy::PublicPolicy =
            serde_json::from_slice(&bundle.get("metadata/public-policy.json")?)?;
        recovered_policy.validate()?;
    }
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
    check_actor_lane(c, &state, &public)?;
    if c.public_profile.is_some() {
        check(
            bundle.get("metadata/public-policy.json")?
                == serde_json::to_vec(&public_policy_for(&q.terms))?,
            "PUBLIC_RECOVERY_POLICY_BINDING",
        )?;
    }
    bundle.restore_native_keyring(&native_keys)?;
    let native_archive = c.run.join("native-original.age");
    if let Some(sidecar) = &bundle.native_sidecar {
        sidecar.copy_fresh(&r.directory, &native_archive)?;
    } else if public_v3 {
        bundle.copy_original("native/wallet.age", &native_archive)?;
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
    if let Some(sidecar) = &bundle.adapter_sidecar {
        sidecar.restore(&r.directory, &c.directory.join("adapter"))?;
    } else {
        bundle.restore_directory("adapter/private", &c.directory.join("adapter"))?;
    }
    bundle.restore_directory("adapter/keyring", &c.directory.join("adapter-keyring"))?;
    let adapter = if c.public_profile.is_some() {
        None
    } else {
        let (adapter, adapter_raw) = EncryptedJournal::open(
            &c.directory.join("adapter"),
            &c.directory.join("adapter-keyring"),
        )?;
        let recovery: Value = serde_json::from_slice(&adapter_raw)?;
        check(
            recovery["agreement"] == serde_json::to_value(bundle.agreement)?,
            "SWAP_BUNDLE_ADAPTER_AGREEMENT",
        )?;
        check_adapter_lane(c, &public, q, &adapter_raw)?;
        Some(AdapterCapture::Local(adapter))
    };
    let engine = if public_v3 {
        bundle.restore_directory("engine/keyring", &engine_keys)?;
        bundle.restore_directory("engine/private", &engine_dir)?;
        if c.public_profile.is_some() {
            let (dir, keys) = budget_paths(c);
            bundle.restore_directory("budget/private", &dir)?;
            bundle.restore_directory("budget/keyring", &keys)?;
            if bundle
                .files
                .iter()
                .any(|f| f.name.starts_with("monitor/private/"))
            {
                bundle.restore_directory("monitor/private", &c.directory.join("public-monitor"))?;
                bundle.restore_directory(
                    "monitor/keyring",
                    &c.directory.join("public-monitor-keyring"),
                )?;
            }
            None
        } else {
            Some(EngineCapture::Local(SwapEngine::open(
                &engine_dir,
                &engine_keys,
                policy(&q.terms),
            )?))
        }
    } else {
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
        Some(EngineCapture::Local(engine))
    };
    if let Some(engine) = &engine {
        check(
            engine.list()?.len() == 1 && engine.status(bundle.agreement)?.role == c.role,
            "SWAP_BUNDLE_ENGINE_SCOPE",
        )?;
    }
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
    let history_destination =
        if c.public_profile.is_some() && bundle.native_format == NativeFormat::Joint {
            let original = PathBuf::from(
                native["history_cache"]
                    .as_str()
                    .ok_or("PUBLIC_RECOVERY_RELATIVE_LAYOUT")?,
            );
            let relative = original
                .strip_prefix(&source_config.run)
                .map_err(|_| "PUBLIC_RECOVERY_RELATIVE_LAYOUT")?;
            check(
                !relative.as_os_str().is_empty()
                    && relative
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "PUBLIC_RECOVERY_RELATIVE_LAYOUT",
            )?;
            c.run.join(relative)
        } else {
            c.run.join("history-recovery")
        };
    native["history_cache"] = json!(history_destination);
    if bundle.native_format == NativeFormat::Joint {
        if let Some(parent) = history_destination.parent() {
            create_private_tree(&c.run, parent)?;
        }
        bundle.restore_directory("native/history", &history_destination)?;
    }
    native["public_pages_v2"] = match bundle.native_format {
        NativeFormat::Legacy => Value::Null,
        NativeFormat::Joint if c.public_profile.is_some() => {
            let original = PathBuf::from(
                native["public_pages_v2"]
                    .as_str()
                    .ok_or("PUBLIC_RECOVERY_RELATIVE_LAYOUT")?,
            );
            let relative = original
                .strip_prefix(&source_config.run)
                .map_err(|_| "PUBLIC_RECOVERY_RELATIVE_LAYOUT")?;
            check(
                !relative.as_os_str().is_empty()
                    && relative
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "PUBLIC_RECOVERY_RELATIVE_LAYOUT",
            )?;
            let destination = c.run.join(relative);
            if let Some(parent) = destination.parent() {
                create_private_tree(&c.run, parent)?;
            }
            json!(destination)
        }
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
    let original_operation_paths: BTreeMap<String, PathBuf> = if public_v3 {
        serde_json::from_slice(&bundle.get("metadata/original-operation-paths.json")?)?
    } else {
        BTreeMap::new()
    };
    let mut restored_operation_names = BTreeSet::new();
    let mut operation_count = 0;
    for f in &bundle.files {
        if let Some(name) = f.name.strip_prefix("metadata/operations/") {
            operation_count += 1;
            let original = original_operation_paths.get(name);
            let leaf = if public_v3 {
                let path = original.ok_or("PUBLIC_RECOVERY_OPERATION_PATH")?;
                check(
                    path.is_absolute()
                        && path
                            .components()
                            .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
                    "PUBLIC_RECOVERY_OPERATION_PATH",
                )?;
                path.file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("PUBLIC_RECOVERY_OPERATION_PATH")?
            } else {
                name
            };
            check(
                !leaf.is_empty()
                    && leaf != "."
                    && leaf != ".."
                    && !leaf.contains('/')
                    && restored_operation_names.insert(leaf.to_owned()),
                "PUBLIC_RECOVERY_OPERATION_PATH",
            )?;
            write_new(&operations.join(leaf), &bundle.get(&f.name)?)?;
        }
    }
    check(
        !public_v3 || operation_count == original_operation_paths.len(),
        "PUBLIC_RECOVERY_OPERATION_PATH",
    )?;
    if public_v3 {
        let requests = c.run.join("recovered-destinations");
        new_dir(&requests)?;
        for f in &bundle.files {
            if let Some(name) = f.name.strip_prefix("metadata/destinations/") {
                write_new(&requests.join(name), &bundle.get(&f.name)?)?;
            }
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
    if let Some(adapter) = &adapter {
        adapter.check_current()?;
    }
    let mut public_state_digest = None;
    if c.public_profile.is_some() {
        for (relative, (name, hash, usage)) in &bundle.budget_files {
            let destination = c.run.join(relative);
            no_symlinks(&destination)?;
            if destination.try_exists()? {
                check(
                    hash_private_file(&destination, usage.total_bytes()?)? == *hash,
                    "PUBLIC_RECOVERY_EXTERNAL_FILE_CHANGED",
                )?;
            } else {
                create_private_tree(
                    &c.run,
                    destination.parent().ok_or("PUBLIC_RECOVERY_PARENT")?,
                )?;
                if bundle
                    .files
                    .iter()
                    .find(|file| &file.name == name)
                    .is_some_and(|file| file.source.is_some())
                {
                    bundle.copy_original(name, &destination)?;
                } else {
                    write_new(&destination, &bundle.get(name)?)?;
                }
            }
        }
        let (dir, keys) = budget_paths(c);
        let budget = cec_swap_core::public_store::SharedRoleBudget::open(
            &c.run,
            &dir,
            &keys,
            cec_swap_core::public_policy::policy_digest(),
            cec_swap_core::public_store::RoleLease::acquire(
                cec_swap_core::public_policy::CHAIN_ID,
                public.eth_address.ok_or("PUBLIC_RECOVERY_SIGNER")?,
            )?,
            bundle.agreement,
        )?;
        if bundle.native_format == NativeFormat::Joint {
            let captured: NativeLiveCensus =
                serde_json::from_slice(&bundle.get("metadata/native-live-census.json")?)?;
            captured
                .usage
                .validate(cec_swap_core::public_store::WriteClass::EssentialRecovery)?;
            check(
                captured.unique_file_inodes <= captured.usage.files
                    && Some(captured.usage.native_heights)
                        == bundle.native_history.map(|h| h.height),
                "PUBLIC_RECOVERY_NATIVE_CENSUS_BINDING",
            )?;
            let roots: Vec<_> = captured
                .roots
                .iter()
                .map(
                    |(member, metadata)| cec_swap_core::public_store::NativeCensusRoot {
                        member: member.clone(),
                        domain: if *metadata {
                            cec_swap_core::public_store::NativeCensusDomain::Metadata
                        } else {
                            cec_swap_core::public_store::NativeCensusDomain::Native
                        },
                    },
                )
                .collect();
            let binding = budget.native_census_binding(&q.terms, &roots)?;
            let (original_binding, original_roots, high_water) = budget
                .live_native_census()?
                .ok_or("PUBLIC_RECOVERY_NATIVE_CENSUS_BINDING")?;
            check(
                binding == original_binding
                    && roots == original_roots
                    && high_water.projected(captured.usage) == high_water,
                "PUBLIC_RECOVERY_NATIVE_CENSUS_BINDING",
            )?;
        }
        let expected_external: BTreeMap<_, _> = budget
            .allocations()?
            .into_iter()
            .filter(|(_, sequence, _, _)| *sequence == 0)
            .map(|(relative, _, hash, usage)| (relative, (hash, usage)))
            .collect();
        let supplied_external: BTreeMap<_, _> = bundle
            .budget_files
            .iter()
            .map(|(relative, (_, hash, usage))| (relative.clone(), (*hash, *usage)))
            .collect();
        check(
            expected_external == supplied_external,
            "PUBLIC_RECOVERY_EXTERNAL_FILE_BINDING",
        )?;
        let engine = SwapEngine::capture_public_recovery(
            &engine_dir,
            &engine_keys,
            public_policy_for(&q.terms),
            budget.clone(),
        )?;
        check(
            engine.swaps().len() == 1 && engine.status(bundle.agreement)?.role == c.role,
            "SWAP_BUNDLE_ENGINE_SCOPE",
        )?;
        public_state_digest = Some(hex::encode(engine.state_digest()?));
        let expected_engine: BTreeMap<_, _> = engine
            .retained_object_members()?
            .into_iter()
            .map(|(name, hash, usage)| (format!("engine/private/{name}"), (hash, usage)))
            .collect();
        check(
            expected_engine
                == bundle
                    .retained_objects
                    .iter()
                    .filter(|(name, _)| name.starts_with("engine/private/"))
                    .map(|(name, value)| (name.clone(), *value))
                    .collect(),
            "PUBLIC_RECOVERY_OBJECT_BINDING",
        )?;

        let (adapter, retained_headers) =
            cec_swap_eth::public_adapter::PublicAdapterPersistence::open(
                &c.directory.join("adapter"),
                &c.directory.join("adapter-keyring"),
                budget.clone(),
            )?;
        let expected_adapter: BTreeMap<_, _> = adapter
            .retained_object_members()
            .into_iter()
            .map(|(name, hash, usage)| (format!("adapter/private/{name}"), (hash, usage)))
            .collect();
        check(
            expected_adapter
                == bundle
                    .retained_objects
                    .iter()
                    .filter(|(name, _)| name.starts_with("adapter/private/"))
                    .map(|(name, value)| (name.clone(), *value))
                    .collect(),
            "PUBLIC_RECOVERY_OBJECT_BINDING",
        )?;
        let raw = adapter.recovery_bytes()?;
        check_adapter_lane(c, &public, q, &raw)?;
        let recovered: cec_swap_eth::public_adapter::AdapterRecovery =
            serde_json::from_slice(&raw)?;
        cec_swap_eth::public_adapter::restore_certificates(&recovered, &retained_headers)?;
        check(
            bundle.get("metadata/public-deployment.json")? == serde_json::to_vec(&recovered.pins)?,
            "PUBLIC_RECOVERY_DEPLOYMENT_BINDING",
        )?;
        if c.directory.join("public-monitor").try_exists()? {
            let monitor = cec_swap_eth::public_monitor::EncryptedMonitorStore::open(
                &c.directory.join("public-monitor"),
                &c.directory.join("public-monitor-keyring"),
                cec_swap_core::public_policy::policy_digest(),
                budget,
            )?;
            monitor.check_current()?;
        }
        engine.check_current()?;
    }
    if let Some(wallet) = &wallet {
        check(
            wallet.imported_swaps_uncertain(),
            "SWAP_BUNDLE_NATIVE_GUARD",
        )?;
    }
    write_new(
        &c.directory.join("restore-uncertain.json"),
        &serde_json::to_vec(&json!({
        "schema":bundle.schema,"agreement":hex::encode(bundle.agreement),"engine":if public_v3 {"AuthenticatedOriginalReadOnly"} else {"RestoreUncertain"},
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
        } else {"PORTABLE_ROLE_BUNDLE_IMPORTED_RECONCILIATION_REQUIRED"},"schema":bundle.schema,
        "native_format":bundle.native_format,"native_report":native_report,"native_history":native_history_report,
        "role":c.role,"native_disclosure_uncertain":true,"engine_disclosure":if public_v3 {"AuthenticatedOriginalReadOnly"} else {"RestoreUncertain"},"public_state_digest":public_state_digest,"public_execution_enabled":false}),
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
                eth_endpoint: None,
                eth_identity: None,
                eth_address: None,
                confirmations: 1,
                public_profile: None,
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
                    external_withdrawal_max: 0,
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
                eth_signing: None,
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
                eth_address: None,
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
        // Encrypted storage fixture only. No mock journal is funding, canonical
        // observation, an executed transaction, or a completed ETH withdrawal.
        fn eth(role: Role) -> Self {
            let mut f = Self::new();
            f.config.pair = "eth".into();
            f.config.role = role;
            f.config.eth_endpoint = Some("127.0.0.1:8545".parse().unwrap());
            let identity = cec_swap_eth::Identity {
                chain: 31337,
                genesis: [10; 32],
                escrow: [11; 20],
                escrow_code_hash: [12; 32],
                local_fixture: true,
            };
            f.config.eth_identity = Some(identity.clone());
            let cec_key = Secret::from_bytes([13; 32]);
            let external_key = Secret::from_bytes([14; 32]);
            let cec_address =
                cec_swap_base::transaction::address_for_key(cec_key.as_bytes()).unwrap();
            let external_address =
                cec_swap_base::transaction::address_for_key(external_key.as_bytes()).unwrap();
            let (key, address) = match role {
                Role::CecContributor => (cec_key, cec_address),
                Role::ExternalContributor => (external_key, external_address),
            };
            f.config.eth_address = Some(address);
            let mut terms = f.quote.terms.clone();
            terms.schema = 2;
            terms.external = ExternalNetwork::EthereumEth {
                chain_id: identity.chain,
                genesis: identity.genesis,
                contract: identity.escrow,
                bytecode: identity.escrow_code_hash,
                template: cec_swap_eth::domain(),
            };
            terms.external_min_receive = terms.external_gross;
            terms.external_claim_destination = cec_address.to_vec();
            terms.external_refund_destination = external_address.to_vec();
            terms.fees.external_withdrawal_max = 10;
            terms.deadlines =
                super::super::local_deadlines(false, terms.external_expiry, terms.cec_expiry)
                    .unwrap();
            f.quote = SignedAgreement::sign(
                terms,
                &SigningKey::from_bytes(&[1; 32]),
                &SigningKey::from_bytes(&[2; 32]),
            )
            .unwrap();
            let id = f.quote.verify().unwrap();
            if role == Role::ExternalContributor {
                for prefix in ["wallets", "keyrings"] {
                    fs::rename(
                        f.config.run.join(prefix).join("A"),
                        f.config.run.join(prefix).join("B"),
                    )
                    .unwrap();
                }
                let old_config = f.config.run.join("swap-wallet-A.json");
                let mut native: Value =
                    serde_json::from_slice(&private_read(&old_config, MAX_CONFIG, true).unwrap())
                        .unwrap();
                native["wallet_dir"] = json!(f.config.run.join("wallets/B"));
                native["keyring_dir"] = json!(f.config.run.join("keyrings/B"));
                write_new(
                    &f.config.wallet_config(),
                    &serde_json::to_vec(&native).unwrap(),
                )
                .unwrap();
            }
            let (mut actor, actor_raw) = EncryptedJournal::open(
                &f.config.directory.join("private"),
                &f.config.directory.join("keyring"),
            )
            .unwrap();
            let mut state: ActorState = serde_json::from_slice(&actor_raw).unwrap();
            state.eth_signing = Some(key);
            state.signing = Secret::from_bytes(match role {
                Role::CecContributor => [1; 32],
                Role::ExternalContributor => [2; 32],
            });
            state.quote = Some(f.quote.clone());
            if role == Role::ExternalContributor {
                state.secret = None;
                state.salt = None;
            }
            actor
                .append(actor.sequence(), &serde_json::to_vec(&state).unwrap())
                .unwrap();
            drop(actor);
            let mut public: PublicActor = serde_json::from_slice(
                &private_read(&f.config.directory.join("public.json"), MAX_CONFIG, true).unwrap(),
            )
            .unwrap();
            public.role = role;
            public.identity = SigningKey::from_bytes(state.signing.as_bytes())
                .verifying_key()
                .to_bytes();
            public.eth_address = Some(address);
            fs::write(
                f.config.directory.join("public.json"),
                serde_json::to_vec(&public).unwrap(),
            )
            .unwrap();
            let (mut engine, engine_raw) = EncryptedJournal::open(
                &f.config.directory.join("engine"),
                &f.config.directory.join("engine-keyring"),
            )
            .unwrap();
            let mut records: Value = serde_json::from_slice(&engine_raw).unwrap();
            records["schema"] = json!(2);
            records["records"][0][0] = json!(id);
            records["records"][0][1]["quote"] = json!(f.quote);
            records["records"][0][1]["private_commitment"] = json!(
                f.quote
                    .terms
                    .private_commitment(&Secret::from_bytes([8; 32]))
                    .unwrap()
            );
            records["records"][0][1]["role"] = json!(role);
            records["records"][0][1]["signers"] = json!(super::super::signers(&f.config));
            let resolution = match role {
                Role::CecContributor => cec_swap_core::adapter::ExternalResolution::Claim,
                Role::ExternalContributor => cec_swap_core::adapter::ExternalResolution::Refund,
            };
            let credit = cec_swap_core::adapter::LegState::WithdrawalCredit {
                locator: vec![16; 32],
                assurance: cec_swap_core::adapter::Assurance::LocalDevelopment,
                beneficiary: address,
                amount: f.quote.terms.external_gross,
                resolution,
                withdrawal: cec_swap_core::adapter::WithdrawalState::Failed {
                    locator: vec![17; 32],
                },
            };
            let cursor = cec_swap_core::adapter::Cursor {
                height: 1,
                block_hash: [18; 32],
                parent_hash: [19; 32],
                native_time: f.quote.terms.quote_expiry - 1,
                undo_digest: [20; 32],
            };
            // Structural storage fixture; these cursors provide no chain authority.
            records["records"][0][1]["observation"] = json!(cec_swap_core::adapter::Observation {
                agreement_digest: id,
                cec: cec_swap_core::adapter::LegState::Unknown,
                external: credit,
                cec_cursor: cursor.clone(),
                external_cursor: cursor,
                common_now_latest: f.quote.terms.quote_expiry - 1,
                observed_at: f.quote.terms.quote_expiry - 1,
                public_disclosure: None,
                assumption_failures: vec![],
            });
            engine
                .append(engine.sequence(), &serde_json::to_vec(&records).unwrap())
                .unwrap();
            drop(engine);
            let (mut adapter, _) = EncryptedJournal::open(
                &f.config.directory.join("adapter"),
                &f.config.directory.join("adapter-keyring"),
            )
            .unwrap();
            let terms = cec_swap_eth::Terms {
                funder: external_address,
                recipient: cec_address,
                refund_recipient: external_address,
                amount: f.quote.terms.external_gross,
                hashlock: f.quote.terms.hashlock,
                refund_at: f.quote.terms.external_expiry,
                nonce: f.quote.terms.nonce,
                offer: id,
            };
            let input =
                cec_swap_eth::withdraw_calldata(terms.id(identity.chain, identity.escrow), address);
            let plan = cec_swap_base::TransactionPlan {
                chain: identity.chain,
                signer: address,
                to: identity.escrow,
                value: 0,
                nonce: 17,
                calldata_digest: digest(&input),
                gas: 30_000,
                max_fee: 2,
                priority_fee: 1,
                l1_fee_cap: 0,
            };
            let payload = cec_swap_base::transaction::sign_local(
                &plan,
                &input,
                state.eth_signing.as_ref().unwrap().as_bytes(),
            )
            .unwrap();
            let effect = cec_swap_core::adapter::PreparedEffect {
                action: cec_swap_core::adapter::Action::WithdrawExternal {
                    destination: address,
                },
                agreement_digest: id,
                adapter_version: 1,
                payload_digest: digest(&payload),
                payload,
                signer: f.config.signer(),
                fee: 60_000,
                replacement_of: None,
            };
            let intent = hex::encode([21; 32]);
            let recovery = json!({"agreement":id,"identity":identity,"terms":terms,
                "signer":f.config.signer(),"signer_address":address,"signer_nonce_origin":0,"funding":([22;32]),
                "funding_proven":true,"nonces":{"pending":{"17":plan}},"scan_start":1,
                "disclosure":null,"prepared":{(intent):{"intent":([21;32]),"action":effect.action,
                "plan":plan,"input":input,"signed":effect,"replacement_of":null,
                "broadcast_attempted":true}}});
            adapter
                .append(adapter.sequence(), &serde_json::to_vec(&recovery).unwrap())
                .unwrap();
            drop(adapter);
            fs::write(&f.config_path, serde_json::to_vec(&f.config).unwrap()).unwrap();
            f
        }
        fn public_eth_history(role: Role, signed_history: bool) -> Self {
            use cec_swap_core::public_policy::*;
            use cec_swap_core::public_store::{PublicJournal, RoleLease, SharedRoleBudget, Usage};
            use cec_swap_eth::{
                public_account::{PublicAccount, PublicPreparation},
                public_adapter::{AdapterRecovery, PublicAdapterPersistence},
                public_evidence::DeploymentPins,
            };
            let mut f = Self::eth(role);
            f.config.public_profile = Some(super::super::PublicExecutionProfile::Sepolia);
            let mut identity = f.config.eth_identity.clone().unwrap();
            identity.chain = CHAIN_ID;
            identity.genesis = GENESIS;
            identity.escrow_code_hash = RUNTIME_HASH;
            identity.local_fixture = false;
            f.config.eth_identity = Some(identity.clone());
            let own_key = Secret::generate().unwrap();
            let peer_key = Secret::generate().unwrap();
            let address = cec_swap_base::transaction::address_for_key(own_key.as_bytes()).unwrap();
            let peer = cec_swap_base::transaction::address_for_key(peer_key.as_bytes()).unwrap();
            f.config.eth_address = Some(address);
            let mut terms = f.quote.terms.clone();
            terms.external = ExternalNetwork::EthereumEth {
                chain_id: CHAIN_ID,
                genesis: GENESIS,
                contract: identity.escrow,
                bytecode: RUNTIME_HASH,
                template: cec_swap_eth::domain(),
            };
            let t0 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let profile = deadline_profile(t0).unwrap();
            terms.external_expiry = profile.external_expiry;
            terms.cec_expiry = profile.cec_expiry;
            terms.cec_activation_cutoff = profile.activation;
            terms.cec_minimum_remaining = profile.minimum_remaining;
            terms.quote_expiry = profile.activation;
            terms.deadlines = profile.deadlines;
            terms.confirmation_policy = policy_digest();
            terms.fees.external_funding_max = ACTION_FEE[0];
            terms.fees.external_claim_max = ACTION_FEE[1];
            terms.fees.external_refund_max = ACTION_FEE[2];
            terms.fees.external_withdrawal_max = ACTION_FEE[3];
            terms.external_claim_destination = if role == Role::CecContributor {
                address
            } else {
                peer
            }
            .to_vec();
            terms.external_refund_destination = if role == Role::ExternalContributor {
                address
            } else {
                peer
            }
            .to_vec();
            f.quote = SignedAgreement::sign(
                terms,
                &SigningKey::from_bytes(&[1; 32]),
                &SigningKey::from_bytes(&[2; 32]),
            )
            .unwrap();
            let agreement = f.quote.verify().unwrap();
            public_policy_for(&f.quote.terms)
                .accepts(&f.quote.terms)
                .unwrap();
            let (mut actor, raw) = EncryptedJournal::open(
                &f.config.directory.join("private"),
                &f.config.directory.join("keyring"),
            )
            .unwrap();
            let mut state: ActorState = serde_json::from_slice(&raw).unwrap();
            state.quote = Some(f.quote.clone());
            state.eth_signing = Some(own_key.clone());
            actor
                .append(actor.sequence(), &serde_json::to_vec(&state).unwrap())
                .unwrap();
            drop(actor);
            let mut public: PublicActor = serde_json::from_slice(
                &private_read(&f.config.directory.join("public.json"), MAX_CONFIG, true).unwrap(),
            )
            .unwrap();
            public.eth_address = Some(address);
            fs::write(
                f.config.directory.join("public.json"),
                serde_json::to_vec(&public).unwrap(),
            )
            .unwrap();
            let (engine, raw) = EncryptedJournal::open(
                &f.config.directory.join("engine"),
                &f.config.directory.join("engine-keyring"),
            )
            .unwrap();
            let mut records: Value = serde_json::from_slice(&raw).unwrap();
            drop(engine);
            records["records"][0][0] = json!(agreement);
            records["records"][0][1]["quote"] = json!(f.quote);
            records["records"][0][1]["private_commitment"] = json!(
                f.quote
                    .terms
                    .private_commitment(&Secret::from_bytes([8; 32]))
                    .unwrap()
            );
            records["records"][0][1]["signers"] = json!(super::super::signers(&f.config));
            records["records"][0][1]["events"] = json!([]);
            records["records"][0][1]["observation"] = Value::Null;
            for name in ["engine", "engine-keyring", "adapter", "adapter-keyring"] {
                fs::rename(
                    f.config.directory.join(name),
                    f.root.join(format!("original-local-{name}")),
                )
                .unwrap();
            }
            let (dir, keys) = budget_paths(&f.config);
            let budget = SharedRoleBudget::create(
                &f.config.run,
                &dir,
                &keys,
                policy_digest(),
                Usage::default(),
                RoleLease::acquire(CHAIN_ID, address).unwrap(),
                agreement,
            )
            .unwrap();
            let evidence_dir = f.config.run.join("original-external-evidence");
            new_dir(&evidence_dir).unwrap();
            let evidence_file = evidence_dir.join("allocation.age");
            let evidence = age::encrypt(
                &age::x25519::Identity::generate().to_public(),
                b"retained immutable external evidence",
            )
            .unwrap();
            write_new(&evidence_file, &evidence).unwrap();
            budget
                .register_file(
                    &evidence_file,
                    Usage {
                        metadata_bytes: evidence.len() as u64,
                        files: 1,
                        ..Default::default()
                    },
                    cec_swap_core::public_store::WriteClass::EssentialRecovery,
                )
                .unwrap();
            let canonical_state = SwapEngine::canonicalize_public_recovery_state(
                &serde_json::to_vec(&records).unwrap(),
                &public_policy_for(&f.quote.terms),
            )
            .unwrap();
            let mut engine = PublicJournal::create(
                &f.config.directory.join("engine"),
                &f.config.directory.join("engine-keyring"),
                policy_digest(),
                &canonical_state,
                "PUBLIC_RECOVERY_FIXTURE_ENGINE",
                Usage::default(),
                budget.clone(),
            )
            .unwrap();
            let evidence_identity = age::x25519::Identity::generate();
            let evidence =
                age::encrypt(&evidence_identity.to_public(), &vec![73u8; 128 * 1024]).unwrap();
            write_new(
                &f.config.directory.join("engine/retained-observation.age"),
                &evidence,
            )
            .unwrap();
            engine
                .register_retained_file(
                    engine.sequence(),
                    "retained-observation.age",
                    digest(&evidence),
                    Usage {
                        observation_bytes: evidence.len() as u64,
                        observation_records: 1,
                        files: 1,
                        ..Default::default()
                    },
                    "PUBLIC_RECOVERY_FIXTURE_RETAINED_OBSERVATION",
                    cec_swap_core::public_store::WriteClass::EssentialRecovery,
                )
                .unwrap();
            drop(engine);
            let artifact: Value = serde_json::from_str(include_str!(
                "../../../contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"
            ))
            .unwrap();
            let pins = DeploymentPins {
                chain: CHAIN_ID,
                genesis: GENESIS,
                escrow: identity.escrow,
                deployment_transaction: [31; 32],
                deployment: cec_swap_eth::Header {
                    number: 1,
                    hash: [32; 32],
                    parent: [33; 32],
                    timestamp: t0,
                },
                creation_input: hex::decode(
                    artifact["creation"]
                        .as_str()
                        .unwrap()
                        .trim_start_matches("0x"),
                )
                .unwrap(),
                creation_value: 0,
                runtime: hex::decode(
                    artifact["runtime"]
                        .as_str()
                        .unwrap()
                        .trim_start_matches("0x"),
                )
                .unwrap(),
                build_provenance: digest(include_bytes!(
                    "../../../contracts/native-eth-swap/artifacts/build-provenance.json"
                )),
            };
            let eth_terms = cec_swap_eth::Terms {
                funder: f
                    .quote
                    .terms
                    .external_refund_destination
                    .as_slice()
                    .try_into()
                    .unwrap(),
                recipient: f
                    .quote
                    .terms
                    .external_claim_destination
                    .as_slice()
                    .try_into()
                    .unwrap(),
                refund_recipient: f
                    .quote
                    .terms
                    .external_refund_destination
                    .as_slice()
                    .try_into()
                    .unwrap(),
                amount: f.quote.terms.external_gross,
                hashlock: f.quote.terms.hashlock,
                refund_at: f.quote.terms.external_expiry,
                nonce: f.quote.terms.nonce,
                offer: agreement,
            };
            let mut account = PublicAccount::initialize(
                address,
                role,
                agreement,
                0,
                0,
                0,
                true,
                true,
                1_000_000_000_000_000_000,
                1_000_000_000_000_000_000,
                f.quote.terms.external_gross,
            )
            .unwrap();
            let input =
                cec_swap_eth::withdraw_calldata(eth_terms.id(CHAIN_ID, identity.escrow), address);
            let plan = cec_swap_base::TransactionPlan {
                chain: CHAIN_ID,
                signer: address,
                to: identity.escrow,
                value: 0,
                nonce: 0,
                calldata_digest: digest(&input),
                gas: GAS[3],
                max_fee: 1_000_000_000,
                priority_fee: 1_000_000_000,
                l1_fee_cap: 0,
            };
            account
                .allocate(
                    PublicPreparation {
                        intent: [41; 32],
                        action: cec_swap_core::adapter::Action::WithdrawExternal {
                            destination: address,
                        },
                        plan,
                        input,
                        signed: None,
                        replacement_of: None,
                        created_at: t0,
                        last_replacement_at: t0,
                        broadcast_attempts: 0,
                        possible_exposure: false,
                        retirement: false,
                        receipt: None,
                        historical_receipts: vec![],
                        finalized: false,
                    },
                    1_000_000_000_000_000_000,
                )
                .unwrap();
            let mut recovery = AdapterRecovery {
                schema: 2,
                policy: policy_digest(),
                agreement,
                pins,
                terms: eth_terms,
                account,
                signer: f.config.signer(),
                public_disclosure: None,
                funding: None,
                funding_proven: false,
                initial_provision_verified: true,
                accepted_finalized: None,
                quarantined: false,
                contradictions: vec![],
                finalized_progress_at: t0,
                retained_safety_high_water: t0,
                scan_next: 1,
                events: Default::default(),
                key: Some(own_key),
            };
            if signed_history {
                install_signed_maximum_history(&f.root, &mut recovery);
            }
            let adapter = PublicAdapterPersistence::create(
                &f.config.directory.join("adapter"),
                &f.config.directory.join("adapter-keyring"),
                &serde_json::to_vec(&recovery).unwrap(),
                Usage::default(),
                budget.clone(),
            )
            .unwrap();
            drop(adapter);
            drop(budget);
            fs::write(&f.config_path, serde_json::to_vec(&f.config).unwrap()).unwrap();
            f
        }
        fn destination(&self, label: &str) -> ActorConfig {
            let mut c = self.config.clone();
            c.run = self.root.join(label);
            c.directory = c.run.join("actor-A");
            c
        }
    }

    fn install_signed_maximum_history(
        root: &Path,
        recovery: &mut cec_swap_eth::public_adapter::AdapterRecovery,
    ) {
        use cec_swap_core::{adapter::Action, public_policy::GAS};
        use cec_swap_eth::{
            public_account::{PublicAccount, PublicPreparation},
            public_evidence::ReceiptCertificate,
        };
        let signer = PathBuf::from(
            std::env::var_os("CEC_PUBLIC_VECTOR_SIGNER").expect("frozen signer fixture required"),
        );
        no_symlinks(&signer).unwrap();
        let address = recovery.account.address;
        let role = recovery.account.role;
        let actions = if role == Role::CecContributor {
            vec![
                Action::ClaimExternal,
                Action::ClaimExternal,
                Action::WithdrawExternal {
                    destination: address,
                },
                Action::WithdrawExternal {
                    destination: address,
                },
            ]
        } else {
            vec![
                Action::FundExternal,
                Action::FundExternal,
                Action::RefundExternal,
                Action::RefundExternal,
                Action::WithdrawExternal {
                    destination: address,
                },
                Action::WithdrawExternal {
                    destination: address,
                },
            ]
        };
        let mut requests = Vec::new();
        let id = recovery
            .terms
            .id(cec_swap_core::public_policy::CHAIN_ID, recovery.pins.escrow);
        for (nonce, action) in actions.iter().enumerate() {
            let (input, value, index) = match action {
                Action::FundExternal => (recovery.terms.fund_calldata(), recovery.terms.amount, 0),
                Action::ClaimExternal => {
                    (cec_swap_base::claim_calldata(id, &[7; 32]).unwrap(), 0, 1)
                }
                Action::RefundExternal => (cec_swap_base::refund_calldata(id), 0, 2),
                Action::WithdrawExternal { destination } => {
                    (cec_swap_eth::withdraw_calldata(id, *destination), 0, 3)
                }
                _ => unreachable!(),
            };
            let mut fee = 2_000_000_000u128;
            let mut priority = 1_000_000_000u128;
            for _version in 0..4 {
                let plan = cec_swap_base::TransactionPlan {
                    chain: cec_swap_core::public_policy::CHAIN_ID,
                    signer: address,
                    to: recovery.pins.escrow,
                    value,
                    nonce: nonce as u64,
                    calldata_digest: digest(&input),
                    gas: GAS[index],
                    max_fee: fee,
                    priority_fee: priority,
                    l1_fee_cap: 0,
                };
                requests.push(json!({"plan":plan,"input":input}));
                fee = (fee * 1125).div_ceil(1000);
                priority = (priority * 1125).div_ceil(1000);
            }
        }
        let request = root.join("private-signature-request.json");
        let output = root.join("private-signature-output.json");
        write_new(
            &request,
            &serde_json::to_vec(
                &json!({"key":recovery.key.as_ref().unwrap().as_bytes(),"plans":requests}),
            )
            .unwrap(),
        )
        .unwrap();
        let result = std::process::Command::new(signer)
            .arg("transaction::tests::emit_public_policy_signature_vectors")
            .arg("--exact")
            .env("CEC_PUBLIC_VECTOR_REQUEST", &request)
            .env("CEC_PUBLIC_VECTOR_OUTPUT", &output)
            .output()
            .unwrap();
        assert!(result.status.success(), "private signing fixture failed");
        let output: Value =
            serde_json::from_slice(&private_read(&output, 1024 * 1024, true).unwrap()).unwrap();
        let rows = output["plans"].as_array().unwrap();
        assert_eq!(rows.len(), actions.len() * 4);
        let balance = 1_000_000_000_000_000_000;
        let mut account = PublicAccount::initialize(
            address,
            role,
            recovery.agreement,
            0,
            0,
            0,
            true,
            true,
            balance,
            balance,
            recovery.terms.amount,
        )
        .unwrap();
        let mut receipts = BTreeMap::new();
        for (nonce, action) in actions.iter().enumerate() {
            let mut previous = None;
            for version in 0..4 {
                let row = &rows[nonce * 4 + version];
                let plan = serde_json::from_value(row["plan"].clone()).unwrap();
                let input: Vec<u8> = serde_json::from_value(row["input"].clone()).unwrap();
                let signed: Vec<u8> = serde_json::from_value(row["signed"].clone()).unwrap();
                cec_swap_base::transaction::verify_signed(&signed, &plan, &input).unwrap();
                let intent = digest(
                    &[
                        b"public-v3-signed-role-history".as_slice(),
                        &[nonce as u8, version as u8],
                    ]
                    .concat(),
                );
                let replacement_of = previous.and_then(|old| {
                    account
                        .prepared
                        .get(&hex::encode(old))
                        .and_then(PublicPreparation::transaction)
                });
                let now = recovery.finalized_progress_at + 60 * version as u64;
                let p = PublicPreparation {
                    intent,
                    action: *action,
                    plan,
                    input,
                    signed: Some(signed),
                    replacement_of,
                    created_at: recovery.finalized_progress_at,
                    last_replacement_at: now,
                    broadcast_attempts: 1,
                    possible_exposure: *action == Action::ClaimExternal,
                    retirement: false,
                    receipt: None,
                    historical_receipts: vec![],
                    finalized: false,
                };
                if let Some(old) = previous {
                    account.replace(old, p, balance, now, false).unwrap();
                } else {
                    account.allocate(p, balance).unwrap();
                }
                previous = Some(intent);
            }
            // Bound synthetic certificates exercise nonce accounting only. They
            // make no public inclusion or financial acceptance claim.
            if nonce + 1 < actions.len() {
                let tx = account.prepared[&hex::encode(previous.unwrap())]
                    .transaction()
                    .unwrap();
                receipts.insert(
                    tx,
                    ReceiptCertificate {
                        transaction: tx,
                        block: recovery.pins.deployment.clone(),
                        success: false,
                        gas_used: 21000,
                        effective_gas_price: 1_000_000_000,
                        logs: vec![],
                    },
                );
                account
                    .synchronize(
                        nonce as u64 + 1,
                        nonce as u64 + 1,
                        nonce as u64 + 1,
                        receipts.clone(),
                        vec![],
                    )
                    .unwrap();
            }
        }
        account.validate_restore().unwrap();
        recovery.account = account;
    }

    #[test]
    fn public_v3_live_native_census_counts_alias_paths_and_refuses_symlinks() {
        let f = Fixture::new();
        let root = f.root.join("live-census");
        new_dir(&root).unwrap();
        for name in ["wallet", "keys", "history", "pages"] {
            new_dir(&root.join(name)).unwrap();
        }
        write_new(&root.join("wallet/native"), b"native").unwrap();
        write_new(&root.join("keys/identity.txt"), b"key").unwrap();
        write_new(&root.join("history/block-1.json"), b"hist").unwrap();
        write_new(&root.join("pages/object"), b"0123456789").unwrap();
        fs::hard_link(root.join("pages/object"), root.join("pages/alias")).unwrap();
        let config = json!({"wallet_dir":root.join("wallet"),"keyring_dir":root.join("keys"),"history_cache":root.join("history"),"public_pages_v2":root.join("pages")});
        let census = native_live_census(&root, &config, 8).unwrap();
        assert_eq!(census.usage.files, 5);
        assert_eq!(census.unique_file_inodes, 4);
        assert_eq!(census.usage.native_bytes, 30);
        assert_eq!(census.usage.metadata_bytes, 3);
        assert_eq!(census.usage.native_heights, 8);
        std::os::unix::fs::symlink(root.join("pages/object"), root.join("pages/substitution"))
            .unwrap();
        assert!(native_live_census(&root, &config, 8).is_err());
    }
    #[test]
    #[ignore = "explicit original protected native workspace census; CEC_PUBLIC_NATIVE_CENSUS_CONFIG required"]
    fn public_v3_original_native_live_census_refuses_shared_budget_before_export() {
        use cec_swap_core::public_store::{
            NativeCensusDomain, NativeCensusRoot, RoleLease, SharedRoleBudget, WriteClass,
        };
        let config = PathBuf::from(
            std::env::var_os("CEC_PUBLIC_NATIVE_CENSUS_CONFIG").expect("native config required"),
        );
        let root = config.parent().unwrap();
        let native: Value =
            serde_json::from_slice(&private_read(&config, MAX_CONFIG, true).unwrap()).unwrap();
        let output = root.parent().unwrap().join(format!(
            "native-live-census-{}",
            hex::encode(super::super::random().unwrap())
        ));
        new_dir(&output).unwrap();
        let env = RuntimeEnvironment::load(&config).unwrap();
        let archive = output.join("original-native.archive");
        let mut snapshot = env
            .export_archive_locked(
                &config,
                &archive,
                Instant::now() + Duration::from_secs(1800),
            )
            .unwrap();
        let census = native_live_census(root, &native, snapshot.report().verified_height).unwrap();
        snapshot.check_current().unwrap();
        write_new(
            &output.join("native-live-census.json"),
            &serde_json::to_vec(&census).unwrap(),
        )
        .unwrap();
        assert!(census.usage.files > 131072);
        assert_eq!(census.usage.native_heights, 11520);
        let dir = root.join("role-budget");
        let keys = root.join("role-budget-keyring");
        // Read only the original role tuple from the committed encrypted entry.
        // SharedRoleBudget::open below authenticates its actual budget domain
        // and every historical link; the legacy engine reader must not be used.
        let anchor = private_read(&keys.join("current-head"), 4096, true).unwrap();
        let prefix = b"CEC-SWAP-JOURNAL-HEAD-v1\0";
        assert_eq!(anchor.len(), prefix.len() + 40);
        assert!(anchor.starts_with(prefix));
        let committed: Hash = anchor[prefix.len() + 8..].try_into().unwrap();
        let cipher = private_read(
            &dir.join(format!("{}.age", hex::encode(committed))),
            16 * 1024 * 1024,
            true,
        )
        .unwrap();
        assert_eq!(digest(&cipher), committed);
        let identity_bytes =
            zeroize::Zeroizing::new(private_read(&keys.join("identity.txt"), 256, true).unwrap());
        let identity: age::x25519::Identity = std::str::from_utf8(&identity_bytes)
            .unwrap()
            .parse()
            .unwrap();
        let mut raw = zeroize::Zeroizing::new(Vec::new());
        age::Decryptor::new_buffered(&cipher[..])
            .unwrap()
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .unwrap()
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .unwrap();
        assert!(raw.len() <= 16 * 1024 * 1024);
        let entry: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(entry["domain"], "CEC-ETH-PUBLIC-BUDGET-v1");
        let payload: zeroize::Zeroizing<Vec<u8>> =
            zeroize::Zeroizing::new(serde_json::from_value(entry["payload"].clone()).unwrap());
        let record: Value = serde_json::from_slice(&payload).unwrap();
        let account = serde_json::from_value(record["address"].clone()).unwrap();
        let agreement = serde_json::from_value(record["agreement"].clone()).unwrap();
        let budget = SharedRoleBudget::open(
            root,
            &dir,
            &keys,
            cec_swap_core::public_policy::policy_digest(),
            RoleLease::acquire(cec_swap_core::public_policy::CHAIN_ID, account).unwrap(),
            agreement,
        )
        .unwrap();
        let before = budget.usage().unwrap();
        let head = private_read(&keys.join("current-head"), 4096, true).unwrap();
        let roots: Vec<_> = census
            .roots
            .iter()
            .map(|(member, metadata)| NativeCensusRoot {
                member: member.clone(),
                domain: if *metadata {
                    NativeCensusDomain::Metadata
                } else {
                    NativeCensusDomain::Native
                },
            })
            .collect();
        let binding = digest(
            &serde_json::to_vec(&(
                agreement,
                account,
                cec_swap_core::public_policy::policy_digest(),
                env.validated_genesis().ledger().genesis_hash(),
                &census.roots,
            ))
            .unwrap(),
        );
        let census_error = budget
            .observe_live_native_census(
                census.usage,
                binding,
                &roots,
                WriteClass::EssentialRecovery,
            )
            .unwrap_err();
        // The retained native-only slice labeled its keyring members Native;
        // public recovery labels keyrings Metadata. Preserve that original
        // ledger and report the domain refusal separately from quota refusal.
        assert!(matches!(
            census_error,
            cec_swap_core::Error::Terms | cec_swap_core::Error::Limit
        ));
        assert!(matches!(
            budget.export_preflight(census.usage),
            Err(cec_swap_core::Error::Limit)
        ));
        assert!(before == budget.usage().unwrap());
        assert_eq!(
            head,
            private_read(&keys.join("current-head"), 4096, true).unwrap()
        );
        snapshot.check_current().unwrap();
        // A fresh identity isolates the normative Metadata classification from
        // the historical native-only ledger's Native-keyring classification.
        // Neither path permits exposure or alters the original authority.
        let fresh_address =
            cec_swap_base::transaction::address_for_key(Secret::generate().unwrap().as_bytes())
                .unwrap();
        let fresh_role =
            RoleLease::acquire(cec_swap_core::public_policy::CHAIN_ID, fresh_address).unwrap();
        let terms_fixture = Fixture::public_eth_history(Role::CecContributor, false);
        let mut fresh_terms = terms_fixture.quote.terms.clone();
        let ledger = env.validated_genesis().ledger();
        fresh_terms.cec_genesis = ledger.genesis_hash();
        fresh_terms.cec_network = ledger.context().network;
        fresh_terms.cec_configuration = ledger.context().config;
        fresh_terms.native_profile = ledger.context().profile;
        fresh_terms.external_claim_destination = fresh_address.to_vec();
        let fresh_quote = SignedAgreement::sign(
            fresh_terms,
            &SigningKey::from_bytes(&[1; 32]),
            &SigningKey::from_bytes(&[2; 32]),
        )
        .unwrap();
        public_policy_for(&fresh_quote.terms)
            .accepts(&fresh_quote.terms)
            .unwrap();
        let fresh_agreement = fresh_quote.verify().unwrap();
        let forecast_dir = root.join(format!(
            "native-forecast-refused-{}",
            hex::encode(super::super::random().unwrap())
        ));
        let forecast_keys = root.join(format!(
            "native-forecast-refused-keys-{}",
            hex::encode(super::super::random().unwrap())
        ));
        assert!(matches!(
            SharedRoleBudget::create(
                root,
                &forecast_dir,
                &forecast_keys,
                cec_swap_core::public_policy::policy_digest(),
                census.usage,
                fresh_role.clone(),
                fresh_agreement
            ),
            Err(cec_swap_core::Error::Limit)
        ));
        assert!(!forecast_dir.exists() && !forecast_keys.exists());
        let fresh_dir = root.join(format!(
            "native-census-ledger-{}",
            hex::encode(super::super::random().unwrap())
        ));
        let fresh_keys = root.join(format!(
            "native-census-ledger-keys-{}",
            hex::encode(super::super::random().unwrap())
        ));
        // This empty recovery-only test ledger measures the same retained roots;
        // it grants no engine permit and performs no funding/nonce preparation.
        let fresh = SharedRoleBudget::create(
            root,
            &fresh_dir,
            &fresh_keys,
            cec_swap_core::public_policy::policy_digest(),
            Default::default(),
            fresh_role,
            fresh_agreement,
        )
        .unwrap();
        let fresh_before = fresh.usage().unwrap();
        let fresh_head = private_read(&fresh_keys.join("current-head"), 4096, true).unwrap();
        let fresh_binding = fresh
            .native_census_binding(&fresh_quote.terms, &roots)
            .unwrap();
        assert!(matches!(
            fresh.observe_live_native_census(
                census.usage,
                fresh_binding,
                &roots,
                WriteClass::EssentialRecovery
            ),
            Err(cec_swap_core::Error::Limit)
        ));
        assert!(fresh_before == fresh.usage().unwrap());
        assert_eq!(
            fresh_head,
            private_read(&fresh_keys.join("current-head"), 4096, true).unwrap()
        );
        let report = json!({"schema":"cec-public-native-live-census-refusal-v1","status":"BLOCKED_REVIEWED_FILE_QUOTA","policy":cec_swap_core::public_policy::policy_digest(),"native_census":census,"prior_authenticated_budget":before,"native_census_record_refusal":census_error.to_string(),"export_preflight_refusal":"SWAP_LIMIT","fresh_original_census_forecast_refusal":"SWAP_LIMIT","fresh_correctly_classified_census_refusal":"SWAP_LIMIT","exposure_or_nonce_preparation":false,"verified_height":snapshot.report().verified_height,"private_generation":snapshot.report().private_generation,"archive_bytes":fs::metadata(&archive).unwrap().len(),"original_budget_head_unchanged":true,"original_state_reset":false,"complete_role_export_started":false});
        write_new(
            &output.join("measurement.json"),
            &serde_json::to_vec(&report).unwrap(),
        )
        .unwrap();
        println!(
            "PUBLIC_V3_NATIVE_LIVE_CENSUS_REFUSAL {}",
            output.join("measurement.json").display()
        );
    }
    #[test]
    fn public_v3_both_roles_restore_public_v2_journals_nonce_intents_and_budget_without_source() {
        restore_public_roles(false);
    }
    #[test]
    #[ignore = "explicit maximum valid signed history; frozen CEC_PUBLIC_VECTOR_SIGNER test executable required"]
    fn public_v3_maximum_signed_role_histories_restore_without_source() {
        assert!(std::env::var_os("CEC_PUBLIC_VECTOR_SIGNER").is_some());
        restore_public_roles(true);
    }
    fn restore_public_roles(signed_history: bool) {
        for role in [Role::CecContributor, Role::ExternalContributor] {
            let f = Fixture::public_eth_history(role, signed_history);
            let request_path = f.root.join("public-v3-request.json");
            let directory = f.root.join("public-v3-bundle");
            let operation_path = f.root.join("original-public-withdrawal.json");
            let operation_bytes =
                serde_json::to_vec(&json!({"action":"withdraw", "intent":vec![41; 32]})).unwrap();
            write_new(&operation_path, &operation_bytes).unwrap();
            write_new(&request_path,&serde_json::to_vec(&json!({"directory":directory,"recovery_keyring":f.root.join("public-v3-keyring"),"operation_files":[operation_path]})).unwrap()).unwrap();
            let original_evidence = private_read(
                &f.config.directory.join("engine/retained-observation.age"),
                1024 * 1024,
                true,
            )
            .unwrap();
            let original_key = super::super::state(&f.config)
                .unwrap()
                .1
                .eth_signing
                .unwrap();
            let original_engine = private_read(
                &f.config.directory.join("engine-keyring/current-head"),
                4096,
                true,
            )
            .unwrap();
            let original_adapter = private_read(
                &f.config.directory.join("adapter-keyring/current-head"),
                4096,
                true,
            )
            .unwrap();
            let original_budget = private_read(
                &f.config
                    .directory
                    .join("public-budget-keyring/current-head"),
                4096,
                true,
            )
            .unwrap();
            let exported = super::super::run(
                &f.config_path,
                Operation {
                    action: "export-public-bundle".into(),
                    request: Some(request_path.clone()),
                    output: None,
                    intent: None,
                    transaction: None,
                    fault: None,
                },
            )
            .unwrap();
            assert_eq!(exported["schema"], PUBLIC_SCHEMA);
            fs::rename(
                &f.config.directory,
                f.root.join("public-original-actor-unavailable"),
            )
            .unwrap();
            fs::rename(
                f.config.run.join("wallets"),
                f.root.join("public-original-wallet-unavailable"),
            )
            .unwrap();
            fs::rename(
                f.config.run.join("keyrings"),
                f.root.join("public-original-native-keyring-unavailable"),
            )
            .unwrap();
            fs::rename(
                f.config.run.join("original-external-evidence"),
                f.root.join("public-original-external-evidence-unavailable"),
            )
            .unwrap();
            let target = f.destination("public-v3-restored");
            let config = f.root.join("public-restored-config.json");
            write_new(&config, &serde_json::to_vec(&target).unwrap()).unwrap();
            let import_request = f.root.join("public-import-request.json");
            write_new(&import_request, &serde_json::to_vec(&json!({"directory":directory, "recovery_keyring":f.root.join("public-v3-keyring")})).unwrap()).unwrap();
            let imported = super::super::run(
                &config,
                Operation {
                    action: "import-public-bundle".into(),
                    request: Some(import_request),
                    output: None,
                    intent: None,
                    transaction: None,
                    fault: None,
                },
            )
            .unwrap();
            assert_eq!(imported["schema"], PUBLIC_SCHEMA);
            assert!(imported["public_state_digest"].is_string());
            assert!(
                target
                    .run
                    .join("original-external-evidence/allocation.age")
                    .is_file()
            );
            assert_eq!(
                imported["engine_disclosure"],
                "AuthenticatedOriginalReadOnly"
            );
            assert_eq!(
                original_evidence,
                private_read(
                    &target.directory.join("engine/retained-observation.age"),
                    1024 * 1024,
                    true
                )
                .unwrap()
            );
            assert!(
                original_key.as_bytes()
                    == super::super::state(&target)
                        .unwrap()
                        .1
                        .eth_signing
                        .unwrap()
                        .as_bytes(),
                "original software EOA key changed"
            );
            if signed_history {
                let (dir, keys) = budget_paths(&target);
                let budget = cec_swap_core::public_store::SharedRoleBudget::open(
                    &target.run,
                    &dir,
                    &keys,
                    cec_swap_core::public_policy::policy_digest(),
                    cec_swap_core::public_store::RoleLease::acquire(
                        cec_swap_core::public_policy::CHAIN_ID,
                        target.eth_address.unwrap(),
                    )
                    .unwrap(),
                    f.quote.verify().unwrap(),
                )
                .unwrap();
                let (adapter, headers) =
                    cec_swap_eth::public_adapter::PublicAdapterPersistence::open(
                        &target.directory.join("adapter"),
                        &target.directory.join("adapter-keyring"),
                        budget,
                    )
                    .unwrap();
                let recovered: cec_swap_eth::public_adapter::AdapterRecovery =
                    serde_json::from_slice(&adapter.recovery_bytes().unwrap()).unwrap();
                cec_swap_eth::public_adapter::restore_certificates(&recovered, &headers).unwrap();
                let maximum = if role == Role::CecContributor { 16 } else { 24 };
                assert_eq!(recovered.account.prepared.len(), maximum);
                assert_eq!(
                    recovered
                        .account
                        .prepared
                        .values()
                        .map(|p| p.plan.nonce)
                        .collect::<BTreeSet<_>>()
                        .len(),
                    maximum / 4
                );
                for p in recovered.account.prepared.values() {
                    cec_swap_base::transaction::verify_signed(
                        p.signed.as_ref().unwrap(),
                        &p.plan,
                        &p.input,
                    )
                    .unwrap();
                }
                let mut over = recovered.account.clone();
                let template = over.prepared.values().next().unwrap().clone();
                for i in over.prepared.len()..33 {
                    let mut extra = template.clone();
                    extra.intent = [i as u8; 32];
                    over.prepared.insert(hex::encode(extra.intent), extra);
                }
                assert!(over.validate_restore().is_err());
                println!(
                    "PUBLIC_V3_SIGNED_ROLE_HISTORY {{\"role\":\"{}\",\"nonces\":{},\"versions\":{},\"signed_verified\":{},\"source_unavailable\":true,\"receipt_evidence\":\"synthetic_component\"}}",
                    if role == Role::CecContributor {
                        "A"
                    } else {
                        "B"
                    },
                    maximum / 4,
                    maximum,
                    maximum
                );
            }

            assert_eq!(
                original_engine,
                private_read(
                    &target.directory.join("engine-keyring/current-head"),
                    4096,
                    true
                )
                .unwrap()
            );
            assert_eq!(
                original_adapter,
                private_read(
                    &target.directory.join("adapter-keyring/current-head"),
                    4096,
                    true
                )
                .unwrap()
            );
            assert_eq!(
                original_budget,
                private_read(
                    &target.directory.join("public-budget-keyring/current-head"),
                    4096,
                    true
                )
                .unwrap()
            );
            let retained_path = target.run.join("original-external-evidence/allocation.age");
            let missing_hold = f.root.join("held-retained-allocation.age");
            fs::rename(&retained_path, &missing_hold).unwrap();
            let missing_request = f.root.join("missing-allocation-request.json");
            write_new(&missing_request, &serde_json::to_vec(&json!({"directory":f.root.join("missing-allocation-refused"),"recovery_keyring":f.root.join("missing-allocation-refused-key")})).unwrap()).unwrap();
            assert!(export_public_bundle(&config, &target, &missing_request).is_err());
            assert!(!f.root.join("missing-allocation-refused").exists());
            fs::rename(&missing_hold, &retained_path).unwrap();
            let retained_bytes = private_read(&retained_path, 1024 * 1024, true).unwrap();
            let mut corrupted = retained_bytes.clone();
            corrupted[0] ^= 1;
            fs::write(&retained_path, &corrupted).unwrap();
            assert!(export_public_bundle(&config, &target, &missing_request).is_err());
            assert!(!f.root.join("missing-allocation-refused").exists());
            fs::write(&retained_path, &retained_bytes).unwrap();
            let head_path = target.directory.join("engine-keyring/current-head");
            fs::write(&head_path, &original_adapter).unwrap();
            let cross_request = f.root.join("cross-store-request.json");
            write_new(&cross_request, &serde_json::to_vec(&json!({"directory":f.root.join("cross-store-refused"),"recovery_keyring":f.root.join("cross-store-refused-key")})).unwrap()).unwrap();
            assert!(export_public_bundle(&config, &target, &cross_request).is_err());
            assert!(!f.root.join("cross-store-refused").exists());
            fs::write(&head_path, &original_engine).unwrap();
            let error = super::super::run(
                &config,
                Operation {
                    action: "fund-external".into(),
                    request: None,
                    output: None,
                    intent: Some([46; 32]),
                    transaction: None,
                    fault: None,
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "SWAP_PRODUCTION_DISABLED");
        }
    }

    #[test]
    fn public_v3_role_bundle_restores_original_engine_heads_without_source() {
        for role in [Role::CecContributor, Role::ExternalContributor] {
            let f = Fixture::eth(role);
            let request_path = f.root.join("v3-request.json");
            let directory = f.root.join("v3-bundle");
            write_new(
                &request_path,
                &serde_json::to_vec(
                    &json!({"directory":directory,"recovery_keyring":f.root.join("v3-keyring")}),
                )
                .unwrap(),
            )
            .unwrap();
            let before = private_read(
                &f.config.directory.join("engine-keyring/current-head"),
                4096,
                true,
            )
            .unwrap();
            let (_, raw) = EncryptedJournal::open(
                &f.config.directory.join("adapter"),
                &f.config.directory.join("adapter-keyring"),
            )
            .unwrap();
            let result = export_public_bundle(&f.config_path, &f.config, &request_path).unwrap();
            assert_eq!(result["schema"], PUBLIC_SCHEMA);
            fs::rename(
                &f.config.directory,
                f.root.join("original-actor-unavailable"),
            )
            .unwrap();
            fs::rename(
                f.config.run.join("wallets"),
                f.root.join("original-wallet-unavailable"),
            )
            .unwrap();
            fs::rename(
                f.config.run.join("keyrings"),
                f.root.join("original-native-keys-unavailable"),
            )
            .unwrap();
            let target = f.destination("v3-restored");
            let restored = import_public_bundle(&f.config_path, &target, &request_path).unwrap();
            assert_eq!(restored["schema"], PUBLIC_SCHEMA);
            assert_eq!(
                before,
                private_read(
                    &target.directory.join("engine-keyring/current-head"),
                    4096,
                    true
                )
                .unwrap()
            );
            let (_, restored_raw) = EncryptedJournal::open(
                &target.directory.join("adapter"),
                &target.directory.join("adapter-keyring"),
            )
            .unwrap();
            assert!(&*raw == &*restored_raw, "original adapter bytes changed");
            let (_, state) = super::super::state(&target).unwrap();
            assert!(state.eth_signing.is_some());
        }
    }

    #[test]
    fn eth_encrypted_archive_restores_both_role_keys_pending_bytes_and_unpaid_credit_without_source()
     {
        for role in [Role::CecContributor, Role::ExternalContributor] {
            let f = Fixture::eth(role);
            let req = f.export("eth-bundle");
            let request = request(&req).unwrap();
            let raw = EncryptedJournal::read_archive(
                &request.recovery_keyring,
                &request.directory.join("bundle.age"),
            )
            .unwrap();
            let mut bundle: Bundle = serde_json::from_slice(&raw).unwrap();
            assert_eq!(bundle.schema, ETH_SCHEMA);
            bundle.schema = SCHEMA.into();
            assert!(bundle.validate().is_err());
            let (_, original_actor) = super::super::state(&f.config).unwrap();
            let original_key = original_actor.eth_signing.unwrap();
            let (_, original_adapter) = EncryptedJournal::open(
                &f.config.directory.join("adapter"),
                &f.config.directory.join("adapter-keyring"),
            )
            .unwrap();
            // Original process/stores are unavailable; only encrypted bundle,
            // separate recovery keyring and pinned public observer remain.
            fs::rename(&f.config.run, f.root.join("unavailable-source")).unwrap();
            let c = f.destination("restored-eth");
            let result = import_bundle(&f.config_path, &c, &req).unwrap();
            assert_eq!(result["schema"], ETH_SCHEMA);
            assert_eq!(result["engine_disclosure"], "RestoreUncertain");
            let (_, restored_actor) = super::super::state(&c).unwrap();
            assert_eq!(
                restored_actor.eth_signing.unwrap().as_bytes(),
                original_key.as_bytes()
            );
            let (_, adapter_bytes) = EncryptedJournal::open(
                &c.directory.join("adapter"),
                &c.directory.join("adapter-keyring"),
            )
            .unwrap();
            let restored: Value = serde_json::from_slice(&adapter_bytes).unwrap();
            assert_eq!(adapter_bytes, original_adapter);
            assert_eq!(restored["nonces"]["pending"]["17"]["nonce"], 17);
            let preparation = &restored["prepared"][hex::encode([21; 32])];
            assert_eq!(preparation["broadcast_attempted"], true);
            assert!(
                !preparation["signed"]["payload"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            // The original authenticated encrypted archive retains the observed
            // credit. Imported live state remains uncertain until chain rescan.
            let engine_bytes = EncryptedJournal::read_archive(
                &c.directory.join("engine-source-keyring"),
                &c.directory.join("engine-original.age"),
            )
            .unwrap();
            let original_engine: Value = serde_json::from_slice(&engine_bytes).unwrap();
            let credit =
                &original_engine["records"][0][1]["observation"]["external"]["WithdrawalCredit"];
            assert_eq!(credit["amount"], 1000);
            assert_eq!(credit["beneficiary"], json!(c.eth_address.unwrap()));
            assert!(credit["withdrawal"]["Failed"]["locator"].is_array());
        }
    }

    #[test]
    fn adapter_sidecar_streams_real_encrypted_history_above_failed_native_run_size() {
        let f = Fixture::new();
        let source = f.root.join("large-adapter-journal");
        let keys = f.root.join("large-adapter-keyring");
        // Standard encrypted journal transport fixture, not native chain evidence.
        // 435 immutable objects match the failed run census; ciphertext exceeds
        // its measured 6,676,757 bytes without raising the outer JSON/vault cap.
        let payload = vec![7u8; 7500];
        let mut journal = EncryptedJournal::create(&source, &keys, &payload).unwrap();
        for _ in 1..435 {
            journal.append(journal.sequence(), &payload).unwrap();
        }
        let head = journal.head();
        let sequence = journal.sequence();
        let archive = f.root.join("large-adapter-export");
        new_dir(&archive).unwrap();
        let sidecar = AdapterSidecar::capture(&source, &archive).unwrap();
        assert_eq!(sidecar.files.len(), 435);
        let bytes: u64 = sidecar.files.iter().map(|m| m.bytes).sum();
        assert!(bytes >= 6_676_757 && bytes > MAX_BINARY as u64);
        assert!(bytes <= MAX_NATIVE_ARCHIVE);
        assert!(serde_json::to_vec(&sidecar).unwrap().len() < MAX_CONFIG);
        sidecar.check_file(&archive).unwrap();
        let destination = f.root.join("large-adapter-restored");
        sidecar.restore(&archive, &destination).unwrap();
        assert!(sidecar.restore(&archive, &destination).is_err());
        drop(journal);
        let (restored, raw) = EncryptedJournal::open(&destination, &keys).unwrap();
        assert_eq!(raw.as_slice(), payload);
        assert_eq!(restored.head(), head);
        assert_eq!(restored.sequence(), sequence);
        drop(restored);
        let mut duplicate = sidecar.clone();
        duplicate.files.push(duplicate.files[0].clone());
        assert!(duplicate.validate().is_err());
        let mut overflow = sidecar.clone();
        overflow.files[0].bytes = MAX_NATIVE_ARCHIVE;
        assert!(overflow.validate().is_err());
        let mut oversized_census = sidecar.clone();
        oversized_census.files = vec![sidecar.files[0].clone(); MAX_FILES + 1];
        assert!(oversized_census.validate().is_err());
        let mut traversal = sidecar.clone();
        traversal.files[0].name = "../escaped.age".into();
        assert!(traversal.validate().is_err());
        let extra = archive
            .join(ADAPTER_SIDECAR)
            .join(format!("{}.age", hex::encode([255; 32])));
        write_new(&extra, &[1]).unwrap();
        assert!(sidecar.check_file(&archive).is_err());
        fs::remove_file(&extra).unwrap();
        let subdirectory = archive.join(ADAPTER_SIDECAR).join("unexpected-directory");
        new_dir(&subdirectory).unwrap();
        assert!(sidecar.check_file(&archive).is_err());
        fs::remove_dir(&subdirectory).unwrap();
        let object = archive.join(ADAPTER_SIDECAR).join(&sidecar.files[0].name);
        let held = f.root.join("held-sidecar-object");
        fs::rename(&object, &held).unwrap();
        assert!(sidecar.check_file(&archive).is_err());
        symlink(&held, &object).unwrap();
        assert!(sidecar.check_file(&archive).is_err());
        fs::remove_file(&object).unwrap();
        fs::rename(&held, &object).unwrap();
        fs::set_permissions(&object, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(sidecar.check_file(&archive).is_err());
        fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&object)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        assert!(sidecar.check_file(&archive).is_err());
        let refused = f.root.join("corrupt-sidecar-refused");
        assert!(sidecar.restore(&archive, &refused).is_err());
        assert!(!refused.exists());
    }

    #[test]
    fn adapter_sidecar_rejects_aggregate_oversize_and_ambiguous_bundle_members() {
        let f = Fixture::eth(Role::CecContributor);
        let source = f.root.join("adapter-over-limit-source");
        new_dir(&source).unwrap();
        for value in [31u8, 32] {
            let path = source.join(format!("{}.age", hex::encode([value; 32])));
            write_new(&path, &[1]).unwrap();
            OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(MAX_NATIVE_ARCHIVE / 2 + 1)
                .unwrap();
        }
        let archive = f.root.join("adapter-over-limit-export");
        new_dir(&archive).unwrap();
        assert!(AdapterSidecar::capture(&source, &archive).is_err());
        assert!(!archive.join(ADAPTER_SIDECAR).exists());
        let captured = f.export("bounded-sidecar");
        let r = request(&captured).unwrap();
        let raw =
            EncryptedJournal::read_archive(&r.recovery_keyring, &r.directory.join("bundle.age"))
                .unwrap();
        let mut combined: Bundle = serde_json::from_slice(&raw).unwrap();
        combined.adapter_sidecar.as_mut().unwrap().files = (0u64..MAX_FILES as u64)
            .map(|value| NativeSidecar {
                name: format!("{}.age", hex::encode(digest(&value.to_be_bytes()))),
                bytes: 1,
                sha256: [1; 32],
            })
            .collect();
        combined
            .adapter_sidecar
            .as_ref()
            .unwrap()
            .validate()
            .unwrap();
        assert!(combined.validate().is_err()); // Combined inline + sidecar census.
        let mut overlap: Bundle = serde_json::from_slice(&raw).unwrap();
        overlap
            .push(
                format!("adapter/private/{}.age", hex::encode([33; 32])),
                vec![1],
            )
            .unwrap();
        assert!(overlap.validate().is_err());
        let mut legacy: Bundle = serde_json::from_slice(&raw).unwrap();
        legacy.schema = SCHEMA.into();
        legacy.pair = "btc".into();
        assert!(legacy.validate().is_err());
    }

    #[test]
    fn original_inline_eth_v2_archive_still_restores_without_sidecar_reinterpretation() {
        let f = Fixture::eth(Role::ExternalContributor);
        let captured = f.export("sidecar-v2");
        let r = request(&captured).unwrap();
        let raw =
            EncryptedJournal::read_archive(&r.recovery_keyring, &r.directory.join("bundle.age"))
                .unwrap();
        let mut inline: Bundle = serde_json::from_slice(&raw).unwrap();
        let sidecar = inline.adapter_sidecar.take().unwrap();
        for member in &sidecar.files {
            inline
                .add_file(
                    &format!("adapter/private/{}", member.name),
                    &r.directory.join(ADAPTER_SIDECAR).join(&member.name),
                    true,
                )
                .unwrap();
        }
        inline.validate().unwrap();
        let old_wire = serde_json::to_value(&inline).unwrap();
        assert!(old_wire.get("adapter_sidecar").is_none());
        let old_directory = f.root.join("original-inline-v2");
        new_dir(&old_directory).unwrap();
        let old_keys = f.root.join("original-inline-v2-recovery-keyring");
        let wrapping = EncryptedJournal::create(
            &old_directory.join("recovery-vault"),
            &old_keys,
            ETH_SCHEMA.as_bytes(),
        )
        .unwrap();
        wrapping
            .export(
                &old_directory.join("bundle.age"),
                &serde_json::to_vec(&old_wire).unwrap(),
            )
            .unwrap();
        drop(wrapping);
        write_new(
            &old_directory.join("complete.json"),
            &serde_json::to_vec(&json!({
                "schema":ETH_SCHEMA,"agreement":hex::encode(inline.agreement),
                "archive_sha256":hex::encode(digest(&private_read(&old_directory.join("bundle.age"),
                    cec_swap_core::store::MAX_PLAINTEXT + 1024*1024, true).unwrap()))
            }))
            .unwrap(),
        )
        .unwrap();
        let request_path = f.root.join("original-inline-v2-import.json");
        write_new(
            &request_path,
            &serde_json::to_vec(&json!({
                "directory":old_directory,"recovery_keyring":old_keys
            }))
            .unwrap(),
        )
        .unwrap();
        fs::rename(&f.config.run, f.root.join("inline-v2-source-unavailable")).unwrap();
        let destination = f.destination("inline-v2-restored");
        let result = import_bundle(&f.config_path, &destination, &request_path).unwrap();
        assert_eq!(result["schema"], ETH_SCHEMA);
        let (_, state) = super::super::state(&destination).unwrap();
        assert_eq!(state.quote.unwrap().verify().unwrap(), inline.agreement);
        assert!(state.eth_signing.is_some());
    }

    #[test]
    fn eth_bundle_rejects_key_address_role_lane_and_network_substitution() {
        let f = Fixture::eth(Role::CecContributor);
        let (_, state) = super::super::state(&f.config).unwrap();
        let public: PublicActor = serde_json::from_slice(
            &private_read(&f.config.directory.join("public.json"), MAX_CONFIG, true).unwrap(),
        )
        .unwrap();
        check_actor_lane(&f.config, &state, &public).unwrap();
        let mut wrong_state = state.clone();
        wrong_state.eth_signing = None;
        assert!(check_actor_lane(&f.config, &wrong_state, &public).is_err());
        wrong_state.eth_signing = Some(Secret::from_bytes([15; 32]));
        assert!(check_actor_lane(&f.config, &wrong_state, &public).is_err());
        for field in ["genesis", "escrow", "escrow_code_hash"] {
            let mut wrong = f.config.clone();
            let identity = wrong.eth_identity.as_mut().unwrap();
            match field {
                "genesis" => identity.genesis[0] ^= 1,
                "escrow" => identity.escrow[0] ^= 1,
                _ => identity.escrow_code_hash[0] ^= 1,
            }
            assert!(check_actor_lane(&wrong, &state, &public).is_err());
        }
        let mut wrong = f.config.clone();
        wrong.role = Role::ExternalContributor;
        assert!(check_actor_lane(&wrong, &state, &public).is_err());
        wrong = f.config.clone();
        wrong.pair = "base".into();
        assert!(check_actor_lane(&wrong, &state, &public).is_err());
        wrong = f.config.clone();
        wrong.eth_identity.as_mut().unwrap().local_fixture = false;
        assert!(check_actor_lane(&wrong, &state, &public).is_err());
        wrong = f.config.clone();
        wrong.eth_endpoint = Some("192.0.2.1:8545".parse().unwrap());
        assert!(check_actor_lane(&wrong, &state, &public).is_err());
        let (_, raw) = EncryptedJournal::open(
            &f.config.directory.join("adapter"),
            &f.config.directory.join("adapter-keyring"),
        )
        .unwrap();
        check_adapter_lane(&f.config, &public, &f.quote, &raw).unwrap();
        let original: Value = serde_json::from_slice(&raw).unwrap();
        for field in ["identity", "signer", "terms", "nonce", "value", "payload"] {
            let mut altered = original.clone();
            let intent = hex::encode([21; 32]);
            match field {
                "identity" => altered["identity"]["genesis"][0] = json!(99),
                "signer" => altered["signer_address"][0] = json!(99),
                "terms" => altered["terms"]["refund_recipient"][0] = json!(99),
                "nonce" => altered["prepared"][&intent]["plan"]["nonce"] = json!(18),
                "value" => altered["prepared"][&intent]["plan"]["value"] = json!(1),
                _ => altered["prepared"][&intent]["signed"]["payload"][0] = json!(1),
            }
            assert!(
                check_adapter_lane(
                    &f.config,
                    &public,
                    &f.quote,
                    &serde_json::to_vec(&altered).unwrap(),
                )
                .is_err(),
                "altered {field} must fail before export/import reconciliation"
            );
        }
        let request = f.export("network-bound");
        wrong = f.destination("wrong-network-import");
        wrong.eth_identity.as_mut().unwrap().genesis[0] ^= 1;
        assert!(import_bundle(&f.config_path, &wrong, &request).is_err());
        assert!(!wrong.run.exists());
    }

    #[test]
    fn legacy_base_archive_restores_without_eth_fields_or_schema_reinterpretation() {
        let mut f = Fixture::new();
        f.config.pair = "base".into();
        f.config.base_endpoint = Some("127.0.0.1:8545".parse().unwrap());
        f.config.base_address = Some([23; 20]);
        let identity = cec_swap_base::Identity {
            chain: 31337,
            token: [24; 20],
            escrow: [25; 20],
            token_code_hash: [26; 32],
            escrow_code_hash: [27; 32],
            implementation: None,
            local_fixture: true,
        };
        f.config.base_identity = Some(identity.clone());
        let mut terms = f.quote.terms.clone();
        terms.external = ExternalNetwork::BaseUsdc {
            chain_id: identity.chain,
            token: identity.token,
            contract: identity.escrow,
            bytecode: identity.escrow_code_hash,
            template: cec_swap_base::code_hash(b"CEC-BASE-USDC-SWAP-V1"),
        };
        terms.external_claim_destination = [23; 20].to_vec();
        terms.external_refund_destination = [28; 20].to_vec();
        terms.deadlines =
            super::super::local_deadlines(false, terms.external_expiry, terms.cec_expiry).unwrap();
        f.quote = SignedAgreement::sign(
            terms,
            &SigningKey::from_bytes(&[1; 32]),
            &SigningKey::from_bytes(&[2; 32]),
        )
        .unwrap();
        let id = f.quote.verify().unwrap();
        let (mut actor, raw) = super::super::state(&f.config).unwrap();
        let mut state: ActorState = raw;
        state.quote = Some(f.quote.clone());
        let old_state = serde_json::to_value(&state).unwrap();
        assert!(old_state.get("eth_signing").is_none());
        actor
            .append(actor.sequence(), &serde_json::to_vec(&old_state).unwrap())
            .unwrap();
        drop(actor);
        let public_path = f.config.directory.join("public.json");
        let mut public: PublicActor =
            serde_json::from_slice(&private_read(&public_path, MAX_CONFIG, true).unwrap()).unwrap();
        public.base_address = f.config.base_address;
        assert!(
            serde_json::to_value(&public)
                .unwrap()
                .get("eth_address")
                .is_none()
        );
        fs::write(public_path, serde_json::to_vec(&public).unwrap()).unwrap();
        let (mut engine, raw) = EncryptedJournal::open(
            &f.config.directory.join("engine"),
            &f.config.directory.join("engine-keyring"),
        )
        .unwrap();
        let mut records: Value = serde_json::from_slice(&raw).unwrap();
        records["records"][0][0] = json!(id);
        records["records"][0][1]["quote"] = json!(f.quote);
        records["records"][0][1]["private_commitment"] = json!(
            f.quote
                .terms
                .private_commitment(&Secret::from_bytes([8; 32]))
                .unwrap()
        );
        records["records"][0][1]["signers"] = json!(super::super::signers(&f.config));
        engine
            .append(engine.sequence(), &serde_json::to_vec(&records).unwrap())
            .unwrap();
        drop(engine);
        let (mut adapter, raw) = EncryptedJournal::open(
            &f.config.directory.join("adapter"),
            &f.config.directory.join("adapter-keyring"),
        )
        .unwrap();
        let mut recovery: Value = serde_json::from_slice(&raw).unwrap();
        recovery["agreement"] = json!(id);
        adapter
            .append(adapter.sequence(), &serde_json::to_vec(&recovery).unwrap())
            .unwrap();
        drop(adapter);
        let config = serde_json::to_value(&f.config).unwrap();
        assert!(config.get("eth_identity").is_none());
        assert!(config.get("eth_endpoint").is_none());
        assert!(config.get("eth_address").is_none());
        fs::write(&f.config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let request_path = f.export("legacy-base");
        let request = request(&request_path).unwrap();
        let raw = EncryptedJournal::read_archive(
            &request.recovery_keyring,
            &request.directory.join("bundle.age"),
        )
        .unwrap();
        let mut bundle: Bundle = serde_json::from_slice(&raw).unwrap();
        assert_eq!(bundle.schema, SCHEMA);
        bundle.schema = ETH_SCHEMA.into();
        assert!(bundle.validate().is_err());
        fs::rename(&f.config.run, f.root.join("unavailable-base-source")).unwrap();
        let destination = f.destination("restored-base");
        let result = import_bundle(&f.config_path, &destination, &request_path).unwrap();
        assert_eq!(result["schema"], SCHEMA);
        let (_, restored) = super::super::state(&destination).unwrap();
        assert!(restored.eth_signing.is_none());
        assert_eq!(restored.quote.unwrap().verify().unwrap(), id);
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
            adapter_sidecar: None,
            retained_objects: BTreeMap::new(),
            budget_files: BTreeMap::new(),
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
            adapter_sidecar: None,
            retained_objects: BTreeMap::new(),
            budget_files: BTreeMap::new(),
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
            adapter_sidecar: None,
            retained_objects: BTreeMap::new(),
            budget_files: BTreeMap::new(),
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
            adapter_sidecar: None,
            retained_objects: BTreeMap::new(),
            budget_files: BTreeMap::new(),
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
            adapter_sidecar: None,
            retained_objects: BTreeMap::new(),
            budget_files: BTreeMap::new(),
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
            bytes: None,
            source: None,
            identity: None,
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
