//! An explicitly invoked, ignored test target. No production API or feature.
//! Actual synthetic wallet secrets become only transient in-process matchers.
use super::*;
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::ProfileArtifacts;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, PathBuf},
};

#[path = "privacy_scan_publication.rs"]
mod publication;

#[path = "privacy_scan_publication_namespace.rs"]
mod publication_namespace;

#[path = "privacy_scan_collector_loss_namespace.rs"]
mod collector_loss_namespace;

#[path = "privacy_scan_formed_withholding_namespace.rs"]
mod formed_withholding_namespace;

#[path = "backlog_workload_value_tests.rs"]
mod backlog_workload_values;

#[path = "workload_value_tests.rs"]
mod workload_values;

#[path = "dependent_workload_value_tests.rs"]
mod dependent_workload_values;

#[path = "shape_workload_value_tests.rs"]
mod shape_workload_values;

#[path = "w05_workload_value_tests.rs"]
mod w05_workload_values;

const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_WALLET_CIPHER: usize = secret_store::MAX_SECRET_BYTES + 1024 * 1024;
const MAX_TOTAL: u64 = 512 * 1024 * 1024;
const MAX_FILES: usize = 4096;
const MAX_PATTERNS: usize = 16_384;
const MAX_MATCHER_BYTES: usize = 16 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct Failure(&'static str);
type ScanResult<T> = std::result::Result<T, Failure>;
fn check<T, E>(value: std::result::Result<T, E>, code: &'static str) -> ScanResult<T> {
    value.map_err(|_| Failure(code))
}
fn need(value: bool, code: &'static str) -> ScanResult<()> {
    if value { Ok(()) } else { Err(Failure(code)) }
}
fn field<'a>(value: &'a Value, key: &str) -> ScanResult<&'a str> {
    value[key]
        .as_str()
        .ok_or(Failure("INVALID_PUBLIC_MANIFEST"))
}
fn id(raw: &str) -> ScanResult<Id> {
    check(cec_api::id(raw), "INVALID_PUBLIC_IDENTITY")
}
fn repository_root(explicit: Option<OsString>) -> ScanResult<PathBuf> {
    let selected = match explicit {
        Some(path) if path.is_empty() => return Err(Failure("LAB_REPOSITORY_INVALID")),
        Some(path) => {
            let path = PathBuf::from(path);
            need(path.is_absolute(), "LAB_REPOSITORY_INVALID")?;
            path
        }
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    };
    let repository = check(selected.canonicalize(), "LAB_REPOSITORY_INVALID")?;
    need(repository.is_dir(), "LAB_REPOSITORY_INVALID")?;
    Ok(repository)
}
fn private(path: &Path, directory: bool) -> ScanResult<()> {
    let meta = check(fs::symlink_metadata(path), "PRIVATE_INPUT_IO")?;
    // SAFETY: geteuid only reads the effective process identity.
    need(
        meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && !meta.file_type().is_symlink()
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            },
        "PRIVATE_INPUT_REQUIRED",
    )
}
fn within(root: &Path, path: &Path) -> ScanResult<()> {
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "PATH_OUTSIDE_SYNTHETIC_SCOPE",
    )?;
    let mut cursor = root.to_path_buf();
    for part in check(path.strip_prefix(root), "PATH_OUTSIDE_SYNTHETIC_SCOPE")?.components() {
        cursor.push(part);
        need(
            !check(fs::symlink_metadata(&cursor), "SCOPED_PATH_IO")?
                .file_type()
                .is_symlink(),
            "SYMLINK_REJECTED",
        )?;
    }
    need(
        check(path.canonicalize(), "SCOPED_PATH_IO")? == path,
        "NONCANONICAL_PATH",
    )
}

fn recovery_wallet_pair(root: &Path, wallet: &Path, keyring: &Path) -> bool {
    let Ok(relative) = wallet.strip_prefix(root) else {
        return false;
    };
    let parts: Vec<_> = relative.components().collect();
    if parts.len() != 5
        || parts
            .iter()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return false;
    }
    let Some(case) = parts[1].as_os_str().to_str() else {
        return false;
    };
    let Some(name) = case.strip_prefix("concurrent-") else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && parts[0].as_os_str() == "evidence"
        && parts[2].as_os_str() == "a4-recovery"
        && parts[3].as_os_str() == "backup-rescan"
        && parts[4].as_os_str() == "restored-wallet"
        && wallet
            .parent()
            .is_some_and(|parent| keyring == parent.join("restored-keyring"))
}
fn read(path: &Path, maximum: usize) -> ScanResult<Vec<u8>> {
    let file = check(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "INPUT_IO",
    )?;
    let metadata = check(file.metadata(), "INPUT_IO")?;
    need(
        metadata.is_file() && metadata.len() <= maximum as u64,
        "INPUT_LIMIT",
    )?;
    let mut raw = Vec::new();
    check(
        file.take((maximum + 1) as u64).read_to_end(&mut raw),
        "INPUT_IO",
    )?;
    need(raw.len() <= maximum, "INPUT_LIMIT")?;
    Ok(raw)
}
fn file_digest(path: &Path, maximum: usize) -> ScanResult<Id> {
    // Ciphertext/head fingerprints, if used, stay in this process only.
    let raw = Zeroizing::new(read(path, maximum)?);
    Ok(Sha256::digest(raw.as_slice()).into())
}
fn json_input(path: &Path, max: usize) -> ScanResult<Value> {
    check(
        serde_json::from_slice(&read(path, max)?),
        "INVALID_PUBLIC_MANIFEST",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletSource {
    wallet_directory: PathBuf,
    keyring_directory: PathBuf,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum History {
    Signed { directory: PathBuf, height: u64 },
    TrustedGenesis {},
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_directory: PathBuf,
    run_manifest_sha256: String,
    export_directory: PathBuf,
    export_report_sha256: String,
    wallets: Vec<WalletSource>,
    history: History,
    output_file: PathBuf,
}
struct Inputs {
    plan: Plan,
    run_id: String,
    manifest: Value,
    files: Vec<(PathBuf, Id)>,
    publication: Option<publication::Authorization>,
    namespace: Option<publication_namespace::Authorization>,
    collector_loss: Option<collector_loss_namespace::Authorization>,
}
impl Inputs {
    fn load(path: &Path) -> ScanResult<Self> {
        Ok(Self::load_scoped(path, false)?.0)
    }
    fn load_scoped(
        path: &Path,
        allow_formed: bool,
    ) -> ScanResult<(Self, Option<formed_withholding_namespace::Authorization>)> {
        private(path, false)?;
        let plan_raw = Zeroizing::new(read(path, 64 * 1024)?);
        let plan_hash = Sha256::digest(plan_raw.as_slice()).into();
        let (plan, publication_scope, namespace_scope, collector_scope, formed_scope) =
            if let Some((plan, scope)) = formed_withholding_namespace::parse_plan(&plan_raw)? {
                need(allow_formed, "F5_EXPLICIT_SCANNER_ONLY")?;
                (plan, None, None, None, Some(scope))
            } else if let Some((plan, scope)) = collector_loss_namespace::parse_plan(&plan_raw)? {
                (plan, None, None, Some(scope), None)
            } else if let Some((plan, scope)) = publication_namespace::parse_plan(&plan_raw)? {
                (plan, None, Some(scope), None, None)
            } else {
                let (plan, scope) = publication::parse_plan(&plan_raw)?;
                (plan, scope, None, None, None)
            };
        need(
            !plan.wallets.is_empty() && plan.wallets.len() <= 16,
            "PRIVATE_SCAN_PLAN_LIMIT",
        )?;
        let root = repository_root(std::env::var_os("CEC_LAB_REPOSITORY"))?;
        let local = check(root.join(".local").canonicalize(), "PROJECT_PATH")?;
        within(&local, &plan.run_directory)?;
        within(&plan.run_directory, path)?;
        private(&plan.run_directory, true)?;
        let sentinel_path = plan.run_directory.join("RUN-SENTINEL.json");
        let manifest_path = plan.run_directory.join("manifest.json");
        private(&sentinel_path, false)?;
        private(&manifest_path, false)?;
        let sentinel = json_input(&sentinel_path, 64 * 1024)?;
        let manifest = json_input(&manifest_path, 4 * 1024 * 1024)?;
        let run_id = field(&manifest, "run_id")?.to_owned();
        need(
            run_id.len() == 32
                && run_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && field(&manifest, "schema")? == "cec-lab-manifest-v0"
                && field(&sentinel, "schema")? == "cec-lab-run-v0"
                && field(&sentinel, "run_id")? == run_id
                && field(&sentinel, "canonical_path")?
                    == plan
                        .run_directory
                        .to_str()
                        .ok_or(Failure("PATH_ENCODING"))?
                && id(&plan.run_manifest_sha256)? == file_digest(&manifest_path, 4 * 1024 * 1024)?
                && id(field(&manifest, "sentinel_sha256")?)?
                    == file_digest(&sentinel_path, 64 * 1024)?,
            "SYNTHETIC_RUN_IDENTITY",
        )?;
        let export_parent = check(
            root.parent()
                .ok_or(Failure("PROJECT_PATH"))?
                .join("cec-support/evidence/lab")
                .join(&run_id)
                .canonicalize(),
            "EXPORT_PATH",
        )?;
        within(&export_parent, &plan.export_directory)?;
        let report_path = plan.export_directory.join("report.json");
        need(
            file_digest(&report_path, 4 * 1024 * 1024)? == id(&plan.export_report_sha256)?,
            "EXPORT_REPORT_CHANGED",
        )?;
        let report = json_input(&report_path, 4 * 1024 * 1024)?;
        need(
            field(&report, "run_id")? == run_id
                && field(&report, "output")?
                    == plan
                        .export_directory
                        .to_str()
                        .ok_or(Failure("PATH_ENCODING"))?,
            "EXPORT_RUN_IDENTITY",
        )?;
        let entries = report["files_sha256"]
            .as_object()
            .ok_or(Failure("EXPORT_ALLOWLIST_REQUIRED"))?;
        need(
            !entries.is_empty() && entries.len() <= MAX_FILES,
            "EXPORT_ALLOWLIST_LIMIT",
        )?;
        let mut files = Vec::new();
        for (relative, hash) in entries {
            let relative = Path::new(relative);
            need(
                !relative.is_absolute()
                    && relative
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))
                    && relative.components().all(|part| {
                        !matches!(
                            part.as_os_str().to_str(),
                            Some(
                                "private"
                                    | "wallets"
                                    | "keyrings"
                                    | "cec-data"
                                    | "identity.txt"
                                    | "wallet.age"
                                    | "current-head"
                                    | "priv_validator_key.json"
                                    | "node_key.json"
                                    | "transport-key.bin"
                                    | "metrics-token"
                            )
                        )
                    })
                    && relative
                        .extension()
                        .is_none_or(|ext| ext != "age" && ext != "env"),
                "PRIVATE_FILE_IN_PUBLIC_ALLOWLIST",
            )?;
            let selected = plan.export_directory.join(relative);
            within(&plan.export_directory, &selected)?;
            files.push((
                selected,
                id(hash.as_str().ok_or(Failure("EXPORT_ALLOWLIST_ENCODING"))?)?,
            ));
        }
        for source in &plan.wallets {
            let restored = recovery_wallet_pair(
                &plan.run_directory,
                &source.wallet_directory,
                &source.keyring_directory,
            );
            need(
                !restored || plan.wallets.len() == 1,
                "RECOVERY_RESTORED_GROUP_MUST_BE_SEPARATE",
            )?;
            for (directory, ordinary, retained) in [
                (&source.wallet_directory, "wallets", "conflicting-wallet"),
                (&source.keyring_directory, "keyrings", "conflicting-keyring"),
            ] {
                within(&plan.run_directory, directory)?;
                private(directory, true)?;
                need(
                    restored
                        || directory.starts_with(plan.run_directory.join(ordinary))
                        || directory
                            == &plan
                                .run_directory
                                .join("evidence/divergent-proposals/private")
                                .join(retained),
                    "UNDECLARED_PRIVATE_WALLET_SCOPE",
                )?;
            }
        }
        let output_parent = check(
            plan.output_file
                .parent()
                .ok_or(Failure("OUTPUT_PATH"))?
                .canonicalize(),
            "OUTPUT_PATH",
        )?;
        let allowed_output = check(
            root.parent()
                .ok_or(Failure("PROJECT_PATH"))?
                .join("cec-support/evidence/p5-wallet-privacy")
                .canonicalize(),
            "OUTPUT_PATH",
        )?;
        need(
            (output_parent == allowed_output || output_parent.starts_with(&allowed_output))
                && plan.output_file.is_absolute()
                && plan.output_file.parent() == Some(output_parent.as_path())
                && !plan.output_file.exists(),
            "OUTPUT_MUST_BE_NEW_AND_SCOPED",
        )?;
        private(&output_parent, true)?;
        if let History::Signed { directory, height } = &plan.history {
            within(&plan.export_directory, directory)?;
            need((1..=4096).contains(height), "SIGNED_HISTORY_LIMIT")?;
            for n in 1..=*height {
                for file in [format!("block-{n}.json"), format!("commit-{n}.json")] {
                    need(
                        files.iter().any(|(path, _)| path == &directory.join(&file)),
                        "SIGNED_HISTORY_NOT_ALLOWLISTED",
                    )?;
                }
            }
        }
        let publication = publication_scope
            .map(|scope| {
                publication::Authorization::load(scope, &root, &plan, &manifest, path, plan_hash)
            })
            .transpose()?;
        let namespace = namespace_scope
            .map(|scope| {
                publication_namespace::Authorization::load(
                    scope, &root, &plan, &manifest, path, plan_hash,
                )
            })
            .transpose()?;
        let collector_loss = collector_scope
            .map(|scope| {
                collector_loss_namespace::Authorization::load(
                    scope, &root, &plan, &manifest, path, plan_hash,
                )
            })
            .transpose()?;
        let formed = formed_scope
            .map(|scope| {
                formed_withholding_namespace::Authorization::load(
                    scope, &root, &plan, &manifest, path, plan_hash,
                )
            })
            .transpose()?;
        Ok((
            Self {
                collector_loss,
                namespace,
                publication,
                plan,
                run_id,
                manifest,
                files,
            },
            formed,
        ))
    }
    fn pinned(&self, relative: &str, max: usize) -> ScanResult<Vec<u8>> {
        let path = self.plan.run_directory.join(relative);
        within(&self.plan.run_directory, &path)?;
        private(&path, false)?;
        let bytes = read(&path, max)?;
        let expected = self.manifest["immutable_files_sha256"][relative]
            .as_str()
            .ok_or(Failure("UNPINNED_PUBLIC_TRUST_INPUT"))?;
        need(
            Sha256::digest(&bytes).as_slice() == id(expected)?,
            "PINNED_PUBLIC_TRUST_INPUT_CHANGED",
        )?;
        Ok(bytes)
    }
    fn genesis(&self) -> ScanResult<ApplicationGenesis> {
        let profile = self.pinned("profile/crypto-profile.json", 1024 * 1024)?;
        let lock = self.pinned("profile/crypto-lock.json", 1024 * 1024)?;
        let vk = self.pinned("profile/verification-key.bin", 1024 * 1024)?;
        let cargo = self.pinned("profile/Cargo.lock", 4 * 1024 * 1024)?;
        self.pinned("engine-genesis.json", MAX_FILE)?;
        let helper = self.plan.run_directory.join("bin/cec-engine-observer");
        within(&self.plan.run_directory, &helper)?;
        // This helper accepts only pinned public inputs. Its inherited stderr
        // is silenced in this test process so errors cannot print input paths.
        let _silence = SilenceStderr::new()?;
        check(
            ApplicationGenesis::load(
                &helper,
                &self.plan.run_directory.join("engine-genesis.json"),
                id(field(&self.manifest, "engine_genesis_sha256")?)?,
                id(field(&self.manifest, "config_hash_hex")?)?,
                ProfileArtifacts {
                    profile: Some(&profile),
                    lock: Some(&lock),
                    verification_key: Some(&vk),
                    cargo_lock: Some(&cargo),
                },
            ),
            "NATIVE_GENESIS_REJECTED",
        )
    }
}

// Used only by this explicitly single-threaded test. No persistent file is
// created, and the original descriptor is restored before returning.
struct SilenceStderr(i32);
impl SilenceStderr {
    fn new() -> ScanResult<Self> {
        let null = check(
            OpenOptions::new().write(true).open("/dev/null"),
            "DIAGNOSTIC_GUARD_IO",
        )?;
        // SAFETY: duplicate a valid process descriptor and replace stderr with
        // an open writable descriptor; ownership of saved is kept by this guard.
        let saved = unsafe { libc::dup(libc::STDERR_FILENO) };
        need(saved >= 0, "DIAGNOSTIC_GUARD_IO")?;
        let guard = Self(saved);
        need(
            unsafe { libc::dup2(null.as_raw_fd(), libc::STDERR_FILENO) } >= 0,
            "DIAGNOSTIC_GUARD_IO",
        )?;
        Ok(guard)
    }
}
impl Drop for SilenceStderr {
    fn drop(&mut self) {
        // SAFETY: self.0 owns the saved descriptor until this one restoration.
        unsafe {
            libc::dup2(self.0, libc::STDERR_FILENO);
            libc::close(self.0);
        }
    }
}

struct Matchers {
    patterns: Vec<Zeroizing<Vec<u8>>>,
    bytes: usize,
    max_len: usize,
    coverage: BTreeMap<&'static str, usize>,
}
impl Matchers {
    fn new() -> Self {
        Self {
            patterns: Vec::new(),
            bytes: 0,
            max_len: 1,
            coverage: BTreeMap::new(),
        }
    }
    fn pattern(&mut self, bytes: Zeroizing<Vec<u8>>) -> ScanResult<()> {
        if self
            .patterns
            .iter()
            .any(|existing| existing.as_slice() == bytes.as_slice())
        {
            return Ok(());
        }
        self.bytes = self
            .bytes
            .checked_add(bytes.len())
            .ok_or(Failure("MATCHER_LIMIT"))?;
        need(
            self.patterns.len() < MAX_PATTERNS && self.bytes <= MAX_MATCHER_BYTES,
            "MATCHER_LIMIT",
        )?;
        self.max_len = self.max_len.max(bytes.len());
        self.patterns.push(bytes);
        Ok(())
    }
    fn base64_patterns(&mut self, raw: &[u8]) -> ScanResult<()> {
        let base64 = Zeroizing::new(cec_api::encode(raw));
        self.pattern(Zeroizing::new(base64.as_bytes().to_vec()))?;
        self.pattern(Zeroizing::new(
            base64.trim_end_matches('=').as_bytes().to_vec(),
        ))?;
        let mut url = Zeroizing::new(base64.as_bytes().to_vec());
        for byte in url.iter_mut() {
            *byte = match *byte {
                b'+' => b'-',
                b'/' => b'_',
                value => value,
            };
        }
        self.pattern(Zeroizing::new(url.to_vec()))?;
        while url.last() == Some(&b'=') {
            url.pop();
        }
        self.pattern(url)
    }
    fn add(&mut self, class: &'static str, raw: &[u8]) -> ScanResult<()> {
        need(
            raw.len() >= 32 && raw.len() <= 2048,
            "PRIVATE_MATCHER_LENGTH",
        )?;
        *self.coverage.entry(class).or_default() += 1;
        self.pattern(Zeroizing::new(raw.to_vec()))?;
        self.pattern(Zeroizing::new(hex::encode(raw).into_bytes()))?;
        self.pattern(Zeroizing::new(hex::encode_upper(raw).into_bytes()))?;
        self.base64_patterns(raw)?;
        // One slice begins on an enclosing object's triplet boundary for each
        // possible canary offset. Complete interior groups depend on neither
        // unknown surrounding bytes nor padding. The minimum slice is 30 bytes.
        for skip in 0..3 {
            let length = (raw.len() - skip) / 3 * 3;
            self.base64_patterns(&raw[skip..skip + length])?;
        }
        Ok(())
    }
    fn contains(&self, raw: &[u8]) -> bool {
        self.patterns.iter().any(|pattern| {
            raw.windows(pattern.len())
                .any(|window| window == pattern.as_slice())
        })
    }
    fn scan<R: Read>(&self, reader: &mut R, max_bytes: u64) -> ScanResult<(bool, Id, u64)> {
        let mut hash = Sha256::new();
        let mut chunk = Zeroizing::new(vec![0; CHUNK]);
        let mut window = Zeroizing::new(Vec::with_capacity(CHUNK + self.max_len));
        let mut count = 0u64;
        let mut matched = false;
        loop {
            let n = check(reader.read(&mut chunk), "PUBLIC_FILE_IO")?;
            if n == 0 {
                break;
            }
            count = count
                .checked_add(n as u64)
                .ok_or(Failure("PUBLIC_FILE_LIMIT"))?;
            need(count <= max_bytes, "PUBLIC_FILE_LIMIT")?;
            hash.update(&chunk[..n]);
            window.extend_from_slice(&chunk[..n]);
            matched |= self.contains(&window);
            let retain = self.max_len.saturating_sub(1).min(window.len());
            let start = window.len() - retain;
            window.copy_within(start.., 0);
            window[retain..].zeroize();
            window.truncate(retain);
        }
        Ok((matched, hash.finalize().into(), count))
    }
}

fn note_matchers(
    matchers: &mut Matchers,
    ledger: &Ledger,
    notes: &BTreeMap<Id, OwnedNote>,
) -> ScanResult<()> {
    for note in notes.values() {
        matchers.add("native_note_rseed", note.note.rseed().as_bytes())?;
        if let Some(position) = note.position {
            let path = check(
                ledger.tree().witness(position),
                "COMMITTED_WITNESS_UNAVAILABLE",
            )?;
            need(
                path.root(ExtractedNoteCommitment::from(note.note.commitment()))
                    .to_bytes()
                    == ledger.root(),
                "COMMITTED_WITNESS_INVALID",
            )?;
            let mut encoding = Zeroizing::new(Vec::with_capacity(4 + 32 * 32));
            encoding.extend_from_slice(&path.position().to_le_bytes());
            for sibling in path.auth_path() {
                encoding.extend_from_slice(&sibling.to_bytes());
            }
            matchers.add(
                "complete_committed_witness_le32_then_32_siblings",
                &encoding,
            )?;
        }
    }
    Ok(())
}
fn wallet_matchers(
    matchers: &mut Matchers,
    source: &WalletSource,
    ledger: &Ledger,
    crypto: &NativeCrypto,
) -> ScanResult<()> {
    let ciphertext_path = source.wallet_directory.join("wallet.age");
    let head_path = source.keyring_directory.join("current-head");
    let before_ciphertext = Zeroizing::new(file_digest(&ciphertext_path, MAX_WALLET_CIPHER)?);
    let before_head = Zeroizing::new(file_digest(&head_path, 1024)?);
    let wallet = check(
        Wallet::open(&source.wallet_directory, &source.keyring_directory),
        "WALLET_OPEN_REJECTED",
    )?;
    check(wallet.check_network(ledger), "WALLET_NETWORK_MISMATCH")?;
    matchers.add("wallet_zip32_seed", &wallet.disk.seed)?;
    let spending = check(wallet.spending_key(), "NATIVE_SPENDING_KEY")?;
    matchers.add("native_spending_key", spending.to_bytes())?;
    let viewing = check(wallet.viewing_key(), "NATIVE_VIEWING_KEY")?;
    let viewing_bytes = Zeroizing::new(viewing.to_bytes());
    matchers.add("native_full_viewing_key", viewing_bytes.as_slice())?;
    for scope in [Scope::External, Scope::Internal] {
        let bytes = Zeroizing::new(viewing.to_ivk(scope).to_bytes());
        matchers.add("native_incoming_viewing_key", bytes.as_slice())?;
    }
    let mut notes = BTreeMap::new();
    for (index, genesis) in ledger.genesis_entries().iter().enumerate() {
        for scope in [Scope::External, Scope::Internal] {
            check(
                collect_notes(
                    &mut notes,
                    &viewing,
                    *genesis.entry_id(),
                    genesis.commitments(),
                    genesis.trial_decrypt(&viewing.to_ivk(scope)),
                    Some((index as u64) * 2),
                ),
                "OWNED_GENESIS_NOTE_INVALID",
            )?;
        }
    }
    for entry in ledger.committed_payments() {
        check(
            collect_payment(
                &mut notes,
                &viewing,
                entry.payment().legacy().expect("LEGACY_FIXTURE_REQUIRED"),
                Some(entry.first_position()),
            ),
            "OWNED_COMMITTED_NOTE_INVALID",
        )?;
    }
    note_matchers(matchers, ledger, &notes)?;
    // Retained authorized bytes can reveal this wallet's self/change outputs.
    // These bytes prove monetary validity, not later native inclusion. No
    // witness is assigned for outputs absent from independently accepted history.
    for operation in &wallet.disk.operations {
        let payment = check(
            crypto.verify_payment(
                &operation.bytes,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "RETAINED_PAYMENT_INVALID",
        )?;
        let mut retained = BTreeMap::new();
        check(
            collect_payment(&mut retained, &viewing, &payment, None),
            "RETAINED_OWNED_NOTE_INVALID",
        )?;
        note_matchers(matchers, ledger, &retained)?;
    }
    for cached in &wallet.disk.receipts {
        let payment = check(
            verify_receipt(crypto, ledger, &cached.bytes),
            "RETAINED_RECEIPT_INVALID",
        )?;
        let mut retained = BTreeMap::new();
        check(
            collect_payment(&mut retained, &viewing, &payment, None),
            "RETAINED_RECEIVED_NOTE_INVALID",
        )?;
        note_matchers(matchers, ledger, &retained)?;
    }
    check(wallet.store.check_current(), "WALLET_CHANGED_DURING_SCAN")?;
    need(
        file_digest(&ciphertext_path, MAX_WALLET_CIPHER)? == *before_ciphertext
            && file_digest(&head_path, 1024)? == *before_head,
        "WALLET_HISTORY_CHANGED",
    )
}

#[derive(Serialize)]
struct PublicResult {
    schema: &'static str,
    status: &'static str,
    run_id: String,
    export_report_sha256: String,
    scanned_files: usize,
    scanned_bytes: u64,
    failed_public_file_index: Option<usize>,
    matched: bool,
    coverage_counts: BTreeMap<&'static str, usize>,
    unique_matchers: usize,
    history_kind: &'static str,
    verified_height: u64,
    wallet_histories_unchanged: bool,
    exclusions: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publication_fixture_scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publication_namespace_scope: Option<&'static str>,
}
fn actual_scan(plan_path: &Path) -> ScanResult<bool> {
    let (inputs, formed) = Inputs::load_scoped(plan_path, true)?;
    // Verify the selected public bytes before the native verifier reads any of
    // them. They are repeated by the later streaming matcher without reading
    // unlisted private run directories.
    let mut expected_total = 0u64;
    for (path, expected) in &inputs.files {
        let meta = check(fs::metadata(path), "PUBLIC_FILE_IO")?;
        expected_total = expected_total
            .checked_add(meta.len())
            .ok_or(Failure("PUBLIC_TOTAL_LIMIT"))?;
        need(
            meta.is_file() && meta.len() <= MAX_FILE as u64 && expected_total <= MAX_TOTAL,
            "PUBLIC_TOTAL_LIMIT",
        )?;
        need(
            file_digest(path, MAX_FILE)? == *expected,
            "PUBLIC_ALLOWLIST_CHANGED",
        )?;
    }
    let genesis = inputs.genesis()?;
    let replay = if let History::Signed { directory, height } = &inputs.plan.history {
        let _silence = SilenceStderr::new()?;
        Some(check(
            VerifiedReplay::replay(
                &genesis,
                &inputs.plan.run_directory.join("bin/cec-engine-observer"),
                &inputs.plan.run_directory.join("engine-genesis.json"),
                directory,
                *height,
            ),
            "SIGNED_HISTORY_REJECTED",
        )?)
    } else {
        None
    };
    let ledger = replay
        .as_ref()
        .map(VerifiedReplay::ledger)
        .unwrap_or_else(|| genesis.ledger());
    let mut matchers = Matchers::new();
    if let Some(auth) = &formed {
        auth.recheck()?;
        auth.verify_values(ledger, &genesis.crypto())?;
        auth.recheck()?;
    }
    for source in &inputs.plan.wallets {
        wallet_matchers(&mut matchers, source, ledger, &genesis.crypto())?;
    }
    if let Some(auth) = &inputs.publication {
        auth.recheck()?;
        wallet_matchers(&mut matchers, &auth.source, ledger, &genesis.crypto())?;
        auth.recheck()?;
    }
    if let Some(auth) = &inputs.namespace {
        auth.recheck()?;
        wallet_matchers(&mut matchers, &auth.source, ledger, &genesis.crypto())?;
        auth.recheck()?;
    }
    if let Some(auth) = &inputs.collector_loss {
        auth.recheck()?;
        wallet_matchers(&mut matchers, &auth.source, ledger, &genesis.crypto())?;
        auth.recheck()?;
        need(
            matchers.coverage.get("wallet_zip32_seed").copied() == Some(3),
            "CL4_THREE_WALLET_COVERAGE",
        )?;
    }
    if let Some(auth) = &formed {
        wallet_matchers(&mut matchers, &auth.source, ledger, &genesis.crypto())?;
        auth.recheck()?;
        need(
            matchers.coverage.get("wallet_zip32_seed").copied() == Some(3),
            "F5_THREE_WALLET_COVERAGE",
        )?;
    }
    let mut result = PublicResult {
        publication_namespace_scope: inputs.namespace.as_ref().map(|_| "closed_publication_namespace_fixture_fork_wallet_pending_operations_and_owned_notes"),
        publication_fixture_scope: inputs
            .publication
            .as_ref()
            .map(|_| "closed_publication_fixture_fork_wallet_pending_operations_and_owned_notes"),
        schema: if formed.is_some() {
            "cec-wallet-privacy-scan-result-v5"
        } else if inputs.collector_loss.is_some() {
            "cec-wallet-privacy-scan-result-v4"
        } else if inputs.namespace.is_some() {
            "cec-wallet-privacy-scan-result-v3"
        } else if inputs.publication.is_some() {
            "cec-wallet-privacy-scan-result-v2"
        } else {
            "cec-wallet-privacy-scan-result-v1"
        },
        status: "PASS",
        run_id: inputs.run_id,
        export_report_sha256: inputs.plan.export_report_sha256.clone(),
        scanned_files: 0,
        scanned_bytes: 0,
        failed_public_file_index: None,
        matched: false,
        coverage_counts: matchers.coverage.clone(),
        unique_matchers: matchers.patterns.len(),
        history_kind: if replay.is_some() {
            "native_signed_history"
        } else {
            "trusted_genesis_only"
        },
        verified_height: ledger.height(),
        wallet_histories_unchanged: true,
        exclusions: vec![
            "public_rho_nullifier_commitment_root_and_individual_tree_nodes",
            "short_amounts_positions_and_decrypted_memos",
            "transient_unretained_prover_randomness",
            "uncommitted_output_witnesses",
            "debug_numeric_arrays_or_other_unlisted_encodings",
            "process_memory_swap_and_files_outside_export_allowlist",
        ],
    };
    for (index, (path, expected)) in inputs.files.iter().enumerate() {
        let mut file = check(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path),
            "PUBLIC_FILE_IO",
        )?;
        let (matched, digest, bytes) = matchers.scan(&mut file, MAX_FILE as u64)?;
        need(digest == *expected, "PUBLIC_ALLOWLIST_CHANGED")?;
        result.scanned_files += 1;
        result.scanned_bytes += bytes;
        if matched {
            result.status = "FAIL";
            result.matched = true;
            result.failed_public_file_index = Some(index);
            break;
        }
    }
    if let Some(auth) = &inputs.publication {
        auth.recheck()?;
        result
            .exclusions
            .push("prefork_encrypted_backup_not_separately_decrypted_bytes_held_unchanged");
    }
    if let Some(auth) = &inputs.namespace {
        auth.recheck()?;
        result
            .exclusions
            .push("prefork_encrypted_backup_not_separately_decrypted_bytes_held_unchanged");
    }
    if let Some(auth) = &inputs.collector_loss {
        auth.recheck()?;
        result
            .exclusions
            .push("prefork_encrypted_backup_not_separately_decrypted_bytes_held_unchanged");
    }
    if let Some(auth) = &formed {
        auth.recheck()?;
        result
            .exclusions
            .push("prefork_encrypted_backup_not_separately_decrypted_bytes_held_unchanged");
    }
    let bytes = if formed.is_some() {
        formed_withholding_namespace::encode_result(&result)?
    } else if inputs.collector_loss.is_some() {
        collector_loss_namespace::encode_result(&result)?
    } else {
        check(serde_json::to_vec_pretty(&result), "PUBLIC_RESULT_ENCODING")?
    };
    let mut output = check(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&inputs.plan.output_file),
        "PUBLIC_RESULT_IO",
    )?;
    check(
        output.write_all(&bytes).and_then(|_| output.sync_all()),
        "PUBLIC_RESULT_IO",
    )?;
    check(
        File::open(
            inputs
                .plan
                .output_file
                .parent()
                .ok_or(Failure("PUBLIC_RESULT_IO"))?,
        )
        .and_then(|f| f.sync_all()),
        "PUBLIC_RESULT_IO",
    )?;
    if let Some(auth) = &inputs.publication
        && let Err(error) = auth.recheck()
    {
        // This descriptor is the new result created above, never an input.
        // A late authorization failure must not leave our PASS receipt.
        result.status = "FAIL";
        result.wallet_histories_unchanged = false;
        let failed = check(serde_json::to_vec_pretty(&result), "PUBLIC_RESULT_ENCODING")?;
        check(
            output
                .set_len(0)
                .and_then(|_| output.rewind())
                .and_then(|_| output.write_all(&failed))
                .and_then(|_| output.sync_all()),
            "PUBLIC_RESULT_IO",
        )?;
        return Err(error);
    }
    if let Some(auth) = &inputs.namespace
        && let Err(error) = auth.recheck()
    {
        result.status = "FAIL";
        result.wallet_histories_unchanged = false;
        let failed = check(serde_json::to_vec_pretty(&result), "PUBLIC_RESULT_ENCODING")?;
        check(
            output
                .set_len(0)
                .and_then(|_| output.rewind())
                .and_then(|_| output.write_all(&failed))
                .and_then(|_| output.sync_all()),
            "PUBLIC_RESULT_IO",
        )?;
        return Err(error);
    }
    if let Some(auth) = &inputs.collector_loss {
        auth.after_output(&mut result, &mut output)?;
    }
    if let Some(auth) = &formed {
        auth.after_output(&mut result, &mut output)?;
    }
    if let Some(index) = result.failed_public_file_index {
        println!("WALLET_PRIVACY_MATCH_PUBLIC_FILE_INDEX={index}");
    } else {
        println!("WALLET_PRIVACY_ALLOWLIST_PASS");
    }
    Ok(!result.matched)
}

#[test]
fn repository_selection_uses_explicit_canonical_root_or_compiled_default() {
    let compiled = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    assert!(matches!(repository_root(None), Ok(root) if root == compiled));

    let explicit = Path::new(env!("CARGO_MANIFEST_DIR"));
    let canonical = explicit.canonicalize().unwrap();
    assert!(matches!(
        repository_root(Some(explicit.join(".").into_os_string())),
        Ok(root) if root == canonical
    ));
}

#[test]
fn repository_selection_rejects_invalid_explicit_roots_without_fallback() {
    for value in [
        OsString::new(),
        OsString::from("relative/repository"),
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("Cargo.toml")
            .into_os_string(),
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("missing-repository-{}", std::process::id()))
            .into_os_string(),
    ] {
        assert!(matches!(
            repository_root(Some(value)),
            Err(Failure("LAB_REPOSITORY_INVALID"))
        ));
    }
}

#[test]
fn streaming_matcher_self_check_covers_encodings_and_chunk_boundaries() {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let mut matchers = Matchers::new();
    assert!(matchers.add("self_check_only", seed.as_slice()).is_ok());
    for pattern in &matchers.patterns {
        let mut input = Zeroizing::new(vec![b'x'; CHUNK - 3]);
        input.extend_from_slice(pattern);
        input.extend_from_slice(b"suffix");
        let outcome = matchers.scan(&mut std::io::Cursor::new(input.as_slice()), MAX_FILE as u64);
        assert!(
            outcome.is_ok_and(|(matched, _, _)| matched),
            "PRIVACY_SCANNER_SELF_CHECK_FAILED"
        );
    }
    assert!(
        matchers
            .scan(
                &mut std::io::Cursor::new(b"explicit public negative scanner input"),
                1024
            )
            .is_ok_and(|(matched, _, _)| !matched),
        "PRIVACY_SCANNER_NEGATIVE_FAILED"
    );
    assert!(
        matchers
            .scan(&mut std::io::Cursor::new([0u8; 100]), 99)
            .is_err(),
        "PRIVACY_SCANNER_LIMIT_FAILED"
    );
}

fn check_encoded_enclosing_object(
    matchers: &Matchers,
    object: &[u8],
    canary_start: usize,
    canary_length: usize,
) -> usize {
    let skip = (3 - canary_start % 3) % 3;
    let encoded_start = (canary_start + skip) / 3 * 4;
    let encoded_length = (canary_length - skip) / 3 * 4;
    let mut cases = 0;
    for url_safe in [false, true] {
        for padded in [false, true] {
            // Encode the enclosing binary object independently of the matcher,
            // including the unknown prefix/suffix groups around the canary.
            let text = Zeroizing::new(cec_api::encode(object));
            let mut encoded = Zeroizing::new(text.as_bytes().to_vec());
            if url_safe {
                for byte in encoded.iter_mut() {
                    if *byte == b'+' {
                        *byte = b'-';
                    } else if *byte == b'/' {
                        *byte = b'_';
                    }
                }
            }
            if !padded {
                while encoded.last() == Some(&b'=') {
                    encoded.pop();
                }
            }
            for split in [None, Some(1), Some(encoded_length - 1)] {
                let prefix = split.map_or(0, |n| CHUNK - encoded_start - n);
                let mut input = Zeroizing::new(vec![b'.'; prefix]);
                input.extend_from_slice(&encoded);
                input.extend_from_slice(b":public-suffix");
                assert!(
                    matchers
                        .scan(&mut std::io::Cursor::new(input.as_slice()), MAX_FILE as u64)
                        .is_ok_and(|(matched, _, _)| matched),
                    "PRIVACY_EMBEDDED_BASE64_SELF_CHECK_FAILED"
                );
                cases += 1;
            }
        }
    }
    cases
}

#[test]
fn embedded_base64_canaries_cover_enclosing_objects_and_chunk_boundaries() {
    let mut cases = 0;
    for length in [32, 64, 96, 1028] {
        let mut canary = Zeroizing::new(vec![0u8; length]);
        OsRng.fill_bytes(canary.as_mut_slice());
        let mut matchers = Matchers::new();
        assert!(matchers.add("self_check_only", &canary).is_ok());
        for prefix in [0, 1, 2, 18, 19, 20] {
            for suffix in [1, 2, 3] {
                let mut object = Zeroizing::new(vec![0u8; prefix + length + suffix]);
                OsRng.fill_bytes(object.as_mut_slice());
                object[prefix..prefix + length].copy_from_slice(&canary);
                cases += check_encoded_enclosing_object(&matchers, &object, prefix, length);
            }
        }
        assert!(
            matchers.coverage.get("self_check_only") == Some(&1),
            "PRIVACY_CANARY_CLASS_COUNT_CHANGED"
        );
    }
    assert!(cases == 864, "PRIVACY_ENCODING_CASE_COUNT_CHANGED");

    // An encoding fixture with the pinned native plaintext shape, not a claim
    // that these random enclosing bytes form a genuine native note.
    let mut object = Zeroizing::new(vec![0u8; 564]);
    OsRng.fill_bytes(object.as_mut_slice());
    let mut matchers = Matchers::new();
    assert!(matchers.add("native_shape_only", &object[20..52]).is_ok());
    assert!(
        check_encoded_enclosing_object(&matchers, &object, 20, 32) == 12,
        "PRIVACY_NATIVE_SHAPE_CASE_COUNT_CHANGED"
    );
    println!("PRIVACY_EMBEDDED_BASE64_CASES_PASS matrix=864 native_shape=12");
}

#[test]
fn matcher_length_bounds_and_duplicate_canaries_remain_bounded() {
    for length in [31, 2049] {
        let mut raw = Zeroizing::new(vec![0u8; length]);
        OsRng.fill_bytes(raw.as_mut_slice());
        let mut matchers = Matchers::new();
        assert!(
            matchers.add("invalid_length_only", &raw).is_err()
                && matchers.patterns.is_empty()
                && matchers.coverage.is_empty(),
            "PRIVACY_CANARY_LENGTH_BOUND_FAILED"
        );
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw.as_mut());
    let mut matchers = Matchers::new();
    assert!(matchers.add("duplicate_only", raw.as_slice()).is_ok());
    let patterns = matchers.patterns.len();
    let bytes = matchers.bytes;
    assert!(matchers.add("duplicate_only", raw.as_slice()).is_ok());
    assert!(
        matchers.patterns.len() == patterns
            && matchers.bytes == bytes
            && matchers.coverage.get("duplicate_only") == Some(&2),
        "PRIVACY_CANARY_DEDUPLICATION_FAILED"
    );
}

#[test]
fn recovery_restored_scan_scope_requires_exact_case_and_paired_keyring() {
    let root = Path::new("/public-synthetic-run");
    let parent = root.join("evidence/concurrent-recovery-01/a4-recovery/backup-rescan");
    let wallet = parent.join("restored-wallet");
    let keyring = parent.join("restored-keyring");
    assert!(recovery_wallet_pair(root, &wallet, &keyring));
    for changed in [
        root.join("keyrings/r00"),
        parent.join("restored-keyring/child"),
        root.join("evidence/concurrent-other/a4-recovery/backup-rescan/restored-keyring"),
    ] {
        assert!(!recovery_wallet_pair(root, &wallet, &changed));
    }
    for changed in [
        root.join("evidence/concurrent-/a4-recovery/backup-rescan/restored-wallet"),
        root.join("evidence/sequential-recovery-01/a4-recovery/backup-rescan/restored-wallet"),
        parent.join("../restored-wallet"),
        parent.join("restored-wallet/child"),
    ] {
        assert!(!recovery_wallet_pair(root, &changed, &keyring));
    }
    let canary = b"PUBLIC_RECOVERY_SCOPE_CANARY_32_BYTES_ONLY";
    let mut matchers = Matchers::new();
    assert!(matchers.add("restored_fixture_only", canary).is_ok());
    let mut reader = std::io::Cursor::new(canary);
    assert!(
        matchers
            .scan(&mut reader, canary.len() as u64)
            .is_ok_and(|value| value.0)
    );
}

#[test]
#[ignore = "requires explicit owner-only synthetic-run allowlist plan; invoke alone with one test thread"]
fn actual_stopped_synthetic_run_wallet_privacy_scan() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("WALLET_PRIVACY_SCAN_FAILURE_REDACTED")
    }));
    let path = std::env::var_os("CEC_WALLET_PRIVACY_SCAN_PLAN").map(PathBuf::from);
    let result = path
        .as_deref()
        .ok_or(Failure("PRIVATE_SCAN_PLAN_REQUIRED"))
        .and_then(actual_scan);
    match result {
        Ok(true) => {}
        Ok(false) => panic!("WALLET_PRIVACY_MATCH_DETECTED"),
        Err(error) => {
            eprintln!("WALLET_PRIVACY_SCAN_{}", error.0);
            panic!("WALLET_PRIVACY_SCAN_FAILED");
        }
    }
}
