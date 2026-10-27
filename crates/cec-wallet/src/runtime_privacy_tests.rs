//! Explicit ignored T17 selected-v2 scanner. Root wires this sibling only after
//! source freeze. No secret, matcher digest, filename or association is reported.
//! This checks an exact declared closure, not every file on the workstation.
use crate::{
    cli::Config,
    wallet_store::{EventData, HistoryItem, HistoryKind, WalletStore},
};
use cec_abci::{
    incremental::VerifiedIncremental,
    joint_head::{Context, OpenedJointHead},
};
use cec_core::Id;
use cec_crypto::{FullViewingKey, Scope, SpendingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const CHUNK: usize = 65536;
const MAX_FILES: usize = 1048576;
const MAX_PLAN: usize = 512 * 1024 * 1024;
const MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_PATTERNS: usize = 2000000;
const MAX_PATTERN_BYTES: usize = 512 * 1024 * 1024;
const MAX_HISTORY: u64 = 100000;
#[derive(Clone, Copy)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;
fn checked<T, E>(r: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    r.map_err(|_| Failure(code))
}
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Failure(code)) }
}
fn digest(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Class {
    Source,
    Support,
    EncryptedStore,
    Archive,
    Work,
    DefaultLog,
    PublicChain,
    OwnerRequest,
    OwnerResponse,
    OwnerTrace,
    KeyringIdentity,
    KeyringData,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: PathBuf,
    sha256: String,
    bytes: u64,
    mode: u32,
    class: Class,
    #[serde(default)]
    owner_request: Option<Pin>,
    #[serde(default)]
    owner_original_request: Option<Pin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    path: PathBuf,
    files: Vec<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    config: Pin,
    selected_head_sha256: String,
    roots: Vec<PathBuf>,
    owner_interface_directories: Vec<PathBuf>,
    files: Vec<Entry>,
    directories: Vec<Directory>,
    output: PathBuf,
    // Only known all-zero native memo fields can make this class inapplicable.
    // Missing/decryption failure never satisfies this disposition.
    memo_disposition: String,
    max_total_bytes: u64,
}
fn path_clean(path: &Path) -> Result<()> {
    require(
        path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "PATH_CLASS",
    )?;
    let mut at = PathBuf::from("/");
    for c in path.components().skip(1) {
        at.push(c.as_os_str());
        let m = checked(fs::symlink_metadata(&at), "PATH_MISSING")?;
        require(!m.file_type().is_symlink(), "PATH_SYMLINK")?;
    }
    Ok(())
}
fn file(path: &Path, private: bool) -> Result<File> {
    path_clean(path)?;
    let f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "FILE_OPEN",
    )?;
    let m = checked(f.metadata(), "FILE_METADATA")?;
    require(
        m.is_file() && m.uid() == unsafe { libc::geteuid() },
        "FILE_OWNER_TYPE",
    )?;
    if private {
        require(
            m.mode() & 0o777 == 0o600 || m.mode() & 0o777 == 0o400,
            "PRIVATE_FILE_MODE",
        )?;
    }
    Ok(f)
}
fn admit_length(length: u64, maximum: usize) -> Result<()> {
    require(length <= maximum as u64, "READ_BOUND")
}
fn admit_files(count: usize) -> Result<()> {
    require((1..=MAX_FILES).contains(&count), "FILE_BOUND")
}
fn read(path: &Path, maximum: usize, private: bool) -> Result<Zeroizing<Vec<u8>>> {
    let mut f = file(path, private)?;
    admit_length(checked(f.metadata(), "FILE_METADATA")?.len(), maximum)?;
    let mut raw = Zeroizing::new(Vec::new());
    checked(
        std::io::Read::by_ref(&mut f)
            .take(maximum as u64 + 1)
            .read_to_end(&mut raw),
        "FILE_READ",
    )?;
    require(raw.len() <= maximum, "READ_BOUND")?;
    Ok(raw)
}
fn inventory(dir: &Path, out: &mut BTreeSet<PathBuf>) -> Result<()> {
    path_clean(dir)?;
    let m = checked(fs::symlink_metadata(dir), "DIRECTORY_MISSING")?;
    require(m.is_dir(), "DIRECTORY_TYPE")?;
    let mut todo = vec![dir.to_path_buf()];
    let mut dirs = 0usize;
    while let Some(at) = todo.pop() {
        dirs += 1;
        require(dirs <= MAX_FILES, "DIRECTORY_BOUND")?;
        for child in checked(fs::read_dir(at), "DIRECTORY_READ")? {
            let p = checked(child, "DIRECTORY_READ")?.path();
            let m = checked(fs::symlink_metadata(&p), "DIRECTORY_READ")?;
            require(!m.file_type().is_symlink(), "DIRECTORY_SYMLINK")?;
            if m.is_dir() {
                todo.push(p);
                require(todo.len() <= MAX_FILES, "DIRECTORY_BOUND")?;
            } else {
                require(m.is_file(), "DIRECTORY_SPECIAL_FILE")?;
                out.insert(p);
                require(out.len() <= MAX_FILES, "FILE_BOUND")?;
            }
        }
    }
    Ok(())
}
impl Plan {
    fn validate(&self) -> Result<()> {
        require(
            self.schema == "cec-runtime-privacy-plan-v1"
                && valid_digest(&self.config.sha256)
                && valid_digest(&self.selected_head_sha256),
            "PLAN_SCHEMA",
        )?;
        admit_files(self.files.len())?;
        require(
            !self.roots.is_empty()
                && self.roots.len() <= 32
                && !self.files.is_empty()
                && self.files.len() <= MAX_FILES
                && self.directories.len() <= 32
                && self.max_total_bytes <= MAX_BYTES,
            "PLAN_BOUND",
        )?;
        require(
            matches!(
                self.memo_disposition.as_str(),
                "require_observed" | "known_all_zero"
            ),
            "MEMO_DISPOSITION",
        )?;
        require(
            self.owner_interface_directories.len() <= 16,
            "OWNER_INTERFACE_BOUND",
        )?;
        for directory in &self.owner_interface_directories {
            path_clean(directory)?;
            let meta = checked(fs::metadata(directory), "OWNER_INTERFACE_DIRECTORY")?;
            require(
                meta.is_dir()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.mode() & 0o077 == 0,
                "OWNER_INTERFACE_DIRECTORY",
            )?;
        }
        let mut paths = BTreeSet::new();
        let mut total = 0u64;
        for r in &self.roots {
            path_clean(r)?;
        }
        for e in &self.files {
            require(
                e.class != Class::OwnerTrace,
                "OWNER_TRACE_EXCEPTION_REMOVED",
            )?;
            if matches!(e.class, Class::OwnerRequest | Class::OwnerResponse) {
                require(
                    self.owner_interface_directories
                        .iter()
                        .any(|d| e.path.starts_with(d)),
                    "OWNER_INTERFACE_NOT_REVIEWED",
                )?;
                let name = e
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or(Failure("OWNER_INTERFACE_NAME"))?;
                let suffix = if e.class == Class::OwnerRequest {
                    name.ends_with(".request.json")
                } else {
                    name.ends_with(".response.json") || name.ends_with(".receipt.json")
                };
                require(
                    suffix && matches!(e.mode, 0o400 | 0o600),
                    "OWNER_INTERFACE_NAME_MODE",
                )?;
                if e.class == Class::OwnerRequest {
                    require(
                        e.owner_request.is_none() && e.owner_original_request.is_none(),
                        "UNEXPECTED_OWNER_EXCEPTION",
                    )?;
                }
                require(
                    e.class != Class::OwnerResponse || e.owner_request.is_some(),
                    "OWNER_RESPONSE_REQUEST_BINDING",
                )?;
            } else {
                require(
                    e.owner_request.is_none() && e.owner_original_request.is_none(),
                    "UNEXPECTED_OWNER_EXCEPTION",
                )?;
            }
            for pin in [&e.owner_request, &e.owner_original_request]
                .into_iter()
                .flatten()
            {
                require(
                    valid_digest(&pin.sha256)
                        && self.files.iter().any(|p| {
                            p.path == pin.path
                                && p.sha256 == pin.sha256
                                && p.class == Class::OwnerRequest
                        }),
                    "OWNER_REQUEST_PIN",
                )?;
            }
            require(
                valid_digest(&e.sha256)
                    && e.bytes <= 2 * 1024 * 1024 * 1024
                    && e.mode <= 0o777
                    && paths.insert(e.path.clone()),
                "FILE_SCHEMA",
            )?;
            require(
                self.roots.iter().any(|r| e.path.starts_with(r)),
                "FILE_OUTSIDE_CLOSURE",
            )?;
            total = total.checked_add(e.bytes).ok_or(Failure("BYTE_BOUND"))?;
        }
        require(total <= self.max_total_bytes, "BYTE_BOUND")?;
        for d in &self.directories {
            require(
                self.roots.iter().any(|r| d.path.starts_with(r)),
                "DIRECTORY_OUTSIDE_CLOSURE",
            )?;
            let expected: BTreeSet<_> = d.files.iter().cloned().collect();
            require(
                expected.len() == d.files.len() && expected.iter().all(|p| paths.contains(p)),
                "DIRECTORY_INVENTORY",
            )?;
            let mut actual = BTreeSet::new();
            inventory(&d.path, &mut actual)?;
            require(actual == expected, "DIRECTORY_CLOSURE_CHANGED")?;
        }
        // Every required sink must actually be declared, not merely mentioned.
        for c in [
            Class::Source,
            Class::Support,
            Class::EncryptedStore,
            Class::Archive,
            Class::Work,
            Class::DefaultLog,
            Class::PublicChain,
            Class::OwnerRequest,
            Class::OwnerResponse,
            Class::KeyringIdentity,
        ] {
            require(
                self.files.iter().any(|e| e.class == c),
                "REQUIRED_SINK_MISSING",
            )?;
        }
        require(
            !paths.contains(&self.output)
                && !self
                    .directories
                    .iter()
                    .any(|d| self.output.starts_with(&d.path)),
            "RESULT_INSIDE_CLOSURE",
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
#[repr(usize)]
enum Secret {
    Seed,
    Spending,
    Viewing,
    Incoming,
    Wrapping,
    Address,
    Rseed,
    Memo,
    Witness,
    Association,
}
const LABELS: [&str; 10] = [
    "seed",
    "spending_key",
    "full_viewing_key",
    "incoming_viewing_key",
    "wrapping_identity",
    "address",
    "note_rseed",
    "memo",
    "owned_witness",
    "private_association",
];
struct Pattern {
    raw: Zeroizing<Vec<u8>>,
    secret: Secret,
}
struct Matchers {
    patterns: Vec<Pattern>,
    prefixes: HashMap<u64, Vec<usize>>,
    coverage: [u64; 10],
    bytes: usize,
    longest: usize,
}
impl Drop for Matchers {
    fn drop(&mut self) {
        for (mut prefix, mut ids) in self.prefixes.drain() {
            prefix.zeroize();
            ids.zeroize();
        }
        self.coverage.zeroize();
    }
}
fn prefix(raw: &[u8]) -> u64 {
    u64::from_le_bytes(raw[..8].try_into().unwrap_or([0; 8]))
}
fn allowed(class: Class, secret: Secret) -> bool {
    // No class-wide owner interface exemption. A separate typed field review
    // may exclude only validated current owner-command fields, never arbitrary
    // memo/association/key data elsewhere.
    matches!((class, secret), (Class::KeyringIdentity, Secret::Wrapping))
}
fn json_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}
impl Matchers {
    fn new() -> Self {
        Self {
            patterns: Vec::new(),
            prefixes: HashMap::new(),
            coverage: [0; 10],
            bytes: 0,
            longest: 8,
        }
    }
    fn pattern(&mut self, secret: Secret, raw: Zeroizing<Vec<u8>>) -> Result<()> {
        require((8..=524288).contains(&raw.len()), "MATCHER_LENGTH")?;
        let p = prefix(&raw);
        if self.prefixes.get(&p).is_some_and(|ids| {
            ids.iter().any(|i| {
                self.patterns[*i].secret as usize == secret as usize
                    && self.patterns[*i].raw.as_slice() == raw.as_slice()
            })
        }) {
            return Ok(());
        }
        self.bytes = self
            .bytes
            .checked_add(raw.len())
            .ok_or(Failure("MATCHER_BOUND"))?;
        require(
            self.patterns.len() < MAX_PATTERNS && self.bytes <= MAX_PATTERN_BYTES,
            "MATCHER_BOUND",
        )?;
        self.longest = self.longest.max(raw.len());
        self.prefixes
            .entry(p)
            .or_default()
            .push(self.patterns.len());
        self.patterns.push(Pattern { raw, secret });
        Ok(())
    }
    fn b64(&mut self, s: Secret, raw: &[u8]) -> Result<()> {
        let b = Zeroizing::new(cec_api::encode(raw));
        self.pattern(s, Zeroizing::new(b.as_bytes().to_vec()))?;
        self.pattern(
            s,
            Zeroizing::new(b.trim_end_matches('=').as_bytes().to_vec()),
        )?;
        let mut url = Zeroizing::new(b.as_bytes().to_vec());
        for x in url.iter_mut() {
            if *x == b'+' {
                *x = b'-';
            } else if *x == b'/' {
                *x = b'_';
            }
        }
        self.pattern(s, Zeroizing::new(url.to_vec()))?;
        while url.last() == Some(&b'=') {
            url.pop();
        }
        self.pattern(s, url)
    }
    fn add(&mut self, s: Secret, raw: &[u8]) -> Result<()> {
        require((32..=2048).contains(&raw.len()), "SECRET_LENGTH")?;
        self.coverage[s as usize] = self.coverage[s as usize]
            .checked_add(1)
            .ok_or(Failure("COVERAGE_BOUND"))?;
        self.pattern(s, Zeroizing::new(raw.to_vec()))?;
        self.pattern(s, Zeroizing::new(hex::encode(raw).into_bytes()))?;
        self.pattern(s, Zeroizing::new(hex::encode_upper(raw).into_bytes()))?;
        self.b64(s, raw)?;
        for skip in 0..3 {
            let n = (raw.len() - skip) / 3 * 3;
            self.b64(s, &raw[skip..skip + n])?;
        }
        self.pattern(
            s,
            Zeroizing::new(checked(serde_json::to_vec(raw), "MATCHER_CODEC")?),
        )?;
        // Noncompact numeric arrays are a distinct encoding, not amount matching.
        let mut array = Zeroizing::new(String::from("["));
        for (i, x) in raw.iter().enumerate() {
            if i > 0 {
                array.push_str(", ");
            }
            array.push_str(&x.to_string());
        }
        array.push(']');
        self.pattern(s, Zeroizing::new(array.as_bytes().to_vec()))
    }
    fn encoded(&mut self, secret: Secret, raw: &[u8]) -> Result<()> {
        require((8..=131072).contains(&raw.len()), "RECORD_MATCHER_BOUND")?;
        self.pattern(secret, Zeroizing::new(raw.to_vec()))?;
        self.pattern(secret, Zeroizing::new(hex::encode(raw).into_bytes()))?;
        self.pattern(secret, Zeroizing::new(hex::encode_upper(raw).into_bytes()))?;
        self.b64(secret, raw)?;
        for skip in 0..3 {
            let n = (raw.len() - skip) / 3 * 3;
            self.b64(secret, &raw[skip..skip + n])?;
        }
        Ok(())
    }
    fn record<T: Serialize>(&mut self, secret: Secret, value: &T) -> Result<()> {
        self.coverage[secret as usize] = self.coverage[secret as usize]
            .checked_add(1)
            .ok_or(Failure("COVERAGE_BOUND"))?;
        let compact = Zeroizing::new(checked(serde_json::to_vec(value), "RECORD_CODEC")?);
        let pretty = Zeroizing::new(checked(serde_json::to_vec_pretty(value), "RECORD_CODEC")?);
        self.encoded(secret, &compact)?;
        self.encoded(secret, &pretty)
    }
    fn association<T: Serialize>(&mut self, value: &T) -> Result<()> {
        self.record(Secret::Association, value)
    }
    fn literal_mask(&self, class: Class, raw: &[u8]) -> u16 {
        let mut mask = 0u16;
        for at in 0..raw.len().saturating_sub(7) {
            if let Some(ids) = self.prefixes.get(&prefix(&raw[at..])) {
                for i in ids {
                    let p = &self.patterns[*i];
                    if !allowed(class, p.secret)
                        && raw.get(at..at + p.raw.len()) == Some(p.raw.as_slice())
                    {
                        mask |= 1 << (p.secret as usize);
                    }
                }
            }
        }
        mask
    }
    fn mask(&self, class: Class, raw: &[u8]) -> u16 {
        let normalized = Zeroizing::new(
            raw.iter()
                .copied()
                .filter(|b| !json_whitespace(*b))
                .collect::<Vec<_>>(),
        );
        self.literal_mask(class, raw) | self.literal_mask(class, &normalized)
    }
    fn scan<R: Read>(&self, r: &mut R, class: Class, bound: u64) -> Result<(u16, String, u64)> {
        let mut h = Sha256::new();
        let mut count = 0u64;
        let mut mask = 0u16;
        let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
        let mut window = Zeroizing::new(Vec::with_capacity(CHUNK + self.longest));
        let mut tokens = Zeroizing::new(Vec::with_capacity(CHUNK + self.longest));
        loop {
            let n = checked(r.read(&mut chunk), "SCAN_READ")?;
            if n == 0 {
                break;
            }
            count = count.checked_add(n as u64).ok_or(Failure("SCAN_BOUND"))?;
            require(count <= bound, "SCAN_BOUND")?;
            h.update(&chunk[..n]);
            window.extend_from_slice(&chunk[..n]);
            mask |= self.literal_mask(class, &window);
            // Conservative numeric-token matching: remove only the four JSON
            // whitespace bytes. An arbitrarily indented/line-broken numeric
            // secret array is the same bounded token sequence across chunks.
            // No whole amount/counter token is added as a matcher.
            tokens.extend(chunk[..n].iter().copied().filter(|b| !json_whitespace(*b)));
            mask |= self.literal_mask(class, &tokens);
            let retain = (self.longest - 1).min(tokens.len());
            let start = tokens.len() - retain;
            tokens.copy_within(start.., 0);
            tokens[retain..].zeroize();
            tokens.truncate(retain);
            let keep = (self.longest - 1).min(window.len());
            let start = window.len() - keep;
            window.copy_within(start.., 0);
            window[keep..].zeroize();
            window.truncate(keep);
        }
        Ok((mask, hex::encode(h.finalize()), count))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedOwnerRequest {
    schema: String,
    local_request_id: String,
    socket_path_sha256_hex: String,
    request_sha256_hex: String,
    request: crate::runtime_ipc::RuntimeRequest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedOwnerReceipt {
    schema: String,
    local_request_id: String,
    request_sha256_hex: String,
    phase: String,
    response: crate::runtime_ipc::RuntimeResponse,
}
fn local_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn owner_request(
    raw: &[u8],
) -> Result<(
    crate::runtime_ipc::RuntimeRequest,
    serde_json::Value,
    &'static str,
)> {
    let value: serde_json::Value = checked(serde_json::from_slice(raw), "OWNER_REQUEST_CODEC")?;
    let schema = value
        .get("schema")
        .and_then(|s| s.as_str())
        .ok_or(Failure("OWNER_REQUEST_SCHEMA"))?;
    if schema == crate::runtime_ipc::SCHEMA {
        let request = checked(
            crate::runtime_ipc::decode_request(raw),
            "OWNER_REQUEST_CODEC",
        )?;
        Ok((request, value, ""))
    } else {
        let record: RetainedOwnerRequest =
            checked(serde_json::from_slice(raw), "OWNER_REQUEST_CODEC")?;
        let encoded = Zeroizing::new(checked(
            serde_json::to_vec(&record.request),
            "OWNER_REQUEST_CODEC",
        )?);
        require(
            record.schema == "cec-wallet-runtime-client-request-v1"
                && local_id(&record.local_request_id)
                && valid_digest(&record.socket_path_sha256_hex)
                && digest(&encoded) == record.request_sha256_hex,
            "OWNER_REQUEST_BINDING",
        )?;
        checked(
            crate::runtime_ipc::decode_request(&encoded),
            "OWNER_REQUEST_CODEC",
        )?;
        Ok((record.request, value, "/request"))
    }
}
struct OwnerRequestBinding {
    request: crate::runtime_ipc::RuntimeRequest,
    local_request_id: Option<String>,
    request_sha256: String,
    path: PathBuf,
}
fn pinned_owner_binding(pin: &Pin) -> Result<OwnerRequestBinding> {
    let raw = read(&pin.path, 128 * 1024, true)?;
    require(digest(&raw) == pin.sha256, "OWNER_REQUEST_CHANGED")?;
    let (request, value, parent) = owner_request(&raw)?;
    let encoded = Zeroizing::new(checked(
        serde_json::to_vec(&request),
        "OWNER_REQUEST_CODEC",
    )?);
    let local_request_id = if parent == "/request" {
        Some(
            value
                .get("local_request_id")
                .and_then(|v| v.as_str())
                .ok_or(Failure("OWNER_REQUEST_BINDING"))?
                .to_owned(),
        )
    } else {
        None
    };
    Ok(OwnerRequestBinding {
        request,
        local_request_id,
        request_sha256: digest(&encoded),
        path: pin.path.clone(),
    })
}
fn pinned_owner_request(pin: &Pin) -> Result<crate::runtime_ipc::RuntimeRequest> {
    Ok(pinned_owner_binding(pin)?.request)
}
fn bind_owner_response(
    binding: &OwnerRequestBinding,
    response: &crate::runtime_ipc::RuntimeResponse,
    value: &serde_json::Value,
    parent: &str,
) -> Result<()> {
    require(
        response
            .command_id
            .as_deref()
            .is_none_or(|id| binding.request.command.command_id() == Some(id)),
        "OWNER_RESPONSE_COMMAND_BINDING",
    )?;
    if parent.is_empty() {
        return Ok(());
    } // Raw IPC has no local envelope ID.
    let local = binding
        .local_request_id
        .as_deref()
        .ok_or(Failure("OWNER_RESPONSE_RETAINED_REQUEST"))?;
    require(
        value.get("local_request_id").and_then(|v| v.as_str()) == Some(local),
        "OWNER_RESPONSE_LOCAL_BINDING",
    )?;
    match value.get("schema").and_then(|v| v.as_str()) {
        Some("cec-wallet-runtime-client-receipt-v1") => {
            require(
                value.get("request_sha256_hex").and_then(|v| v.as_str())
                    == Some(binding.request_sha256.as_str()),
                "OWNER_RESPONSE_HASH_BINDING",
            )?;
        }
        Some("cec-wallet-runtime-client-output-v1") => {
            require(
                value.get("retained_request_file").and_then(|v| v.as_str())
                    == binding.path.to_str()
                    && value.get("original_command_id").and_then(|v| v.as_str())
                        == binding.request.command.command_id(),
                "OWNER_RESPONSE_PATH_ID_BINDING",
            )?;
        }
        _ => return Err(Failure("OWNER_RESPONSE_SCHEMA")),
    }
    Ok(())
}
fn owner_response(
    raw: &[u8],
) -> Result<(
    crate::runtime_ipc::RuntimeResponse,
    serde_json::Value,
    &'static str,
)> {
    let value: serde_json::Value = checked(serde_json::from_slice(raw), "OWNER_RESPONSE_CODEC")?;
    let schema = value
        .get("schema")
        .and_then(|s| s.as_str())
        .ok_or(Failure("OWNER_RESPONSE_SCHEMA"))?;
    if schema == crate::runtime_ipc::SCHEMA {
        let response = checked(serde_json::from_slice(raw), "OWNER_RESPONSE_CODEC")?;
        Ok((response, value, ""))
    } else if schema == "cec-wallet-runtime-client-output-v1" {
        let record: crate::runtime_client::OperatorResult =
            checked(serde_json::from_slice(raw), "OWNER_RESPONSE_CODEC")?;
        require(local_id(&record.local_request_id), "OWNER_RESPONSE_BINDING")?;
        Ok((record.response, value, "/response"))
    } else {
        let record: RetainedOwnerReceipt =
            checked(serde_json::from_slice(raw), "OWNER_RESPONSE_CODEC")?;
        require(
            record.schema == "cec-wallet-runtime-client-receipt-v1"
                && local_id(&record.local_request_id)
                && valid_digest(&record.request_sha256_hex)
                && matches!(
                    record.phase.as_str(),
                    "delivery_attempted_unknown" | "reply_observed"
                ),
            "OWNER_RESPONSE_BINDING",
        )?;
        Ok((record.response, value, "/response"))
    }
}
fn reviewed_owner_fields(e: &Entry, raw: &[u8], network: &Id) -> Result<Zeroizing<Vec<u8>>> {
    use crate::runtime_ipc::{ResponseStatus, TypedRuntimeCommand as Command};
    if e.class == Class::OwnerRequest {
        let (request, mut value, parent) = owner_request(raw)?;
        #[cfg(feature = "pndr-send-candidate")]
        if let Command::ContactPayment { operation } = &request.command {
            use crate::pndr_api::Command as OwnerCommand;
            // Only fields of an independently decoded current owner command
            // are intended private owner data. No class-wide exception applies
            // to logs, arbitrary paths, keys, witnesses or unknown schemas.
            let (base, fields): (&str, &[&str]) = match operation {
                OwnerCommand::Quote { .. } => (
                    "/command/operation",
                    &[
                        "root_hex",
                        "asset_hex",
                        "amount",
                        "fee",
                        "memo",
                        "request_id",
                    ],
                ),
                OwnerCommand::Confirm { .. } => (
                    "/command/operation/quote",
                    &[
                        "root_hex",
                        "asset_hex",
                        "amount",
                        "fee",
                        "memo",
                        "request_id",
                    ],
                ),
                OwnerCommand::CreateRequest { .. } => (
                    "/command/operation",
                    &["root_hex", "asset_hex", "amount", "memo"],
                ),
                _ => ("", &[]),
            };
            for field in fields {
                *value
                    .pointer_mut(&format!("{parent}{base}/{field}"))
                    .ok_or(Failure("OWNER_PAYMENT_FIELD"))? = serde_json::Value::Null;
            }
        }
        Ok(Zeroizing::new(checked(
            serde_json::to_vec(&value),
            "OWNER_REQUEST_CODEC",
        )?))
    } else {
        let binding = pinned_owner_binding(
            e.owner_request
                .as_ref()
                .ok_or(Failure("OWNER_RESPONSE_REQUEST_BINDING"))?,
        )?;
        let (response, mut value, parent) = owner_response(raw)?;
        bind_owner_response(&binding, &response, &value, parent)?;
        let request = binding.request;
        require(
            response.schema == crate::runtime_ipc::SCHEMA,
            "OWNER_RESPONSE_SCHEMA",
        )?;
        if let Some(address) = &response.receive_address {
            let id = request
                .command
                .command_id()
                .ok_or(Failure("OWNER_RECEIVE_REQUEST"))?;
            require(
                response.command_id.as_deref() == Some(id)
                    && response.error_code.is_none()
                    && response.captured_generation.is_none()
                    && response.status == ResponseStatus::Observed
                    && response.command_progress.is_none()
                    && response.transaction_id_hex.is_none()
                    && response.history_page.is_none()
                    && response.export_progress.is_none()
                    && response.payload.is_none()
                    && response.received_spendability.is_none(),
                "OWNER_RECEIVE_FIELDS",
            )?;
            match &request.command {
                Command::Receive { .. } => {}
                Command::CommandStatus { .. } => {
                    let original = pinned_owner_request(
                        e.owner_original_request
                            .as_ref()
                            .ok_or(Failure("OWNER_RECEIVE_ORIGINAL"))?,
                    )?;
                    require(
                        matches!(&original.command, Command::Receive { .. })
                            && original.command.command_id() == Some(id),
                        "OWNER_RECEIVE_ORIGINAL",
                    )?;
                }
                _ => return Err(Failure("OWNER_RECEIVE_REQUEST")),
            }
            checked(
                crate::address::decode_address(address, network),
                "OWNER_ADDRESS_CODEC",
            )?;
            *value
                .pointer_mut(&format!("{parent}/receive_address"))
                .ok_or(Failure("OWNER_ADDRESS_FIELD"))? = serde_json::Value::Null;
        }
        Ok(Zeroizing::new(checked(
            serde_json::to_vec(&value),
            "OWNER_RESPONSE_CODEC",
        )?))
    }
}

fn owned_notes(
    m: &mut Matchers,
    fvk: &FullViewingKey,
    view: &mut VerifiedIncremental,
    network: &Id,
    first: u64,
    notes: Vec<cec_crypto::ReceivedNote>,
    memo_seen: &mut u64,
    memo_nonzero: &mut u64,
    witnesses: &mut usize,
) -> Result<()> {
    for mut received in notes {
        let memo = Zeroizing::new(std::mem::replace(&mut received.memo, [0; 512]));
        m.add(Secret::Rseed, received.note.rseed().as_bytes())?;
        m.add(Secret::Address, &received.address.to_raw_address_bytes())?;
        let address = Zeroizing::new(checked(
            crate::address::encode_address(network, &received.address),
            "ADDRESS_CODEC",
        )?);
        m.add(Secret::Address, address.as_bytes())?;
        *memo_seen += 1;
        if memo.iter().any(|b| *b != 0) {
            *memo_nonzero += 1;
            // Require a sufficiently varied actual memo, not padding/counter text.
            let unique: BTreeSet<_> = memo.iter().copied().collect();
            require(unique.len() >= 8, "MEMO_CANARY_LOW_ENTROPY")?;
            m.add(Secret::Memo, memo.as_ref())?;
        }
        let nf = received.note.nullifier(fvk).to_bytes();
        let pos = first
            .checked_add(received.action_index as u64)
            .ok_or(Failure("POSITION_BOUND"))?;
        // Individual public nullifiers are not secret needles. Bind wallet-local
        // ownership association to origin/position rather than public-chain data.
        m.association(&("owned_note", nf, pos))?;
        // A finite representative current-root path canary, not a full tree dump.
        if *witnesses < 16 {
            let path = checked(view.witness(pos), "SELECTED_WITNESS")?;
            let cm = orchard::note::ExtractedNoteCommitment::from(received.note.commitment());
            require(
                path.root(cm).to_bytes() == view.root(),
                "SELECTED_WITNESS_ROOT",
            )?;
            let mut raw = Zeroizing::new(Vec::with_capacity(1028));
            raw.extend_from_slice(&path.position().to_le_bytes());
            for sibling in path.auth_path() {
                raw.extend_from_slice(&sibling.to_bytes());
            }
            m.add(Secret::Witness, &raw)?;
            *witnesses += 1;
        }
    }
    Ok(())
}
// Canonical age secret-key Bech32 payload; checksum validity is established
// by the real age parser before use. Binary wrapping-key encodings also matter.
fn wrapping_bytes(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let data = text
        .strip_prefix("AGE-SECRET-KEY-1")
        .ok_or(Failure("IDENTITY_CODEC"))?;
    require(data.len() >= 6, "IDENTITY_CODEC")?;
    let alphabet = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut raw = Zeroizing::new(Vec::with_capacity(32));
    for c in data[..data.len() - 6].bytes() {
        let value = alphabet
            .iter()
            .position(|b| *b == c.to_ascii_lowercase())
            .ok_or(Failure("IDENTITY_CODEC"))?;
        acc = ((acc << 5) | value as u32) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            raw.push((acc >> bits) as u8);
        }
    }
    let canonical = raw.len() == 32 && bits < 5 && (acc & ((1 << bits) - 1)) == 0;
    acc.zeroize();
    bits.zeroize();
    require(canonical, "IDENTITY_CODEC")?;
    Ok(raw)
}
fn extract(config: &Config, expected: &str) -> Result<(WalletStore, Matchers, u64, u64)> {
    let genesis = checked(
        config.bootstrap_with_cancel(
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(1800),
        ),
        "GENUINE_BOOTSTRAP",
    )?;
    let c = genesis.ledger().context();
    let context = Context {
        network: c.network,
        config: c.config,
        genesis: genesis.ledger().genesis_hash(),
        profile: c.profile,
    };
    let identity = read(&config.keyring_dir.join("llwr-wallet-id"), 32, true)?;
    let wallet_id: Id = checked(identity.as_slice().try_into(), "WALLET_ID")?;
    let objects = config.wallet_dir.join("indexed-objects-v2");
    let head = checked(
        OpenedJointHead::open(
            &config.keyring_dir,
            &objects.join("objects"),
            context,
            wallet_id,
        ),
        "OWNER_LEASE",
    )?;
    require(
        hex::encode(checked(head.selection_hash(), "SELECTED_HEAD")?) == expected,
        "SELECTED_HEAD_CHANGED",
    )?;
    let mut store = checked(
        WalletStore::open_joint(&objects, head),
        "SELECTED_WALLET_STORE",
    )?;
    let public = config
        .public_pages_v2
        .clone()
        .unwrap_or_else(|| config.wallet_dir.join("public-pages-v2"));
    let mut view = checked(
        VerifiedIncremental::restore(
            &genesis,
            checked(store.joint_head(), "SELECTED_HEAD")?,
            &public,
        ),
        "PROTECTED_PUBLIC_RESTORE",
    )?;
    {
        let metadata = checked(store.metadata(), "SELECTED_METADATA")?;
        require(
            metadata
                .observed_floor
                .as_ref()
                .is_some_and(|f| f.height == view.height() && f.state_hash == view.state_hash())
                && metadata.private_floor.as_ref().is_some_and(|f| {
                    f.height == view.height() && f.state_hash == view.state_hash()
                })
                && metadata.public_scan_count == view.payment_count(),
            "PRIVATE_PUBLIC_FLOOR_MISMATCH",
        )?;
    }
    let seed = checked(store.seed_copy(), "SELECTED_SEED")?;
    let mut m = Matchers::new();
    m.add(Secret::Seed, seed.as_ref())?;
    let spending = checked(
        SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO),
        "SPENDING_KEY",
    )?;
    m.add(Secret::Spending, spending.to_bytes())?;
    let fvk = FullViewingKey::from(&spending);
    let fvk_raw = Zeroizing::new(fvk.to_bytes());
    m.add(Secret::Viewing, fvk_raw.as_ref())?;
    for scope in [Scope::External, Scope::Internal] {
        let ivk = Zeroizing::new(fvk.to_ivk(scope).to_bytes());
        m.add(Secret::Incoming, ivk.as_ref())?;
    }
    let wrapping = read(&config.keyring_dir.join("identity.txt"), 256, true)?;
    let text = checked(std::str::from_utf8(&wrapping), "IDENTITY_CODEC")?;
    require(
        text.trim().starts_with("AGE-SECRET-KEY-1"),
        "IDENTITY_CODEC",
    )?;
    m.add(Secret::Wrapping, text.trim().as_bytes())?;
    let _: age::x25519::Identity = checked(text.trim().parse(), "IDENTITY_CODEC")?;
    let decoded = wrapping_bytes(text.trim())?;
    m.add(Secret::Wrapping, decoded.as_ref())?;
    let mut memo_seen = 0;
    let mut memo_nonzero = 0;
    let mut witnesses = 0;
    for (i, entry) in genesis.ledger().genesis_entries().iter().enumerate() {
        for scope in [Scope::External, Scope::Internal] {
            owned_notes(
                &mut m,
                &fvk,
                &mut view,
                &c.network,
                2 * i as u64,
                entry.trial_decrypt(&fvk.to_ivk(scope)),
                &mut memo_seen,
                &mut memo_nonzero,
                &mut witnesses,
            )?;
        }
    }
    require(view.payment_count() <= MAX_HISTORY, "PUBLIC_HISTORY_BOUND")?;
    let crypto = genesis.crypto();
    let context = genesis.ledger().payment_context();
    for index in 0..view.payment_count() {
        let row = checked(view.payment(index), "SELECTED_PAYMENT")?;
        let bytes = Zeroizing::new(row.payment);
        let hint = checked(
            cec_crypto::unverified_anchor_hint(&bytes, &context),
            "PAYMENT_CONTEXT",
        )?
        .root();
        require(
            checked(view.accepted_root(&hint), "AUTHENTICATED_ROOT")?,
            "PAYMENT_ANCHOR",
        )?;
        let roots = [hint];
        let proof = checked(
            crypto.verify_payment(&bytes, &context, &roots),
            "GENUINE_PAYMENT_VERIFY",
        )?;
        require(proof.tx_id() == &row.tx, "PAYMENT_ID")?;
        for scope in [Scope::External, Scope::Internal] {
            owned_notes(
                &mut m,
                &fvk,
                &mut view,
                &c.network,
                row.first_position,
                proof.trial_decrypt(&fvk.to_ivk(scope)),
                &mut memo_seen,
                &mut memo_nonzero,
                &mut witnesses,
            )?;
        }
    }
    for family in [
        HistoryKind::Operations,
        HistoryKind::Receipts,
        HistoryKind::Events,
    ] {
        let mut cursor = None;
        let mut count = 0u64;
        loop {
            let page = checked(
                store.history(family, cursor.as_ref(), 32),
                "SELECTED_HISTORY",
            )?;
            for item in page.items {
                count += 1;
                require(count <= MAX_HISTORY, "PRIVATE_HISTORY_BOUND")?;
                match item {
                    HistoryItem::Operation(op) => {
                        m.association(&op)?;
                        m.association(&(op.tx, op.original, &op.owned_real_inputs))?;
                    }
                    HistoryItem::Receipt(receipt) => {
                        m.association(&receipt)?;
                    }
                    HistoryItem::Event(event) => {
                        m.association(&event)?;
                        if let EventData::Intent { intent } = event.data {
                            let mut data = checked(store.intent_data(&intent), "RETAINED_INTENT")?;
                            m.association(&data)?;
                            if data.receiver.len() == 43 {
                                m.add(Secret::Address, &data.receiver)?;
                            }
                            for w in &data.witnesses {
                                m.record(Secret::Witness, w)?;
                            }
                            data.receiver.zeroize();
                            for w in &mut data.witnesses {
                                w.siblings.zeroize();
                            }
                            data.inputs.zeroize();
                        }
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
    }
    let selected = checked(
        checked(store.joint_head(), "SELECTED_HEAD")?.selection_hash(),
        "SELECTED_HEAD",
    )?;
    checked(
        store.check_joint_selection(selected),
        "SELECTED_HEAD_CHANGED",
    )?;
    Ok((store, m, memo_seen, memo_nonzero))
}
#[derive(Serialize)]
struct Report {
    schema: &'static str,
    status: &'static str,
    closure_sha256: String,
    files: u64,
    bytes: u64,
    classes: Vec<(&'static str, u64)>,
    memo_disposition: String,
    memo_applicability: &'static str,
    observed_memo_fields: u64,
    nonzero_memo_fields: u64,
    witness_scope: &'static str,
    test_only_scanner: bool,
}
fn run(path: &Path) -> Result<()> {
    let plan_raw = read(path, MAX_PLAN, true)?;
    let plan: Plan = checked(serde_json::from_slice(&plan_raw), "PLAN_CODEC")?;
    plan.validate()?;
    let config_raw = read(&plan.config.path, 65536, true)?;
    require(
        digest(&config_raw) == plan.config.sha256,
        "CONFIG_PIN_CHANGED",
    )?;
    let config = checked(Config::read(&plan.config.path), "CONFIG_CODEC")?;
    let identity_path = config.keyring_dir.join("identity.txt");
    require(
        plan.files
            .iter()
            .filter(|e| e.class == Class::KeyringIdentity)
            .count()
            == 1
            && plan
                .files
                .iter()
                .any(|e| e.class == Class::KeyringIdentity && e.path == identity_path),
        "IDENTITY_EXCEPTION_SCOPE",
    )?;
    for required in [&config.wallet_dir, &config.keyring_dir] {
        require(
            plan.directories.iter().any(|d| &d.path == required),
            "SELECTED_DIRECTORY_NOT_CLOSED",
        )?;
    }
    // Pins for the concrete memo producer and actual wallet consumer are
    // prerequisites, not an unbound applicability assertion supplied by DATA.
    for suffix in [
        "crates/cec-crypto/src/lib.rs",
        "crates/cec-wallet/src/wallet_v2.rs",
        "crates/cec-wallet/src/runtime_privacy_tests.rs",
    ] {
        require(
            plan.files
                .iter()
                .any(|e| e.class == Class::Source && e.path.ends_with(suffix)),
            "REQUIRED_SOURCE_BINDING",
        )?;
    }
    let objects = config.wallet_dir.join("indexed-objects-v2");
    for entry in &plan.files {
        if entry.path.starts_with(&objects) {
            require(
                entry.class == Class::EncryptedStore,
                "PRIVATE_STORE_CLASSIFICATION",
            )?;
        }
        if entry.path.starts_with(&config.keyring_dir) && entry.path != identity_path {
            require(
                matches!(entry.class, Class::KeyringData | Class::Work),
                "PRIVATE_KEYRING_CLASSIFICATION",
            )?;
        }
    }
    let (mut store, m, memo_seen, memo_nonzero) = extract(&config, &plan.selected_head_sha256)?;
    let network = checked(store.metadata(), "SELECTED_METADATA")?.network;
    for (i, n) in m.coverage.iter().enumerate() {
        if i != Secret::Memo as usize {
            require(*n > 0, "SECRET_CLASS_UNOBSERVED")?;
        }
    }
    require(
        memo_seen > 0
            && (plan.memo_disposition == "require_observed" && memo_nonzero > 0
                || plan.memo_disposition == "known_all_zero" && memo_nonzero == 0),
        "MEMO_COVERAGE_UNKNOWN",
    )?;
    let mut total = 0u64;
    for e in &plan.files {
        let private = !matches!(e.class, Class::Source | Class::Support | Class::PublicChain);
        let mut f = file(&e.path, private)?;
        let before = checked(f.metadata(), "FILE_METADATA")?;
        require(
            before.len() == e.bytes && before.mode() & 0o777 == e.mode,
            "FILE_METADATA_CHANGED",
        )?;
        let (mask, hash, count) = m.scan(&mut f, e.class, e.bytes)?;
        let after = checked(f.metadata(), "FILE_METADATA")?;
        require(
            hash == e.sha256
                && count == e.bytes
                && before.ino() == after.ino()
                && before.dev() == after.dev()
                && before.len() == after.len()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec(),
            "FILE_CLOSURE_CHANGED",
        )?;
        let reviewed = if matches!(e.class, Class::OwnerRequest | Class::OwnerResponse) {
            let raw = read(&e.path, 128 * 1024, true)?;
            let projected = reviewed_owner_fields(e, &raw, &network)?;
            // Typed projection may exclude only address fields. All other
            // original raw content remains subject to every secret class.
            require(
                mask & !(1 << Secret::Address as usize) == 0,
                "FORBIDDEN_PRIVATE_PLAINTEXT",
            )?;
            m.mask(Class::Work, &projected)
        } else {
            mask
        };
        require(reviewed == 0, "FORBIDDEN_PRIVATE_PLAINTEXT")?;
        total = total.checked_add(count).ok_or(Failure("BYTE_BOUND"))?;
        // Prove pathname still binds the same regular object after streaming.
        let now = checked(fs::symlink_metadata(&e.path), "FILE_CLOSURE_CHANGED")?;
        require(
            now.is_file() && now.ino() == after.ino() && now.dev() == after.dev(),
            "FILE_CLOSURE_CHANGED",
        )?;
    }
    plan.validate()?;
    // A later file's scan cannot hide modification of an earlier file. Bind the
    // complete declared input closure again after extraction and scanning.
    for e in &plan.files {
        let mut f = file(
            &e.path,
            !matches!(e.class, Class::Source | Class::Support | Class::PublicChain),
        )?;
        let mut h = Sha256::new();
        let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
        let mut n = 0u64;
        loop {
            let got = checked(f.read(&mut chunk), "FINAL_CLOSURE_READ")?;
            if got == 0 {
                break;
            }
            n = n.checked_add(got as u64).ok_or(Failure("BYTE_BOUND"))?;
            require(n <= e.bytes, "FINAL_CLOSURE_CHANGED")?;
            h.update(&chunk[..got]);
        }
        require(
            n == e.bytes && hex::encode(h.finalize()) == e.sha256,
            "FINAL_CLOSURE_CHANGED",
        )?;
    }
    require(
        digest(&read(&plan.config.path, 65536, true)?) == plan.config.sha256,
        "CONFIG_PIN_CHANGED",
    )?;
    let selected = checked(store.joint_head(), "SELECTED_HEAD")?;
    require(
        hex::encode(checked(selected.selection_hash(), "SELECTED_HEAD")?)
            == plan.selected_head_sha256,
        "SELECTED_HEAD_CHANGED",
    )?;
    let expected = checked(selected.selection_hash(), "SELECTED_HEAD")?;
    checked(
        store.check_joint_selection(expected),
        "SELECTED_HEAD_CHANGED",
    )?;
    // Re-close the directories after the last whole-file hash read. Earlier
    // inventory checks cannot account for an unlisted file added during that
    // pass. Quiescence remains an explicit prerequisite, not an atomic snapshot.
    plan.validate()?;
    let report = Report {
        schema: "cec-runtime-privacy-result-v1",
        status: "PASS_SCOPED_T17_SCAN",
        closure_sha256: digest(&plan_raw),
        files: plan.files.len() as u64,
        bytes: total,
        classes: LABELS
            .iter()
            .zip(m.coverage)
            .map(|(s, n)| (*s, n))
            .collect(),
        memo_applicability: if memo_nonzero == 0 {
            "NOT_APPLICABLE_ALL_OBSERVED_OWNED_MEMOS_ZERO_CURRENT_WALLET_EMITS_FIXED_EMPTY"
        } else {
            "OBSERVED_MEANINGFUL_NATIVE_MEMOS"
        },
        memo_disposition: plan.memo_disposition,
        observed_memo_fields: memo_seen,
        nonzero_memo_fields: memo_nonzero,
        witness_scope: "first_16_genuine_owned_current_root_paths_plus_retained_intent_associations",
        test_only_scanner: true,
    };
    let raw = checked(serde_json::to_vec(&report), "REPORT_CODEC")?;
    path_clean(plan.output.parent().ok_or(Failure("OUTPUT_PATH"))?)?;
    let parent = checked(
        fs::metadata(plan.output.parent().ok_or(Failure("OUTPUT_PATH"))?),
        "OUTPUT_OWNER",
    )?;
    require(
        parent.uid() == unsafe { libc::geteuid() } && parent.mode() & 0o077 == 0,
        "OUTPUT_OWNER",
    )?;
    let mut f = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&plan.output),
        "OUTPUT_CREATE",
    )?;
    checked(f.write_all(&raw), "OUTPUT_WRITE")?;
    checked(f.sync_all(), "OUTPUT_SYNC")?;
    checked(
        File::open(plan.output.parent().ok_or(Failure("OUTPUT_PATH"))?).and_then(|f| f.sync_all()),
        "OUTPUT_SYNC",
    )?;
    Ok(())
}
#[test]
#[ignore = "actual selected-v2 owner600 scan plan; quiescent retained state; root-coordinated native bootstrap"]
fn runtime_selected_v2_exact_private_and_candidate_closure() {
    let path = std::env::var_os("CEC_LLWR_RUNTIME_PRIVACY_PLAN600")
        .map(PathBuf::from)
        .expect("PRIVACY_PLAN_REQUIRED");
    if let Err(Failure(code)) = run(&path) {
        panic!("{code}");
    }
}
#[test]
fn canaries_cross_chunks_and_enclosing_base64_without_numeric_amount_matching() {
    let mut m = Matchers::new();
    let raw = [73u8; 32];
    m.add(Secret::Seed, &raw)
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let mut source = vec![b'x'; CHUNK - 7];
    source.extend_from_slice(&raw);
    source.extend_from_slice(b" end");
    let result = m
        .scan(
            &mut source.as_slice(),
            Class::DefaultLog,
            source.len() as u64,
        )
        .unwrap_or_else(|_| panic!("SCAN_FAILED"));
    assert!(result.0 != 0);
    for offset in 0..3 {
        let mut enclosed = vec![12u8; offset];
        enclosed.extend_from_slice(&raw);
        enclosed.extend_from_slice(&[27; 4]);
        let b = cec_api::encode(&enclosed);
        assert!(m.mask(Class::Source, b.as_bytes()) != 0);
    }
    assert_eq!(m.mask(Class::Support, b"amount=1000 counter=256"), 0);
}
#[test]
fn explicit_owner_interfaces_never_exempt_signing_material() {
    assert!(!allowed(Class::OwnerResponse, Secret::Address));
    assert!(!allowed(Class::OwnerRequest, Secret::Association));
    for class in [
        Class::OwnerRequest,
        Class::OwnerResponse,
        Class::OwnerTrace,
        Class::EncryptedStore,
        Class::Archive,
        Class::DefaultLog,
    ] {
        assert!(!allowed(class, Secret::Seed));
        assert!(!allowed(class, Secret::Wrapping));
        assert!(!allowed(class, Secret::Witness));
    }
    assert!(allowed(Class::KeyringIdentity, Secret::Wrapping));
    assert!(!allowed(Class::KeyringIdentity, Secret::Spending));
}
#[test]
fn strict_plan_unknown_class_or_missing_inventory_refuses() {
    assert!(serde_json::from_str::<Class>("\"owner_secret_anything\"").is_err());
    assert!(
        serde_json::from_str::<Directory>("{\"path\":\"/tmp\",\"files\":[],\"skip\":true}")
            .is_err()
    );
    assert!(!valid_digest("UNKNOWN"));
}

#[test]
fn whole_archive_payload_and_private_witness_numeric_json_are_scanned() {
    // Genuine age encryption, disposable key, no mocked financial authority.
    let identity = age::x25519::Identity::generate();
    let raw = Zeroizing::new((0..64).map(|n| (n * 37 + 19) as u8).collect::<Vec<_>>());
    let mut m = Matchers::new();
    m.add(Secret::Seed, &raw)
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let encrypted =
        age::encrypt(&identity.to_public(), &raw).unwrap_or_else(|_| panic!("ENCRYPT_SETUP"));
    let (mask, _, _) = m
        .scan(
            &mut encrypted.as_slice(),
            Class::Archive,
            encrypted.len() as u64,
        )
        .unwrap_or_else(|_| panic!("ARCHIVE_SCAN"));
    assert_eq!(mask, 0);
    let mut malicious = encrypted;
    malicious.extend_from_slice(&raw);
    let (mask, _, _) = m
        .scan(
            &mut malicious.as_slice(),
            Class::Archive,
            malicious.len() as u64,
        )
        .unwrap_or_else(|_| panic!("ARCHIVE_SCAN"));
    assert!(mask != 0);
    let witness = crate::wallet_store::WitnessData {
        position: 17,
        siblings: vec![[29; 32]; 32],
    };
    m.pattern(
        Secret::Witness,
        Zeroizing::new(
            serde_json::to_vec_pretty(&witness).unwrap_or_else(|_| panic!("WITNESS_CODEC")),
        ),
    )
    .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let rendered = Zeroizing::new(
        serde_json::to_vec_pretty(&witness).unwrap_or_else(|_| panic!("WITNESS_CODEC")),
    );
    assert!(m.mask(Class::OwnerResponse, &rendered) != 0);
}

#[test]
fn public_scalar_nullifier_is_not_wallet_association() {
    let mut m = Matchers::new();
    let nf = [97u8; 32];
    m.association(&("owned_note", nf, 128u64))
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    assert_eq!(m.mask(Class::PublicChain, &nf), 0);
    let owned = Zeroizing::new(
        serde_json::to_vec(&("owned_note", nf, 128u64)).unwrap_or_else(|_| panic!("MATCHER_SETUP")),
    );
    assert!(m.mask(Class::Support, &owned) != 0);
}

#[test]
fn declared_disk_inventory_detects_omission_symlink_and_missing_file() {
    use rand_core::RngCore;
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mut nonce = [0u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut nonce)
        .unwrap_or_else(|_| panic!("TEST_RANDOM"));
    let path = std::env::temp_dir().join(format!(
        "cec-runtime-privacy-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    struct OwnedDirectory(PathBuf);
    impl Drop for OwnedDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fs::create_dir(&path).unwrap_or_else(|_| panic!("TEST_DIRECTORY"));
    let owned = OwnedDirectory(path.clone());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|_| panic!("TEST_DIRECTORY"));
    for name in ["declared"] {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path.join(name))
            .unwrap_or_else(|_| panic!("TEST_FILE"));
        f.write_all(b"explicit disposable DATA")
            .unwrap_or_else(|_| panic!("TEST_FILE"));
    }
    let mut before = BTreeSet::new();
    inventory(&path, &mut before).unwrap_or_else(|_| panic!("TEST_INVENTORY"));
    assert_eq!(before.len(), 1);
    let mut declared = file(&path.join("declared"), true).unwrap_or_else(|_| panic!("TEST_FILE"));
    let bytes = declared
        .metadata()
        .unwrap_or_else(|_| panic!("TEST_METADATA"))
        .len();
    let _ = Matchers::new()
        .scan(&mut declared, Class::Work, bytes)
        .unwrap_or_else(|_| panic!("TEST_HASH_PASS"));
    // Introduce an unlisted object after the last declared file hash read.
    let mut late = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path.join("unlisted"))
        .unwrap_or_else(|_| panic!("TEST_FILE"));
    late.write_all(b"late unlisted DATA")
        .unwrap_or_else(|_| panic!("TEST_FILE"));
    drop(late);
    drop(declared);
    let mut actual = BTreeSet::new();
    inventory(&path, &mut actual).unwrap_or_else(|_| panic!("TEST_INVENTORY"));
    assert_eq!(actual.len(), 2);
    let expected = BTreeSet::from([path.join("declared")]);
    assert!(actual != expected);
    assert!(read(&path.join("missing"), 64, true).is_err());
    symlink(path.join("declared"), path.join("alias")).unwrap_or_else(|_| panic!("TEST_SYMLINK"));
    assert!(inventory(&path, &mut BTreeSet::new()).is_err());
    assert!(read(&path.join("alias"), 64, true).is_err());
    drop(owned);
}

#[test]
fn nested_numeric_secret_arrays_with_arbitrary_indentation_cross_chunks() {
    let raw = Zeroizing::new((0..32).map(|n| (n * 13 + 7) as u8).collect::<Vec<_>>());
    let mut m = Matchers::new();
    m.add(Secret::Seed, &raw)
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let mut encoded = Zeroizing::new(Vec::from(b"{\"outer\": {\"nested\": [ [\n".as_slice()));
    for (i, x) in raw.iter().enumerate() {
        if i > 0 {
            encoded.extend_from_slice(b",\n\t ");
        }
        // Longer than both a scan chunk and any seed-array matcher window.
        if i == 17 {
            encoded.extend(std::iter::repeat_n(b' ', CHUNK + 19));
        }
        encoded.extend_from_slice(x.to_string().as_bytes());
    }
    encoded.extend_from_slice(b"\n ] ] } }");
    let (mask, _, _) = m
        .scan(
            &mut encoded.as_slice(),
            Class::DefaultLog,
            encoded.len() as u64,
        )
        .unwrap_or_else(|_| panic!("NUMERIC_SCAN"));
    assert!(mask & (1 << Secret::Seed as usize) != 0);
    assert_eq!(m.mask(Class::Support, b"[100, 200, 256, 8192]"), 0);
}

#[test]
fn actual_private_records_match_hex_base64_and_enclosing_alignments() {
    use crate::wallet_store::{BlobRef, OperationRecord, WitnessData};
    let operation = OperationRecord {
        tx: [33; 32],
        bytes: BlobRef {
            id: [34; 32],
            length: 123,
            chunks: 1,
            digest: [35; 32],
        },
        owned_real_inputs: vec![[36; 32]],
        candidate_scope: vec![[36; 32], [37; 32]],
        original: Some([38; 32]),
        sequence: 11,
    };
    let witness = WitnessData {
        position: 19,
        siblings: vec![[41; 32]; 32],
    };
    let mut m = Matchers::new();
    m.record(Secret::Association, &operation)
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    m.record(Secret::Witness, &witness)
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    for (secret, compact, pretty) in [
        (
            Secret::Association,
            serde_json::to_vec(&operation).unwrap_or_else(|_| panic!("RECORD_CODEC")),
            serde_json::to_vec_pretty(&operation).unwrap_or_else(|_| panic!("RECORD_CODEC")),
        ),
        (
            Secret::Witness,
            serde_json::to_vec(&witness).unwrap_or_else(|_| panic!("RECORD_CODEC")),
            serde_json::to_vec_pretty(&witness).unwrap_or_else(|_| panic!("RECORD_CODEC")),
        ),
    ] {
        for raw in [Zeroizing::new(compact), Zeroizing::new(pretty)] {
            assert!(m.mask(Class::OwnerTrace, &raw) & (1 << secret as usize) != 0);
            for encoded in [
                hex::encode(raw.as_slice()),
                hex::encode_upper(raw.as_slice()),
                cec_api::encode(&raw),
            ] {
                let encoded = Zeroizing::new(encoded);
                assert!(m.mask(Class::Work, encoded.as_bytes()) & (1 << secret as usize) != 0);
            }
            for offset in 0..3 {
                let mut enclosing = Zeroizing::new(vec![23; offset]);
                enclosing.extend_from_slice(&raw);
                enclosing.extend_from_slice(&[91; 5]);
                let encoded = Zeroizing::new(cec_api::encode(&enclosing));
                assert!(m.mask(Class::Archive, encoded.as_bytes()) & (1 << secret as usize) != 0);
            }
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
#[test]
fn owner_request_exclusion_is_exact_current_payment_fields_only() {
    use crate::pndr_api::{Command as OwnerCommand, Quote, ServiceAllowance};
    use crate::runtime_ipc::{RuntimeRequest, TypedRuntimeCommand as Command};
    let network = [71; 32];
    let root = "11".repeat(32);
    let asset = "aa".repeat(32);
    let memo = "owner-private-fixture-memo";
    let amount = 123_456_789_012_345u64;
    let fee = 823_456_789u64;
    let mut m = Matchers::new();
    for value in [&root, &asset] {
        m.add(Secret::Association, value.as_bytes())
            .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    }
    for value in [amount.to_string(), fee.to_string()] {
        m.pattern(Secret::Association, Zeroizing::new(value.into_bytes()))
            .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    }
    m.pattern(Secret::Memo, Zeroizing::new(memo.as_bytes().to_vec()))
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let seed = Zeroizing::new([63u8; 32]);
    m.add(Secret::Seed, seed.as_ref())
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let quote = Quote {
        quote_id: "22".repeat(32),
        root_hex: root.clone(),
        asset_hex: asset.clone(),
        amount,
        fee,
        bundle_id_hex: "33".repeat(32),
        policy_commitment_hex: "44".repeat(32),
        network_hex: hex::encode(network),
        config_hex: "55".repeat(32),
        profile_hex: "66".repeat(32),
        genesis_hex: "77".repeat(32),
        memo: memo.into(),
        request_id: None,
        valid_until: 100,
        service_allowance: ServiceAllowance::Covered,
    };
    let entry = Entry {
        path: PathBuf::from("/fixture/one.request.json"),
        sha256: String::new(),
        bytes: 0,
        mode: 0o600,
        class: Class::OwnerRequest,
        owner_request: None,
        owner_original_request: None,
    };
    for operation in [
        OwnerCommand::Quote {
            root_hex: root,
            asset_hex: asset,
            amount,
            fee,
            memo: memo.into(),
            request_id: None,
        },
        OwnerCommand::Confirm {
            command_id: "01".repeat(16),
            quote,
        },
    ] {
        let raw = Zeroizing::new(
            serde_json::to_vec(&RuntimeRequest {
                schema: crate::runtime_ipc::SCHEMA.into(),
                command: Command::ContactPayment { operation },
            })
            .unwrap_or_else(|_| panic!("REQUEST_CODEC")),
        );
        assert!(m.mask(Class::OwnerRequest, &raw) != 0);
        let projected = reviewed_owner_fields(&entry, &raw, &network)
            .unwrap_or_else(|_| panic!("OWNER_FIELD_REVIEW"));
        assert_eq!(m.mask(Class::Work, &projected), 0);
        // A current typed private command is still prohibited in public/log
        // surfaces; only the exact owner-field review creates the scoped view.
        assert!(m.mask(Class::DefaultLog, &raw) != 0);
        assert!(m.mask(Class::PublicChain, &raw) != 0);
    }
    let raw = Zeroizing::new(
        serde_json::to_vec(&RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: Command::Export {
                command_id: "03".repeat(16),
                path: format!("/fixture/{}", hex::encode(&*seed)),
            },
        })
        .unwrap_or_else(|_| panic!("REQUEST_CODEC")),
    );
    let projected = reviewed_owner_fields(&entry, &raw, &network)
        .unwrap_or_else(|_| panic!("OWNER_FIELD_REVIEW"));
    assert!(m.mask(Class::Work, &projected) != 0);
    let unknown=br#"{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"contact_payment","operation":{"operation":"quote","root_hex":"x","asset_hex":"x","amount":"1","fee":"0","memo":[],"request_id":null}}}"#;
    assert!(reviewed_owner_fields(&entry, unknown, &network).is_err());
    assert!(!allowed(Class::OwnerTrace, Secret::Association));
    assert!(!allowed(Class::OwnerResponse, Secret::Memo));
    assert!(!allowed(Class::OwnerRequest, Secret::Seed));
}

#[test]
fn owner_receive_response_requires_pinned_matching_request_and_exact_fields() {
    use crate::runtime_ipc::{
        ResponseStatus, RuntimeRequest, RuntimeResponse, TypedRuntimeCommand as Command,
    };
    use rand_core::RngCore;
    use std::os::unix::fs::PermissionsExt;
    let mut nonce = [0u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut nonce)
        .unwrap_or_else(|_| panic!("TEST_RANDOM"));
    let directory = std::env::temp_dir().join(format!(
        "cec-privacy-response-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    struct OwnedDirectory(PathBuf);
    impl Drop for OwnedDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fs::create_dir(&directory).unwrap_or_else(|_| panic!("TEST_DIRECTORY"));
    let owned = OwnedDirectory(directory.clone());
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|_| panic!("TEST_DIRECTORY"));
    let network = [71u8; 32];
    let seed = Zeroizing::new([61u8; 32]);
    let spending = SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
        .unwrap_or_else(|_| panic!("TEST_KEY"));
    let fvk = FullViewingKey::from(&spending);
    let address = Zeroizing::new(
        crate::address::encode_address(
            &network,
            &fvk.address_at(zip32::DiversifierIndex::from([0; 11]), Scope::External),
        )
        .unwrap_or_else(|_| panic!("TEST_ADDRESS")),
    );
    let id = "19".repeat(16);
    let request = RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: Command::Receive {
            command_id: id.clone(),
        },
    };
    let raw =
        Zeroizing::new(serde_json::to_vec(&request).unwrap_or_else(|_| panic!("TEST_REQUEST")));
    let path = directory.join("receive.request.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|_| panic!("TEST_FILE"));
    file.write_all(&raw).unwrap_or_else(|_| panic!("TEST_FILE"));
    drop(file);
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.command_id = Some(id);
    response.receive_address = Some(address.to_string());
    let entry = Entry {
        path: directory.join("receive.response.json"),
        sha256: String::new(),
        bytes: 0,
        mode: 0o600,
        class: Class::OwnerResponse,
        owner_request: Some(Pin {
            path,
            sha256: digest(&raw),
        }),
        owner_original_request: None,
    };
    let mut m = Matchers::new();
    m.add(Secret::Address, address.as_bytes())
        .unwrap_or_else(|_| panic!("MATCHER_SETUP"));
    let raw =
        Zeroizing::new(serde_json::to_vec(&response).unwrap_or_else(|_| panic!("RESPONSE_CODEC")));
    assert!(m.mask(Class::DefaultLog, &raw) != 0);
    assert!(m.mask(Class::OwnerTrace, &raw) != 0);
    let projected = reviewed_owner_fields(&entry, &raw, &network)
        .unwrap_or_else(|_| panic!("OWNER_FIELD_REVIEW"));
    assert_eq!(m.mask(Class::Work, &projected), 0);
    let mut unexpected: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or_else(|_| panic!("RESPONSE_CODEC"));
    unexpected["private_witness"] = serde_json::json!(vec![42u8; 32]);
    let unexpected = Zeroizing::new(
        serde_json::to_vec(&unexpected).unwrap_or_else(|_| panic!("RESPONSE_CODEC")),
    );
    assert!(reviewed_owner_fields(&entry, &unexpected, &network).is_err());
    response.command_id = Some("20".repeat(16));
    let mismatch =
        Zeroizing::new(serde_json::to_vec(&response).unwrap_or_else(|_| panic!("RESPONSE_CODEC")));
    assert!(reviewed_owner_fields(&entry, &mismatch, &network).is_err());
    assert!(
        reviewed_owner_fields(&entry, b"age-encryption.org/v1\n ciphertext DATA", &network)
            .is_err()
    );
    drop(owned);
}

#[test]
fn retained_response_envelopes_bind_exact_local_hash_path_and_original_id() {
    use crate::runtime_ipc::{
        ResponseStatus, RuntimeRequest, RuntimeResponse, TypedRuntimeCommand as Command,
    };
    let command_id = "31".repeat(16);
    let local = "32".repeat(16);
    let request = RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: Command::Receive {
            command_id: command_id.clone(),
        },
    };
    let encoded =
        Zeroizing::new(serde_json::to_vec(&request).unwrap_or_else(|_| panic!("TEST_REQUEST")));
    let binding = OwnerRequestBinding {
        request,
        local_request_id: Some(local.clone()),
        request_sha256: digest(&encoded),
        path: PathBuf::from("/owner/client/retained.request.json"),
    };
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.command_id = Some(command_id.clone());
    let receipt = serde_json::json!({"schema":"cec-wallet-runtime-client-receipt-v1","local_request_id":local,"request_sha256_hex":binding.request_sha256,"phase":"reply_observed","response":response});
    let receipt_raw =
        Zeroizing::new(serde_json::to_vec(&receipt).unwrap_or_else(|_| panic!("TEST_RECEIPT")));
    let (parsed, value, parent) =
        owner_response(&receipt_raw).unwrap_or_else(|_| panic!("TEST_RECEIPT"));
    assert!(bind_owner_response(&binding, &parsed, &value, parent).is_ok());
    for field in ["local_request_id", "request_sha256_hex"] {
        let mut invalid = value.clone();
        invalid[field] = serde_json::Value::String("33".repeat(if field == "local_request_id" {
            16
        } else {
            32
        }));
        assert!(bind_owner_response(&binding, &parsed, &invalid, parent).is_err());
    }
    let output = crate::runtime_client::OperatorResult {
        schema: "cec-wallet-runtime-client-output-v1".into(),
        local_request_id: binding.local_request_id.clone().unwrap_or_default(),
        retained_request_file: binding.path.to_str().unwrap_or_default().into(),
        original_command_id: Some(command_id),
        response,
    };
    let output_raw =
        Zeroizing::new(serde_json::to_vec(&output).unwrap_or_else(|_| panic!("TEST_OUTPUT")));
    let (parsed, value, parent) =
        owner_response(&output_raw).unwrap_or_else(|_| panic!("TEST_OUTPUT"));
    assert!(bind_owner_response(&binding, &parsed, &value, parent).is_ok());
    for (field, wrong) in [
        ("local_request_id", "33".repeat(16)),
        (
            "retained_request_file",
            "/owner/client/different.request.json".into(),
        ),
        ("original_command_id", "34".repeat(16)),
    ] {
        let mut invalid = value.clone();
        invalid[field] = serde_json::Value::String(wrong);
        assert!(bind_owner_response(&binding, &parsed, &invalid, parent).is_err());
    }
    let raw_binding = OwnerRequestBinding {
        request: binding.request.clone(),
        local_request_id: None,
        request_sha256: binding.request_sha256.clone(),
        path: binding.path.clone(),
    };
    assert!(bind_owner_response(&raw_binding, &parsed, &value, parent).is_err());
    assert!(bind_owner_response(&raw_binding, &parsed, &serde_json::Value::Null, "").is_ok());
}

#[test]
fn sparse_plan_metadata_limit_refuses_max_plus_one_before_payload_read() {
    use rand_core::RngCore;
    use std::os::unix::fs::PermissionsExt;
    let mut nonce = [0u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut nonce)
        .unwrap_or_else(|_| panic!("TEST_RANDOM"));
    let directory = std::env::temp_dir().join(format!(
        "cec-privacy-bound-{}-{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    struct OwnedDirectory(PathBuf);
    impl Drop for OwnedDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fs::create_dir(&directory).unwrap_or_else(|_| panic!("TEST_DIRECTORY"));
    let owned = OwnedDirectory(directory.clone());
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|_| panic!("TEST_DIRECTORY"));
    let path = directory.join("sparse-plan.json");
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|_| panic!("TEST_FILE"));
    f.set_len(MAX_PLAN as u64)
        .unwrap_or_else(|_| panic!("TEST_FILE"));
    // This is exact maximum METADATA admission, not reading/scanning 512MiB.
    assert!(
        admit_length(
            f.metadata()
                .unwrap_or_else(|_| panic!("TEST_METADATA"))
                .len(),
            MAX_PLAN
        )
        .is_ok()
    );
    f.set_len(MAX_PLAN as u64 + 1)
        .unwrap_or_else(|_| panic!("TEST_FILE"));
    assert!(matches!(
        read(&path, MAX_PLAN, true),
        Err(Failure("READ_BOUND"))
    ));
    assert!(admit_files(MAX_FILES).is_ok());
    assert!(admit_files(MAX_FILES + 1).is_err());
    drop(f);
    drop(owned);
}
