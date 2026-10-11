//! Public v3 is a transport envelope, never authority to change an inner format.
//! Members are encrypted in bounded chunks; the encrypted manifest commits their
//! ordered names, original bytes, modes, domains and complete chunk layout.
use super::{Result, check, digest};
use age::{secrecy::ExposeSecret, x25519};
use cec_swap_core::Hash;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const SCHEMA: &str = "cec-eth-public-recovery-v3";
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const CHUNK_PLAIN: usize = 15 * 1024 * 1024;
const CHUNK_CIPHER: u64 = 16 * MIB;
const MANIFEST: usize = 32 * 1024 * 1024;
const TOTAL: u64 = 16 * GIB;
const FILES: usize = 131072;
const CHUNKS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Domain {
    Observation,
    ObservationObject,
    Snapshot,
    SnapshotObject,
    Native,
    Metadata,
}
#[derive(Clone)]
pub(super) enum Source {
    File(PathBuf),
    Bytes(Vec<u8>),
}
#[derive(Clone)]
pub(super) struct Input {
    pub name: String,
    pub domain: Domain,
    pub source: Source,
    pub mode: u32,
    pub expected_sha256: Option<Hash>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Span {
    chunk: usize,
    offset: u64,
    bytes: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    domain: Domain,
    bytes: u64,
    sha256: Hash,
    mode: u32,
    spans: Vec<Span>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    sequence: usize,
    bytes: u64,
    plaintext: u64,
    sha256: Hash,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    policy: Hash,
    metadata: Value,
    members: Vec<Member>,
    chunks: Vec<Chunk>,
    ciphertext_bytes: u64,
    #[serde(default)]
    retained_usage: Option<cec_swap_core::public_store::Usage>,
}
#[derive(Default, Clone, Copy, Serialize, Deserialize)]
pub(super) struct Counters {
    pub ciphertext_bytes: u64,
    pub files: u64,
    pub chunks: u64,
    pub observation_bytes: u64,
    pub snapshot_bytes: u64,
    pub native_bytes: u64,
    pub metadata_bytes: u64,
    pub observation_records: u64,
    pub snapshots: u64,
    pub native_heights: u64,
    pub audit_entries: u64,
}

fn path(path: &Path) -> Result<()> {
    check(path.is_absolute(), "PUBLIC_RECOVERY_ABSOLUTE_PATH")?;
    let mut current = PathBuf::new();
    for part in path.components() {
        check(
            matches!(part, Component::RootDir | Component::Normal(_)),
            "PUBLIC_RECOVERY_PATH",
        )?;
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(m) => check(!m.file_type().is_symlink(), "PUBLIC_RECOVERY_SYMLINK")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && !name.starts_with('/')
        && name.split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}
fn owner_dir(p: &Path) -> Result<()> {
    path(p)?;
    let m = fs::symlink_metadata(p)?;
    check(
        m.is_dir() && m.mode() & 0o077 == 0 && m.uid() == fs::metadata("/proc/self")?.uid(),
        "PUBLIC_RECOVERY_PERMISSIONS",
    )
}
fn new_dir(p: &Path) -> Result<()> {
    path(p)?;
    DirBuilder::new().mode(0o700).create(p)?;
    File::open(p.parent().ok_or("PUBLIC_RECOVERY_PARENT")?)?.sync_all()?;
    Ok(())
}
fn new_file(p: &Path) -> Result<File> {
    path(p)?;
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(0x20000 | 0x800)
        .open(p)?)
}
fn write_new(p: &Path, b: &[u8]) -> Result<()> {
    let mut f = new_file(p)?;
    f.write_all(b)?;
    f.sync_all()?;
    File::open(p.parent().ok_or("PUBLIC_RECOVERY_PARENT")?)?.sync_all()?;
    Ok(())
}
fn open(p: &Path) -> Result<File> {
    path(p)?;
    let before = fs::symlink_metadata(p)?;
    check(
        before.is_file()
            && before.mode() & 0o077 == 0
            && before.uid() == fs::metadata("/proc/self")?.uid(),
        "PUBLIC_RECOVERY_PERMISSIONS",
    )?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(p)?;
    let after = f.metadata()?;
    check(
        before.dev() == after.dev() && before.ino() == after.ino() && before.len() == after.len(),
        "PUBLIC_RECOVERY_FILE_CHANGED",
    )?;
    Ok(f)
}
fn bounded(p: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let f = open(p)?;
    check(f.metadata()?.len() <= limit as u64, "PUBLIC_RECOVERY_SIZE")?;
    let mut b = Zeroizing::new(Vec::new());
    f.take(limit as u64 + 1).read_to_end(&mut b)?;
    check(b.len() <= limit, "PUBLIC_RECOVERY_SIZE")?;
    Ok(b)
}
fn encrypt(id: &x25519::Identity, b: &[u8]) -> Result<Vec<u8>> {
    age::encrypt(&id.to_public(), b).map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION".into())
}
fn decrypt(id: &x25519::Identity, b: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let d = age::Decryptor::new_buffered(b).map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    let mut r = d
        .decrypt(std::iter::once(id as &dyn age::Identity))
        .map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    let mut raw = Zeroizing::new(Vec::new());
    (&mut r)
        .take(limit as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    check(raw.len() <= limit, "PUBLIC_RECOVERY_SIZE")?;
    Ok(raw)
}
fn identity(keyring: &Path) -> Result<x25519::Identity> {
    owner_dir(keyring)?;
    let b = bounded(&keyring.join("identity.txt"), 256)?;
    std::str::from_utf8(&b)
        .map_err(|_| "PUBLIC_RECOVERY_KEY")?
        .parse()
        .map_err(|_| "PUBLIC_RECOVERY_KEY".into())
}
fn counters(m: &Manifest) -> Result<Counters> {
    check(
        m.schema == SCHEMA && m.policy == cec_swap_core::public_policy::policy_digest(),
        "PUBLIC_RECOVERY_SCHEMA_POLICY",
    )?;
    check(
        m.members.len() <= FILES && m.chunks.len() <= CHUNKS,
        "PUBLIC_RECOVERY_COUNT",
    )?;
    let mut c = Counters {
        files: m.members.len() as u64,
        chunks: m.chunks.len() as u64,
        ..Default::default()
    };
    let mut previous = None;
    // Every chunk byte is assigned once, in exact stream order. Reordered ranges,
    // overlap, holes and reordered members all fail even if their hashes match.
    let mut cursor = (0usize, 0u64);
    for f in &m.members {
        check(
            safe_name(&f.name) && previous.is_none_or(|p: &str| p < f.name.as_str()),
            "PUBLIC_RECOVERY_MEMBER_ORDER",
        )?;
        previous = Some(&f.name);
        check(matches!(f.mode, 0o400 | 0o600), "PUBLIC_RECOVERY_MODE")?;
        let mut length = 0u64;
        for s in &f.spans {
            if cursor.0 < m.chunks.len() && cursor.1 == m.chunks[cursor.0].plaintext {
                cursor = (cursor.0 + 1, 0);
            }
            check(
                (s.chunk, s.offset) == cursor && s.bytes > 0,
                "PUBLIC_RECOVERY_SPAN_ORDER",
            )?;
            let chunk = m.chunks.get(s.chunk).ok_or("PUBLIC_RECOVERY_CHUNK")?;
            cursor.1 = cursor
                .1
                .checked_add(s.bytes)
                .ok_or("PUBLIC_RECOVERY_SIZE")?;
            check(cursor.1 <= chunk.plaintext, "PUBLIC_RECOVERY_SPAN")?;
            length = length.checked_add(s.bytes).ok_or("PUBLIC_RECOVERY_SIZE")?;
        }
        check(length == f.bytes, "PUBLIC_RECOVERY_LENGTH")?;
        match f.domain {
            Domain::Observation => {
                check(f.bytes <= 64 * 1024, "PUBLIC_RECOVERY_OBSERVATION_LIMIT")?;
                c.observation_records += 1;
            }
            Domain::Snapshot => {
                check(f.bytes <= 4 * MIB, "PUBLIC_RECOVERY_SNAPSHOT_LIMIT")?;
                c.snapshots += 1;
            }
            Domain::Native => {
                if f.name.starts_with("native/history/block-") {
                    c.native_heights += 1;
                }
            }
            Domain::ObservationObject => c.observation_records += 1,
            Domain::SnapshotObject | Domain::Metadata => (),
        }
        let slot = match f.domain {
            Domain::Observation | Domain::ObservationObject => &mut c.observation_bytes,
            Domain::Snapshot | Domain::SnapshotObject => &mut c.snapshot_bytes,
            Domain::Native => &mut c.native_bytes,
            Domain::Metadata => &mut c.metadata_bytes,
        };
        *slot = slot.checked_add(f.bytes).ok_or("PUBLIC_RECOVERY_SIZE")?;
    }
    if cursor.0 < m.chunks.len() && cursor.1 == m.chunks[cursor.0].plaintext {
        cursor = (cursor.0 + 1, 0);
    }
    check(
        cursor == (m.chunks.len(), 0),
        "PUBLIC_RECOVERY_UNASSIGNED_BYTES",
    )?;
    for (i, k) in m.chunks.iter().enumerate() {
        check(
            k.sequence == i
                && k.bytes > 0
                && k.bytes <= CHUNK_CIPHER
                && k.plaintext > 0
                && k.plaintext <= CHUNK_PLAIN as u64,
            "PUBLIC_RECOVERY_CHUNK_LIMIT",
        )?;
        c.ciphertext_bytes = c
            .ciphertext_bytes
            .checked_add(k.bytes)
            .ok_or("PUBLIC_RECOVERY_SIZE")?;
    }
    check(
        c.ciphertext_bytes == m.ciphertext_bytes && c.ciphertext_bytes <= TOTAL,
        "PUBLIC_RECOVERY_TOTAL",
    )?;
    for (index, chunk) in m.chunks.iter().enumerate() {
        let overhead = chunk
            .bytes
            .checked_sub(chunk.plaintext)
            .ok_or("PUBLIC_RECOVERY_CHUNK_LENGTH")?;
        let mut weights = [0u64; 4];
        for f in &m.members {
            let d = match f.domain {
                Domain::Observation | Domain::ObservationObject => 0,
                Domain::Snapshot | Domain::SnapshotObject => 1,
                Domain::Native => 2,
                Domain::Metadata => 3,
            };
            for span in &f.spans {
                if span.chunk == index {
                    weights[d] += span.bytes;
                }
            }
        }
        let mut assigned = 0u64;
        let last = weights
            .iter()
            .rposition(|n| *n > 0)
            .ok_or("PUBLIC_RECOVERY_CHUNK_LENGTH")?;
        for (i, weight) in weights.into_iter().enumerate() {
            if weight == 0 {
                continue;
            }
            let debit = if i == last {
                overhead - assigned
            } else {
                ((overhead as u128 * weight as u128) / chunk.plaintext as u128) as u64
            };
            assigned += debit;
            let slot = match i {
                0 => &mut c.observation_bytes,
                1 => &mut c.snapshot_bytes,
                2 => &mut c.native_bytes,
                _ => &mut c.metadata_bytes,
            };
            *slot = slot.checked_add(debit).ok_or("PUBLIC_RECOVERY_SIZE")?;
        }
    }
    check(
        c.observation_records <= 65536 && c.snapshots <= 384 && c.native_heights <= 65536,
        "PUBLIC_RECOVERY_DOMAIN_COUNT",
    )?;
    check(
        c.observation_bytes <= 4 * GIB
            && c.snapshot_bytes <= 2 * GIB
            && c.native_bytes <= 8 * GIB
            && c.metadata_bytes <= 2 * GIB,
        "PUBLIC_RECOVERY_DOMAIN_QUOTA",
    )?;
    if let Some(retained) = m.retained_usage {
        retained.validate(cec_swap_core::public_store::WriteClass::EssentialRecovery)?;
        c.observation_bytes = c.observation_bytes.max(retained.observation_bytes);
        c.snapshot_bytes = c.snapshot_bytes.max(retained.snapshot_bytes);
        c.native_bytes = c.native_bytes.max(retained.native_bytes);
        c.metadata_bytes = c.metadata_bytes.max(retained.metadata_bytes);
        c.audit_entries = retained.audit_entries;
        c.observation_records = c.observation_records.max(retained.observation_records);
        c.snapshots = c.snapshots.max(retained.snapshots);
        c.native_heights = c.native_heights.max(retained.native_heights);
        c.files = c.files.max(retained.files);
        c.chunks = c.chunks.max(retained.chunks);
    }
    c.usage()
        .validate(cec_swap_core::public_store::WriteClass::EssentialRecovery)?;
    Ok(c)
}
impl Counters {
    fn usage(&self) -> cec_swap_core::public_store::Usage {
        cec_swap_core::public_store::Usage {
            observation_bytes: self.observation_bytes,
            snapshot_bytes: self.snapshot_bytes,
            native_bytes: self.native_bytes,
            metadata_bytes: self.metadata_bytes,
            observation_records: self.observation_records,
            snapshots: self.snapshots,
            audit_entries: self.audit_entries,
            files: self.files,
            chunks: self.chunks,
            native_heights: self.native_heights,
        }
    }
}
fn check_disk(directory: &Path, projected: u64, files: u64) -> Result<()> {
    let usage = cec_swap_core::public_store::Usage {
        metadata_bytes: projected,
        files,
        ..Default::default()
    };
    usage
        .check_disk(directory)
        .map_err(|_| "PUBLIC_RECOVERY_DISK_HEADROOM".into())
}
fn commit_chunk(
    id: &x25519::Identity,
    dir: &Path,
    raw: &mut Zeroizing<Vec<u8>>,
    chunks: &mut Vec<Chunk>,
) -> Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    check(chunks.len() < CHUNKS, "PUBLIC_RECOVERY_CHUNKS")?;
    let projected = chunks
        .iter()
        .map(|c| c.bytes)
        .sum::<u64>()
        .checked_add(raw.len() as u64 + MIB)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check_disk(dir, projected, chunks.len() as u64)?;
    let cipher = encrypt(id, raw)?;
    check(
        cipher.len() as u64 <= CHUNK_CIPHER,
        "PUBLIC_RECOVERY_CHUNK_LIMIT",
    )?;
    let sequence = chunks.len();
    write_new(&dir.join(format!("chunk-{sequence:04}.age")), &cipher)?;
    chunks.push(Chunk {
        sequence,
        bytes: cipher.len() as u64,
        plaintext: raw.len() as u64,
        sha256: digest(&cipher),
    });
    raw.clear();
    Ok(())
}

/// Caller holds all original store leases until export and source rechecks finish.
/// Partial outputs remain as evidence; complete.json is the last durable write.
pub(super) fn export(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    inputs: Vec<Input>,
) -> Result<Counters> {
    export_inner(directory, keyring, metadata, inputs, None)
}
pub(super) fn export_with_budget(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    inputs: Vec<Input>,
    budget: &cec_swap_core::public_store::SharedRoleBudget,
) -> Result<Counters> {
    export_inner(directory, keyring, metadata, inputs, Some(budget))
}
fn export_inner(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    mut inputs: Vec<Input>,
    budget: Option<&cec_swap_core::public_store::SharedRoleBudget>,
) -> Result<Counters> {
    path(directory)?;
    path(keyring)?;
    check(
        !directory.starts_with(keyring) && !keyring.starts_with(directory),
        "PUBLIC_RECOVERY_PATH_OVERLAP",
    )?;
    check(
        !directory.try_exists()? && !keyring.try_exists()?,
        "PUBLIC_RECOVERY_FRESH_DESTINATION",
    )?;
    check(inputs.len() <= FILES, "PUBLIC_RECOVERY_FILES")?;
    inputs.sort_by(|a, b| a.name.cmp(&b.name));
    check(
        inputs.windows(2).all(|w| w[0].name != w[1].name)
            && inputs.iter().all(|f| safe_name(&f.name)),
        "PUBLIC_RECOVERY_MEMBER",
    )?;
    let projected = inputs.iter().try_fold(0u64, |sum, f| -> Result<u64> {
        let size = match &f.source {
            Source::File(p) => open(p)?.metadata()?.len(),
            Source::Bytes(b) => b.len() as u64,
        };
        sum.checked_add(size)
            .ok_or_else(|| "PUBLIC_RECOVERY_SIZE".into())
    })?;
    check(projected <= TOTAL, "PUBLIC_RECOVERY_TOTAL")?;
    check_disk(
        directory.parent().ok_or("PUBLIC_RECOVERY_PARENT")?,
        projected
            .checked_add(MANIFEST as u64 + CHUNKS as u64 * 1024)
            .ok_or("PUBLIC_RECOVERY_SIZE")?,
        inputs.len() as u64,
    )?;
    new_dir(directory)?;
    new_dir(keyring)?;
    let id = x25519::Identity::generate();
    write_new(
        &keyring.join("identity.txt"),
        id.to_string().expose_secret().as_bytes(),
    )?;
    let mut m = Manifest {
        schema: SCHEMA.into(),
        policy: cec_swap_core::public_policy::policy_digest(),
        metadata,
        members: Vec::new(),
        chunks: Vec::new(),
        ciphertext_bytes: 0,
        retained_usage: budget.map(|b| b.usage()).transpose()?,
    };
    let mut raw = Zeroizing::new(Vec::with_capacity(CHUNK_PLAIN));
    for input in inputs {
        check(
            !matches!(&input.source,Source::File(p) if p.starts_with(directory) || p.starts_with(keyring)),
            "PUBLIC_RECOVERY_SOURCE_OVERLAP",
        )?;
        let mut reader: Box<dyn Read> = match &input.source {
            Source::File(p) => Box::new(open(p)?),
            Source::Bytes(b) => Box::new(std::io::Cursor::new(b)),
        };
        let expected = match &input.source {
            Source::File(p) => open(p)?.metadata()?.len(),
            Source::Bytes(b) => b.len() as u64,
        };
        let mut f = Member {
            name: input.name,
            domain: input.domain,
            bytes: expected,
            sha256: [0; 32],
            mode: input.mode,
            spans: Vec::new(),
        };
        let mut sha = Sha256::new();
        let mut length = 0u64;
        loop {
            if raw.len() == CHUNK_PLAIN {
                commit_chunk(&id, directory, &mut raw, &mut m.chunks)?;
            }
            let offset = raw.len();
            let remaining = CHUNK_PLAIN - offset;
            let mut buffer = [0u8; 64 * 1024];
            let n = reader.read(&mut buffer[..remaining.min(64 * 1024)])?;
            if n == 0 {
                break;
            }
            sha.update(&buffer[..n]);
            raw.extend_from_slice(&buffer[..n]);
            length = length.checked_add(n as u64).ok_or("PUBLIC_RECOVERY_SIZE")?;
            check(length <= expected, "PUBLIC_RECOVERY_FILE_CHANGED")?;
            if let Some(last) = f.spans.last_mut().filter(|s| s.chunk == m.chunks.len()) {
                last.bytes += n as u64;
            } else {
                f.spans.push(Span {
                    chunk: m.chunks.len(),
                    offset: offset as u64,
                    bytes: n as u64,
                });
            }
        }
        check(length == expected, "PUBLIC_RECOVERY_FILE_CHANGED")?;
        f.sha256 = sha.finalize().into();
        check(
            input
                .expected_sha256
                .is_none_or(|expected| expected == f.sha256),
            "PUBLIC_RECOVERY_FILE_CHANGED",
        )?;
        if let Source::File(p) = &input.source {
            check(
                open(p)?.metadata()?.len() == length,
                "PUBLIC_RECOVERY_FILE_CHANGED",
            )?;
        }
        m.members.push(f);
    }
    commit_chunk(&id, directory, &mut raw, &mut m.chunks)?;
    m.ciphertext_bytes = m.chunks.iter().map(|c| c.bytes).sum();
    let mut c = counters(&m)?;
    let manifest = Zeroizing::new(serde_json::to_vec(&m)?);
    check(manifest.len() <= MANIFEST, "PUBLIC_RECOVERY_MANIFEST_LIMIT")?;
    let cipher = encrypt(&id, &manifest)?;
    check(cipher.len() <= MANIFEST, "PUBLIC_RECOVERY_MANIFEST_LIMIT")?;
    c.ciphertext_bytes = c
        .ciphertext_bytes
        .checked_add(cipher.len() as u64)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(c.ciphertext_bytes <= TOTAL, "PUBLIC_RECOVERY_TOTAL")?;
    c.metadata_bytes = c
        .metadata_bytes
        .checked_add(cipher.len() as u64)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(
        c.metadata_bytes <= 2 * GIB,
        "PUBLIC_RECOVERY_METADATA_QUOTA",
    )?;
    c.usage()
        .validate(cec_swap_core::public_store::WriteClass::EssentialRecovery)?;
    if let Some(budget) = budget {
        budget.export_preflight(c.usage())?;
    }
    check_disk(directory, c.ciphertext_bytes, c.files)?;
    write_new(&directory.join("manifest.age"), &cipher)?;
    write_new(
        &directory.join("complete.json"),
        &serde_json::to_vec(
            &serde_json::json!({"schema":SCHEMA,"manifest_sha256":digest(&cipher)}),
        )?,
    )?;
    Ok(c)
}

pub(super) struct Restored {
    pub metadata: Value,
    pub files: BTreeMap<String, PathBuf>,
    pub identities: BTreeMap<String, Zeroizing<Vec<u8>>>,
    pub counters: Counters,
}
/// Verify the complete encrypted manifest/layout before writing reconstructed
/// files. Key identities remain memory-only until the actual keyring restore.
pub(super) fn import(directory: &Path, keyring: &Path, staging: &Path) -> Result<Restored> {
    owner_dir(directory)?;
    let id = identity(keyring)?;
    let complete: Value =
        serde_json::from_slice(&bounded(&directory.join("complete.json"), 4096)?)?;
    let cipher = bounded(&directory.join("manifest.age"), MANIFEST)?;
    check(
        complete["schema"] == SCHEMA
            && complete["manifest_sha256"] == serde_json::to_value(digest(&cipher))?,
        "PUBLIC_RECOVERY_INCOMPLETE",
    )?;
    let raw = decrypt(&id, &cipher, MANIFEST)?;
    let m: Manifest = serde_json::from_slice(&raw)?;
    let mut c = counters(&m)?;
    c.ciphertext_bytes = c
        .ciphertext_bytes
        .checked_add(cipher.len() as u64)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(c.ciphertext_bytes <= TOTAL, "PUBLIC_RECOVERY_TOTAL")?;
    c.metadata_bytes = c
        .metadata_bytes
        .checked_add(cipher.len() as u64)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(
        c.metadata_bytes <= 2 * GIB,
        "PUBLIC_RECOVERY_METADATA_QUOTA",
    )?;
    check_disk(
        staging.parent().ok_or("PUBLIC_RECOVERY_PARENT")?,
        c.ciphertext_bytes,
        c.files,
    )?;
    let expected: BTreeSet<_> = std::iter::once("complete.json".to_string())
        .chain(std::iter::once("manifest.age".to_string()))
        .chain(
            m.chunks
                .iter()
                .map(|k| format!("chunk-{:04}.age", k.sequence)),
        )
        .collect();
    let actual: BTreeSet<_> = fs::read_dir(directory)?
        .take(CHUNKS + 3)
        .map(|e| e.map(|e| e.file_name().to_string_lossy().to_string()))
        .collect::<std::io::Result<_>>()?;
    check(actual == expected, "PUBLIC_RECOVERY_EXTRA_OR_MISSING")?;
    // First pass verifies each original member hash, including files that span
    // several chunks. A changed encrypted object cannot reach inner restoration.
    verify_members(directory, &id, &m, None)?;
    new_dir(staging)?;
    let (files, identities) = verify_members(directory, &id, &m, Some(staging))?;
    Ok(Restored {
        metadata: m.metadata,
        files,
        identities,
        counters: c,
    })
}
type Extracted = (
    BTreeMap<String, PathBuf>,
    BTreeMap<String, Zeroizing<Vec<u8>>>,
);
fn verify_members(
    directory: &Path,
    id: &x25519::Identity,
    m: &Manifest,
    staging: Option<&Path>,
) -> Result<Extracted> {
    let mut files = BTreeMap::new();
    let mut identities = BTreeMap::new();
    let mut loaded = None;
    let mut raw = Zeroizing::new(Vec::new());
    for (index, f) in m.members.iter().enumerate() {
        let secret = f.name.ends_with("/identity.txt");
        let target = staging.map(|p| p.join(format!("member-{index:06}")));
        let mut output = if !secret {
            target.as_ref().map(|p| new_file(p)).transpose()?
        } else {
            None
        };
        let mut memory = Zeroizing::new(Vec::new());
        let mut sha = Sha256::new();
        for s in &f.spans {
            if loaded != Some(s.chunk) {
                let chunk = &m.chunks[s.chunk];
                let cipher = bounded(
                    &directory.join(format!("chunk-{:04}.age", s.chunk)),
                    CHUNK_CIPHER as usize,
                )?;
                check(
                    cipher.len() as u64 == chunk.bytes && digest(&cipher) == chunk.sha256,
                    "PUBLIC_RECOVERY_CHUNK_HASH",
                )?;
                raw = decrypt(id, &cipher, CHUNK_PLAIN)?;
                check(
                    raw.len() as u64 == chunk.plaintext,
                    "PUBLIC_RECOVERY_CHUNK_LENGTH",
                )?;
                loaded = Some(s.chunk);
            }
            let b = &raw[s.offset as usize..(s.offset + s.bytes) as usize];
            sha.update(b);
            if secret {
                check(f.bytes <= 256, "PUBLIC_RECOVERY_KEY_SIZE")?;
                if staging.is_some() {
                    memory.extend_from_slice(b);
                }
            }
            if let Some(file) = &mut output {
                file.write_all(b)?;
            }
        }
        check(
            <Hash>::from(sha.finalize()) == f.sha256,
            "PUBLIC_RECOVERY_MEMBER_HASH",
        )?;
        if let Some(file) = output {
            file.set_permissions(fs::Permissions::from_mode(f.mode))?;
            file.sync_all()?;
            files.insert(f.name.clone(), target.ok_or("PUBLIC_RECOVERY_TARGET")?);
        }
        if secret && staging.is_some() {
            identities.insert(f.name.clone(), memory);
        }
    }
    if let Some(p) = staging {
        File::open(p)?.sync_all()?;
    }
    Ok((files, identities))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Instant;
    fn root(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "cec-public-v3-{label}-{}",
            hex::encode(super::super::random().unwrap())
        ));
        new_dir(&p).unwrap();
        p
    }
    fn input(name: &str, b: Vec<u8>, domain: Domain) -> Input {
        Input {
            name: name.into(),
            domain,
            source: Source::Bytes(b),
            mode: 0o600,
            expected_sha256: None,
        }
    }
    fn rewrite(dir: &Path, key: &Path, edit: impl FnOnce(&mut Manifest)) {
        let id = identity(key).unwrap();
        let cipher = bounded(&dir.join("manifest.age"), MANIFEST).unwrap();
        let raw = decrypt(&id, &cipher, MANIFEST).unwrap();
        let mut m: Manifest = serde_json::from_slice(&raw).unwrap();
        edit(&mut m);
        let encrypted = encrypt(&id, &serde_json::to_vec(&m).unwrap()).unwrap();
        fs::write(dir.join("manifest.age"), &encrypted).unwrap();
        fs::write(
            dir.join("complete.json"),
            serde_json::to_vec(
                &serde_json::json!({"schema":SCHEMA,"manifest_sha256":digest(&encrypted)}),
            )
            .unwrap(),
        )
        .unwrap();
    }
    #[test]
    fn public_v3_streaming_chunks_restore_exact_bytes_and_refuse_all_mutations() {
        let root = root("stream");
        let source = root.join("native-original");
        let mut file = new_file(&source).unwrap();
        let block = [173; 64 * 1024];
        for _ in 0..640 {
            file.write_all(&block).unwrap();
        }
        file.sync_all().unwrap();
        drop(file);
        let dir = root.join("bundle");
        let key = root.join("keyring");
        let started = Instant::now();
        let inputs = vec![
            Input {
                name: "native/wallet.age".into(),
                domain: Domain::Native,
                source: Source::File(source.clone()),
                mode: 0o600,
                expected_sha256: None,
            },
            input(
                "actor/keyring/identity.txt",
                b"private-wrapping-key-never-a-sidecar".to_vec(),
                Domain::Metadata,
            ),
        ];
        let c = export(
            &dir,
            &key,
            serde_json::json!({"protected_height":11520,"generation":8}),
            inputs,
        )
        .unwrap();
        let export_ms = started.elapsed().as_millis();
        assert_eq!(c.files, 2);
        assert!(c.chunks >= 3);
        assert!(c.ciphertext_bytes > 40 * MIB);
        let started = Instant::now();
        let restored = import(&dir, &key, &root.join("restore")).unwrap();
        let import_ms = started.elapsed().as_millis();
        assert_eq!(restored.metadata["protected_height"], 11520);
        assert_eq!(restored.identities.len(), 1);
        assert!(!restored.files.contains_key("actor/keyring/identity.txt"));
        assert_eq!(
            fs::read(restored.files.get("native/wallet.age").unwrap()).unwrap(),
            fs::read(&source).unwrap()
        );
        assert_eq!(restored.counters.ciphertext_bytes, c.ciphertext_bytes);
        println!(
            "PUBLIC_V3_MEASURED {}",
            serde_json::json!({"plain_bytes":40*MIB,"ciphertext_bytes":c.ciphertext_bytes,"files":c.files,"chunks":c.chunks,"export_ms":export_ms,"import_ms":import_ms})
        );
        let chunk = dir.join("chunk-0000.age");
        let original = fs::read(&chunk).unwrap();
        let mut tampered = original.clone();
        tampered[100] ^= 1;
        fs::write(&chunk, &tampered).unwrap();
        assert!(import(&dir, &key, &root.join("tampered")).is_err());
        assert!(!root.join("tampered").exists());
        fs::write(&chunk, &original).unwrap();
        let held = root.join("held-chunk");
        fs::rename(&chunk, &held).unwrap();
        assert!(import(&dir, &key, &root.join("missing")).is_err());
        symlink(&held, &chunk).unwrap();
        assert!(import(&dir, &key, &root.join("symlink")).is_err());
        fs::remove_file(&chunk).unwrap();
        fs::rename(&held, &chunk).unwrap();
        write_new(&dir.join("extra.age"), b"extra").unwrap();
        assert!(import(&dir, &key, &root.join("extra")).is_err());
        fs::remove_file(dir.join("extra.age")).unwrap();
        let complete = fs::read(dir.join("complete.json")).unwrap();
        fs::remove_file(dir.join("complete.json")).unwrap();
        assert!(import(&dir, &key, &root.join("crashed")).is_err());
        assert!(chunk.exists());
        write_new(&dir.join("complete.json"), &complete).unwrap();
        rewrite(&dir, &key, |m| m.members.reverse());
        assert!(import(&dir, &key, &root.join("reordered")).is_err());
        rewrite(&dir, &key, |m| m.members.reverse());
        rewrite(&dir, &key, |m| m.members[0].name = "../substituted".into());
        assert!(import(&dir, &key, &root.join("path")).is_err());
        assert_eq!(
            fs::metadata(&source).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn public_v3_domain_and_aggregate_quotas_refuse_independently() {
        let empty = || Manifest {
            schema: SCHEMA.into(),
            policy: cec_swap_core::public_policy::policy_digest(),
            metadata: Value::Null,
            members: vec![],
            chunks: vec![],
            ciphertext_bytes: 0,
            retained_usage: None,
        };
        let members = |n: usize, domain| {
            (0..n)
                .map(|i| Member {
                    name: format!("record-{i:06}"),
                    domain,
                    bytes: 0,
                    sha256: digest(&[]),
                    mode: 0o600,
                    spans: vec![],
                })
                .collect()
        };
        let mut m = empty();
        m.members = members(385, Domain::Snapshot);
        assert!(counters(&m).is_err());
        m.members = members(65537, Domain::Observation);
        assert!(counters(&m).is_err());
        m.members = members(FILES + 1, Domain::Metadata);
        assert!(counters(&m).is_err());
        m = empty();
        m.chunks = (0..CHUNKS + 1)
            .map(|i| Chunk {
                sequence: i,
                bytes: 1,
                plaintext: 1,
                sha256: [0; 32],
            })
            .collect();
        assert!(counters(&m).is_err());
        // Isolate the aggregate ciphertext ceiling: every chunk is assigned,
        // each individual chunk is legal, and the logical byte domain is tiny.
        // No large allocation or domain overflow masks this refusal.
        m = empty();
        let mut remaining = TOTAL + 1;
        while remaining > 0 {
            let bytes = remaining.min(CHUNK_CIPHER);
            m.chunks.push(Chunk {
                sequence: m.chunks.len(),
                bytes,
                plaintext: 1,
                sha256: [0; 32],
            });
            remaining -= bytes;
        }
        m.members.push(Member {
            name: "metadata/aggregate-boundary".into(),
            domain: Domain::Metadata,
            bytes: m.chunks.len() as u64,
            sha256: [0; 32],
            mode: 0o600,
            spans: (0..m.chunks.len())
                .map(|chunk| Span {
                    chunk,
                    offset: 0,
                    bytes: 1,
                })
                .collect(),
        });
        m.ciphertext_bytes = TOTAL + 1;
        assert_eq!(
            counters(&m).err().unwrap().to_string(),
            "PUBLIC_RECOVERY_TOTAL"
        );
        use cec_swap_core::public_store::Usage;
        for retained in [
            Usage {
                observation_bytes: 4 * GIB + 1,
                ..Default::default()
            },
            Usage {
                snapshot_bytes: 2 * GIB + 1,
                ..Default::default()
            },
            Usage {
                native_bytes: 8 * GIB + 1,
                ..Default::default()
            },
            Usage {
                metadata_bytes: 2 * GIB + 1,
                ..Default::default()
            },
            Usage {
                observation_records: 65537,
                ..Default::default()
            },
            Usage {
                snapshots: 385,
                ..Default::default()
            },
            Usage {
                audit_entries: 131073,
                ..Default::default()
            },
            Usage {
                files: 131073,
                ..Default::default()
            },
            Usage {
                chunks: 2049,
                ..Default::default()
            },
            Usage {
                native_heights: 65537,
                ..Default::default()
            },
            Usage {
                observation_bytes: u64::MAX,
                snapshot_bytes: 1,
                ..Default::default()
            },
        ] {
            let mut m = empty();
            m.retained_usage = Some(retained);
            assert!(counters(&m).is_err());
        }
        let mut m = empty();
        m.retained_usage = Some(Usage {
            observation_bytes: 7,
            snapshot_bytes: 11,
            native_bytes: 13,
            metadata_bytes: 17,
            audit_entries: 19,
            ..Default::default()
        });
        let c = counters(&m).unwrap();
        assert_eq!(
            (
                c.observation_bytes,
                c.snapshot_bytes,
                c.native_bytes,
                c.metadata_bytes,
                c.audit_entries
            ),
            (7, 11, 13, 17, 19)
        );
        let root = root("caps");
        assert!(
            export(
                &root.join("over-snapshot"),
                &root.join("over-snapshot-key"),
                Value::Null,
                vec![input(
                    "engine/private/snapshot.age",
                    vec![0; 4 * MIB as usize + 1],
                    Domain::Snapshot
                )]
            )
            .is_err()
        );
        assert!(
            export(
                &root.join("over-observation"),
                &root.join("over-observation-key"),
                Value::Null,
                vec![input(
                    "engine/private/update.age",
                    vec![0; 65537],
                    Domain::Observation
                )]
            )
            .is_err()
        );
        assert!(root.join("over-snapshot").exists());
        assert!(!root.join("over-snapshot/complete.json").exists());
        let mut m = empty();
        m.policy = [0; 32];
        assert!(counters(&m).is_err());
    }
}
