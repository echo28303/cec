//! Public v3/v4 are digest-bound transport envelopes, never authority to change
//! an inner format. V3 retains v1 limits; v4 requires explicit v1.1 binding.
//! Members are encrypted in bounded chunks; the encrypted manifest commits their
//! ordered names, original bytes, modes, domains and complete chunk layout.
use super::{Result, check, digest};
use age::{secrecy::ExposeSecret, x25519};
use cec_swap_core::{Hash, public_policy::PolicyVersion};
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

// Instrumentation is local qualification only. Ordinary builds keep the same
// recovery publishers without requiring or enabling the recorder feature.
pub(super) mod retention_events {
    #[cfg(feature = "local-fault-tests")]
    pub use cec_swap_core::store::retention_measurement::{PathMutation, join_registered_role};
    #[cfg(not(feature = "local-fault-tests"))]
    pub struct PathMutation;
    #[cfg(not(feature = "local-fault-tests"))]
    impl PathMutation {
        pub fn begin(_paths: &[&std::path::Path]) -> std::io::Result<Self> {
            Ok(Self)
        }
        pub fn checkpoint(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[cfg(not(feature = "local-fault-tests"))]
    pub fn join_registered_role(
        _reference: &std::path::Path,
        _root: &std::path::Path,
    ) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) const SCHEMA: &str = "cec-eth-public-recovery-v3";
pub(super) const SCHEMA_V4: &str = "cec-eth-public-recovery-v4";
pub(super) fn schema(version: PolicyVersion) -> &'static str {
    match version {
        PolicyVersion::V1 => SCHEMA,
        PolicyVersion::V1_1 => SCHEMA_V4,
    }
}
fn schema_version(value: &str) -> Result<PolicyVersion> {
    match value {
        SCHEMA => Ok(PolicyVersion::V1),
        SCHEMA_V4 => Ok(PolicyVersion::V1_1),
        _ => Err("PUBLIC_RECOVERY_SCHEMA_POLICY".into()),
    }
}
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const CHUNK_PLAIN: usize = 15 * 1024 * 1024;
const CHUNK_CIPHER: u64 = 16 * MIB;
#[cfg(test)]
const MANIFEST: usize = 32 * 1024 * 1024;
const TOTAL: u64 = 16 * GIB;
#[cfg(test)]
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

/// A source descriptor also covers the one not-yet-published quota row. Bounds
/// are byte lengths of real sources, never a declaration of spare capacity.
pub(super) struct ExportSourceShape {
    pub name: String,
    pub domain: Domain,
    pub bytes: u64,
    pub minimum_bytes: u64,
    pub mode: u32,
    pub sha256: Option<Hash>,
}

/// An in-memory encryption identity and a finite output inventory. This is a
/// size plan, not permission to publish; the shared budget supplies that token.
pub(super) struct CodecExportPlan {
    identity: x25519::Identity,
    pub source_bytes: u64,
    pub chunk_count: u64,
    pub chunk_usage: cec_swap_core::public_store::Usage,
    pub manifest_plaintext_bound: u64,
    pub manifest_ciphertext_bound: u64,
    pub identity_bytes: u64,
    pub complete_bytes_bound: u64,
}

// age=0.12.1 / age-core=0.12.0, one X25519 recipient: magic22,
// X25519 stanza98, GREASE first line<=55 plus body<=132+3 newlines,
// MAC48, nonce16. GREASE's strings have at most8 chars, at most4 args,
// and a body of at most99 bytes. Every 64KiB payload frame adds a16-byte tag.
// This is a codec-derived ceiling; ordinary encryption remains randomized.
const AGE_PREFIX_BOUND: u64 = 22 + 98 + 55 + 132 + 3 + 48 + 16;
fn age_cipher_bound(bytes: u64) -> Result<u64> {
    bytes
        .checked_add(AGE_PREFIX_BOUND)
        .and_then(|n| n.checked_add(bytes.div_ceil(65536).max(1).checked_mul(16)?))
        .ok_or_else(|| "PUBLIC_RECOVERY_SIZE".into())
}

fn encoded_size(value: &impl Serialize, limit: u64) -> Result<u64> {
    struct Count {
        bytes: u64,
        limit: u64,
    }
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let next = self.bytes.checked_add(bytes.len() as u64);
            match next.filter(|n| *n <= self.limit) {
                Some(next) => self.bytes = next,
                None => return Err(std::io::Error::other("PUBLIC_RECOVERY_SIZE")),
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count { bytes: 0, limit };
    serde_json::to_writer(&mut count, value)?;
    Ok(count.bytes)
}

/// Plan without reading source plaintext into memory or creating any output.
/// Future hashes use their maximum JSON width. The retained-usage field uses
/// maximum integer widths only for serialization, never for a quota allocation.
pub(super) fn plan_export(
    metadata_bound: Value,
    mut sources: Vec<ExportSourceShape>,
) -> Result<CodecExportPlan> {
    use cec_swap_core::public_store::{Usage, WriteClass};
    let version = PolicyVersion::V1_1;
    check(
        sources.len() as u64 <= version.max_files(),
        "PUBLIC_RECOVERY_FILES",
    )?;
    sources.sort_by(|a, b| a.name.cmp(&b.name));
    check(
        sources.iter().all(|s| {
            safe_name(&s.name) && matches!(s.mode, 0o400 | 0o600) && s.minimum_bytes <= s.bytes
        }) && sources.windows(2).all(|s| s[0].name != s[1].name),
        "PUBLIC_RECOVERY_MEMBER",
    )?;
    let mut manifest = Manifest {
        schema: schema(version).into(),
        policy: version.digest(),
        policy_version: Some(version),
        metadata: metadata_bound,
        members: Vec::with_capacity(sources.len()),
        chunks: Vec::new(),
        ciphertext_bytes: 0,
        retained_usage: Some(Usage {
            observation_bytes: u64::MAX,
            snapshot_bytes: u64::MAX,
            native_bytes: u64::MAX,
            metadata_bytes: u64::MAX,
            observation_records: u64::MAX,
            snapshots: u64::MAX,
            audit_entries: u64::MAX,
            files: u64::MAX,
            chunks: u64::MAX,
            native_heights: u64::MAX,
        }),
        export_job_accounting: Some(ExportJobAccounting {
            revision: 1,
            budget_head: (u64::MAX, [255; 32]),
        }),
    };
    let mut source_bytes = 0u64;
    let mut minimum_position = 0u64;
    // A future ciphertext's hash filename can sort anywhere in the member
    // stream. Every known member may therefore shift across a chunk boundary,
    // including members that precede the placeholder in this counting plan.
    let unknown_order = sources.iter().any(|s| s.minimum_bytes != s.bytes);
    let mut domains = [0u64; 4];
    let mut facts = [0u64; 3];
    for source in sources {
        match source.domain {
            Domain::Observation => {
                check(
                    source.bytes <= 64 * 1024,
                    "PUBLIC_RECOVERY_OBSERVATION_LIMIT",
                )?;
                facts[0] += 1;
            }
            Domain::ObservationObject => facts[0] += 1,
            Domain::Snapshot => {
                check(source.bytes <= 4 * MIB, "PUBLIC_RECOVERY_SNAPSHOT_LIMIT")?;
                facts[1] += 1;
            }
            Domain::Native if source.name.starts_with("native/history/block-") => facts[2] += 1,
            _ => (),
        }
        let domain = match source.domain {
            Domain::Observation | Domain::ObservationObject => 0,
            Domain::Snapshot | Domain::SnapshotObject => 1,
            Domain::Native => 2,
            Domain::Metadata => 3,
        };
        domains[domain] = domains[domain]
            .checked_add(source.bytes)
            .ok_or("PUBLIC_RECOVERY_SIZE")?;
        let uncertain = unknown_order
            || minimum_position != source_bytes
            || source.minimum_bytes != source.bytes;
        let maximum_offset = if !unknown_order
            && minimum_position / CHUNK_PLAIN as u64 == source_bytes / CHUNK_PLAIN as u64
        {
            source_bytes % CHUNK_PLAIN as u64
        } else {
            CHUNK_PLAIN as u64 - 1
        };
        let maximum_spans = if source.bytes == 0 {
            0
        } else {
            source
                .bytes
                .checked_add(maximum_offset)
                .ok_or("PUBLIC_RECOVERY_SIZE")?
                .div_ceil(CHUNK_PLAIN as u64)
        };
        let mut spans = Vec::new();
        let mut remaining = source.bytes;
        while remaining > 0 {
            let chunk = usize::try_from(source_bytes / CHUNK_PLAIN as u64)?;
            let offset = source_bytes % CHUNK_PLAIN as u64;
            let bytes = remaining.min(CHUNK_PLAIN as u64 - offset);
            spans.push(Span {
                chunk,
                offset,
                bytes,
            });
            source_bytes = source_bytes
                .checked_add(bytes)
                .ok_or("PUBLIC_RECOVERY_SIZE")?;
            check(
                source_bytes <= TOTAL && chunk < CHUNKS,
                "PUBLIC_RECOVERY_TOTAL",
            )?;
            remaining -= bytes;
        }
        minimum_position = minimum_position
            .checked_add(source.minimum_bytes)
            .ok_or("PUBLIC_RECOVERY_SIZE")?;
        if uncertain {
            // Bound widths and cardinality independently of the future row's
            // actual hash filename, insertion position and ciphertext length.
            spans = (0..maximum_spans)
                .map(|_| Span {
                    chunk: CHUNKS - 1,
                    offset: CHUNK_PLAIN as u64 - 1,
                    bytes: CHUNK_PLAIN as u64,
                })
                .collect();
        }
        manifest.members.push(Member {
            name: source.name,
            domain: source.domain,
            bytes: source.bytes,
            sha256: source.sha256.unwrap_or([255; 32]),
            mode: source.mode,
            spans,
        });
    }
    check(
        facts[0] <= 65536 && facts[1] <= 384 && facts[2] <= 65536,
        "PUBLIC_RECOVERY_DOMAIN_COUNT",
    )?;
    let chunk_count = source_bytes.div_ceil(CHUNK_PLAIN as u64);
    let mut overhead = 0u64;
    for sequence in 0..chunk_count {
        let plaintext = (source_bytes - sequence * CHUNK_PLAIN as u64).min(CHUNK_PLAIN as u64);
        let bytes = age_cipher_bound(plaintext)?;
        check(bytes <= CHUNK_CIPHER, "PUBLIC_RECOVERY_CHUNK_LIMIT")?;
        overhead = overhead
            .checked_add(bytes - plaintext)
            .ok_or("PUBLIC_RECOVERY_SIZE")?;
        manifest.ciphertext_bytes = manifest
            .ciphertext_bytes
            .checked_add(bytes)
            .ok_or("PUBLIC_RECOVERY_SIZE")?;
        manifest.chunks.push(Chunk {
            sequence: sequence as usize,
            bytes,
            plaintext: CHUNK_PLAIN as u64,
            sha256: [255; 32],
        });
    }
    // The future quota row can shift a chunk boundary. Each affected domain is
    // conservatively bounded by all framing bytes, without assuming a guessed
    // future hash, row length, or random GREASE prefix. Actual publishers still
    // use the ordinary exact span weighting, and cannot exceed these ceilings.
    for bytes in &mut domains {
        if *bytes != 0 {
            *bytes = bytes.checked_add(overhead).ok_or("PUBLIC_RECOVERY_SIZE")?;
        }
    }
    let chunk_usage = Usage {
        observation_bytes: domains[0],
        snapshot_bytes: domains[1],
        native_bytes: domains[2],
        metadata_bytes: domains[3],
        files: chunk_count,
        chunks: chunk_count,
        ..Usage::default()
    };
    chunk_usage.validate_for_policy(WriteClass::EssentialRecovery, version)?;
    let manifest_plaintext_bound = encoded_size(&manifest, version.max_manifest_bytes())?;
    let manifest_ciphertext_bound = age_cipher_bound(manifest_plaintext_bound)?;
    check(
        manifest_ciphertext_bound <= version.max_manifest_bytes(),
        "PUBLIC_RECOVERY_MANIFEST_LIMIT",
    )?;
    check(
        manifest
            .ciphertext_bytes
            .checked_add(manifest_ciphertext_bound)
            .is_some_and(|n| n <= TOTAL),
        "PUBLIC_RECOVERY_TOTAL",
    )?;
    let identity = x25519::Identity::generate();
    let identity_bytes = identity.to_string().expose_secret().len() as u64;
    let complete_bytes_bound = encoded_size(
        &serde_json::json!({"schema": schema(version), "manifest_sha256": vec![255u8; 32]}),
        4096,
    )?;
    Ok(CodecExportPlan {
        identity,
        source_bytes,
        chunk_count,
        chunk_usage,
        manifest_plaintext_bound,
        manifest_ciphertext_bound,
        identity_bytes,
        complete_bytes_bound,
    })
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_version: Option<PolicyVersion>,
    metadata: Value,
    members: Vec<Member>,
    chunks: Vec<Chunk>,
    ciphertext_bytes: u64,
    #[serde(default)]
    retained_usage: Option<cec_swap_core::public_store::Usage>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_export_job_accounting"
    )]
    export_job_accounting: Option<ExportJobAccounting>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportJobAccounting {
    revision: u8,
    budget_head: (u64, Hash),
}
fn deserialize_export_job_accounting<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<ExportJobAccounting>, D::Error> {
    // Missing retains historical interpretation; explicit null is malformed.
    ExportJobAccounting::deserialize(d).map(Some)
}
fn inclusive_export_job(m: &Manifest) -> Result<bool> {
    match &m.export_job_accounting {
        None => Ok(false),
        Some(marker) => {
            check(
                schema_version(&m.schema)? == PolicyVersion::V1_1
                    && marker.revision == 1
                    && marker.budget_head.0 > 0
                    && marker.budget_head.1 != [0; 32]
                    && m.retained_usage.is_some(),
                "PUBLIC_RECOVERY_EXPORT_ACCOUNTING",
            )?;
            Ok(true)
        }
    }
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
#[derive(Clone, Copy)]
enum ExportPublication {
    Write,
    #[cfg(all(test, feature = "local-fault-tests"))]
    Measure,
}
impl ExportPublication {
    fn writes(self) -> bool {
        matches!(self, Self::Write)
    }
}
pub(super) struct SerializedManifestMeasurement {
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub counters: Counters,
}

fn export_source(pathname: &Path, publication: ExportPublication) -> Result<File> {
    #[cfg(all(test, feature = "local-fault-tests"))]
    if !publication.writes() {
        path(pathname)?;
        let before = fs::symlink_metadata(pathname)?;
        check(
            before.is_file()
                && before.mode() & 0o022 == 0
                && before.uid() == fs::metadata("/proc/self")?.uid(),
            "PUBLIC_RECOVERY_PERMISSIONS",
        )?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000 | 0x800)
            .open(pathname)?;
        let after = file.metadata()?;
        check(
            before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.len() == after.len(),
            "PUBLIC_RECOVERY_FILE_CHANGED",
        )?;
        return Ok(file);
    }
    let _ = publication;
    open(pathname)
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
    let mut measurement = retention_events::PathMutation::begin(&[p])?;
    let mut f = new_file(p)?;
    measurement.checkpoint()?;
    f.write_all(b)?;
    measurement.checkpoint()?;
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
#[cfg(test)]
std::thread_local! {
    static MANIFEST_CIPHER_BOUNDARY: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static MANIFEST_BOUNDARY_LENGTHS: std::cell::Cell<Option<(usize, usize, usize)>> = const { std::cell::Cell::new(None) };
    static FAIL_EXPORT_BEFORE_CHUNK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Prepare one ordinary age stream before serializing its manifest. The stream's
/// random GREASE header is kept intact; tests can size their padding against the
/// already emitted prefix, instead of incorrectly assuming deterministic age
/// overhead across independent encryptions.
fn encrypt_manifest(
    id: &x25519::Identity,
    manifest: &mut Manifest,
    version: PolicyVersion,
) -> Result<Vec<u8>> {
    struct CountedWriter<'a> {
        bytes: &'a mut Vec<u8>,
        count: &'a std::cell::Cell<usize>,
    }
    impl Write for CountedWriter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            self.count.set(self.bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let recipient = id.to_public();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    let mut cipher = Vec::new();
    let count = std::cell::Cell::new(0);
    let mut writer = encryptor
        .wrap_output(CountedWriter {
            bytes: &mut cipher,
            count: &count,
        })
        .map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    #[cfg(test)]
    let prefix_bytes = count.get();
    #[cfg(test)]
    if let Some(target) = MANIFEST_CIPHER_BOUNDARY.with(|target| target.take()) {
        check(
            manifest.members.is_empty()
                && manifest.chunks.is_empty()
                && manifest.metadata["padding"].as_str() == Some(""),
            "PUBLIC_RECOVERY_TEST_BOUNDARY_METADATA",
        )?;
        let base = serde_json::to_vec(manifest)?.len();
        let mut plain = target
            .checked_sub(prefix_bytes)
            .ok_or("PUBLIC_RECOVERY_SIZE")?;
        // AGE STREAM uses 64KiB plaintext frames and a 16-byte tag per frame.
        // This fixed-point adjustment is deterministic for THIS prepared stream.
        for _ in 0..4 {
            let tags = plain.div_ceil(64 * 1024).max(1) * 16;
            let candidate = target
                .checked_sub(prefix_bytes + tags)
                .ok_or("PUBLIC_RECOVERY_SIZE")?;
            if candidate == plain {
                break;
            }
            plain = candidate;
        }
        check(
            plain >= base && prefix_bytes + plain + plain.div_ceil(64 * 1024).max(1) * 16 == target,
            "PUBLIC_RECOVERY_TEST_BOUNDARY_UNREPRESENTABLE",
        )?;
        manifest.metadata["padding"] = serde_json::json!("x".repeat(plain - base));
    }
    let raw = Zeroizing::new(serde_json::to_vec(manifest)?);
    check(
        raw.len() as u64 <= version.max_manifest_bytes(),
        "PUBLIC_RECOVERY_MANIFEST_LIMIT",
    )?;
    writer
        .write_all(&raw)
        .map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    writer.finish().map_err(|_| "PUBLIC_RECOVERY_ENCRYPTION")?;
    #[cfg(test)]
    MANIFEST_BOUNDARY_LENGTHS
        .with(|lengths| lengths.set(Some((prefix_bytes, raw.len(), cipher.len()))));
    Ok(cipher)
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
    counters_inner(m, true)
}
fn counters_inner(m: &Manifest, merge_retained: bool) -> Result<Counters> {
    let version = schema_version(&m.schema)?;
    inclusive_export_job(m)?;
    check(
        m.policy == version.digest()
            && match version {
                PolicyVersion::V1 => m.policy_version.is_none(),
                PolicyVersion::V1_1 => m.policy_version == Some(version),
            },
        "PUBLIC_RECOVERY_SCHEMA_POLICY",
    )?;
    check(
        m.members.len() as u64 <= version.max_files() && m.chunks.len() <= CHUNKS,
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
    if let Some(retained) = m.retained_usage.filter(|_| merge_retained) {
        merge_retained_counters(&mut c, retained, version)?;
    }
    c.usage().validate_for_policy(
        cec_swap_core::public_store::WriteClass::EssentialRecovery,
        version,
    )?;
    Ok(c)
}
fn merge_retained_counters(
    c: &mut Counters,
    retained: cec_swap_core::public_store::Usage,
    version: PolicyVersion,
) -> Result<()> {
    retained.validate_for_policy(
        cec_swap_core::public_store::WriteClass::EssentialRecovery,
        version,
    )?;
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
    Ok(())
}
/// A marked V4 inherited post-job floor includes the complete output plan.
/// Validate the actual body plus manifest independently before merging that
/// inclusive floor. V3 and unmarked V4 preserve their historical order.
fn complete_counters(m: &Manifest, manifest_ciphertext_bytes: u64) -> Result<Counters> {
    let c = counters_inner(m, !inclusive_export_job(m)?)?;
    finish_counters(m, c, manifest_ciphertext_bytes)
}
fn finish_counters(
    m: &Manifest,
    mut c: Counters,
    manifest_ciphertext_bytes: u64,
) -> Result<Counters> {
    let version = schema_version(&m.schema)?;
    c.ciphertext_bytes = c
        .ciphertext_bytes
        .checked_add(manifest_ciphertext_bytes)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(c.ciphertext_bytes <= TOTAL, "PUBLIC_RECOVERY_TOTAL")?;
    c.metadata_bytes = c
        .metadata_bytes
        .checked_add(manifest_ciphertext_bytes)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(
        c.metadata_bytes <= 2 * GIB,
        "PUBLIC_RECOVERY_METADATA_QUOTA",
    )?;
    if inclusive_export_job(m)? {
        c.usage().validate_for_policy(
            cec_swap_core::public_store::WriteClass::EssentialRecovery,
            version,
        )?;
        if let Some(retained) = m.retained_usage {
            merge_retained_counters(&mut c, retained, version)?;
        }
        c.usage().validate_for_policy(
            cec_swap_core::public_store::WriteClass::EssentialRecovery,
            version,
        )?;
    }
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
fn check_disk(directory: &Path, projected: u64, files: u64, version: PolicyVersion) -> Result<()> {
    let usage = cec_swap_core::public_store::Usage {
        metadata_bytes: projected,
        files,
        ..Default::default()
    };
    usage
        .check_disk_for_policy(directory, version)
        .map_err(|_| "PUBLIC_RECOVERY_DISK_HEADROOM".into())
}
fn commit_chunk(
    id: &x25519::Identity,
    dir: &Path,
    raw: &mut Zeroizing<Vec<u8>>,
    chunks: &mut Vec<Chunk>,
    version: PolicyVersion,
    domains: &mut [u64; 4],
    published: &mut cec_swap_core::public_store::Usage,
    authority: Option<&cec_swap_core::public_store::ExportJobAuthority>,
    publication: ExportPublication,
) -> Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    #[cfg(test)]
    if publication.writes() && FAIL_EXPORT_BEFORE_CHUNK.with(|fault| fault.replace(false)) {
        return Err("PUBLIC_RECOVERY_EXPORT_PERSISTENCE_INJECTED".into());
    }
    check(chunks.len() < CHUNKS, "PUBLIC_RECOVERY_CHUNKS")?;
    let projected = chunks
        .iter()
        .map(|c| c.bytes)
        .sum::<u64>()
        .checked_add(raw.len() as u64 + MIB)
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    if publication.writes() {
        check_disk(dir, projected, chunks.len() as u64, version)?;
    }
    let cipher = encrypt(id, raw)?;
    check(
        cipher.len() as u64 <= CHUNK_CIPHER,
        "PUBLIC_RECOVERY_CHUNK_LIMIT",
    )?;
    let sequence = chunks.len();
    let output = dir.join(format!("chunk-{sequence:04}.age"));
    let allocation = weighted_chunk_usage(*domains, raw.len() as u64, cipher.len() as u64)?;
    *published = published.checked_add(allocation)?;
    if let Some(authority) = authority {
        authority.authorize_output(&output, allocation)?;
    }
    if publication.writes() {
        write_new(&output, &cipher)?;
    }
    chunks.push(Chunk {
        sequence,
        bytes: cipher.len() as u64,
        plaintext: raw.len() as u64,
        sha256: digest(&cipher),
    });
    raw.clear();
    *domains = [0; 4];
    Ok(())
}

fn weighted_chunk_usage(
    weights: [u64; 4],
    plaintext: u64,
    ciphertext: u64,
) -> Result<cec_swap_core::public_store::Usage> {
    let sum = weights
        .iter()
        .try_fold(0u64, |sum, n| sum.checked_add(*n))
        .ok_or("PUBLIC_RECOVERY_SIZE")?;
    check(
        sum == plaintext && plaintext > 0,
        "PUBLIC_RECOVERY_CHUNK_LENGTH",
    )?;
    let overhead = ciphertext
        .checked_sub(plaintext)
        .ok_or("PUBLIC_RECOVERY_CHUNK_LENGTH")?;
    let last = weights
        .iter()
        .rposition(|n| *n > 0)
        .ok_or("PUBLIC_RECOVERY_CHUNK_LENGTH")?;
    let mut bytes = weights;
    let mut assigned = 0;
    for (i, weight) in weights.into_iter().enumerate() {
        if weight == 0 {
            continue;
        }
        let debit = if i == last {
            overhead - assigned
        } else {
            ((overhead as u128 * weight as u128) / plaintext as u128) as u64
        };
        assigned += debit;
        bytes[i] = bytes[i].checked_add(debit).ok_or("PUBLIC_RECOVERY_SIZE")?;
    }
    Ok(cec_swap_core::public_store::Usage {
        observation_bytes: bytes[0],
        snapshot_bytes: bytes[1],
        native_bytes: bytes[2],
        metadata_bytes: bytes[3],
        files: 1,
        chunks: 1,
        ..Default::default()
    })
}

/// Caller holds all original store leases until export and source rechecks finish.
/// Partial outputs remain as evidence; complete.json is the last durable write.
pub(super) fn export(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    inputs: Vec<Input>,
) -> Result<Counters> {
    export_for_version(directory, keyring, metadata, inputs, PolicyVersion::V1)
}
pub(super) fn export_for_version(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    inputs: Vec<Input>,
    version: PolicyVersion,
) -> Result<Counters> {
    export_inner(
        directory,
        keyring,
        metadata,
        inputs,
        None,
        version,
        None,
        ExportPublication::Write,
    )
    .map(|m| m.counters)
}
pub(super) fn export_with_budget(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    inputs: Vec<Input>,
    budget: &cec_swap_core::public_store::SharedRoleBudget,
) -> Result<Counters> {
    check(
        budget.policy_version()? == PolicyVersion::V1,
        "PUBLIC_RECOVERY_EXPORT_JOB_REQUIRED",
    )?;
    export_inner(
        directory,
        keyring,
        metadata,
        inputs,
        Some(budget),
        budget.policy_version()?,
        None,
        ExportPublication::Write,
    )
    .map(|m| m.counters)
}
pub(super) fn export_with_job(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    inputs: Vec<Input>,
    budget: &cec_swap_core::public_store::SharedRoleBudget,
    plan: CodecExportPlan,
    authority: &cec_swap_core::public_store::ExportJobAuthority,
) -> Result<Counters> {
    check(
        budget.policy_version()? == PolicyVersion::V1_1,
        "PUBLIC_RECOVERY_SCHEMA_POLICY",
    )?;
    authority.check_captured_source(budget.head()?)?;
    export_inner(
        directory,
        keyring,
        metadata,
        inputs,
        Some(budget),
        PolicyVersion::V1_1,
        Some((plan, authority)),
        ExportPublication::Write,
    )
    .map(|m| m.counters)
}
#[cfg(all(test, feature = "local-fault-tests"))]
pub(super) fn measure_serialized_manifest(
    metadata: Value,
    inputs: Vec<Input>,
    budget: &cec_swap_core::public_store::SharedRoleBudget,
) -> Result<SerializedManifestMeasurement> {
    check(
        inputs.iter().all(|i| i.expected_sha256.is_some()),
        "PUBLIC_RECOVERY_MEASUREMENT_HASH_REQUIRED",
    )?;
    let head = budget.head()?;
    let usage = budget.usage()?;
    let root = budget.paths()?.0;
    let result = export_inner(
        &root.join(".manifest-measurement"),
        &root.join(".manifest-measurement-keyring"),
        metadata,
        inputs,
        Some(budget),
        budget.policy_version()?,
        None,
        ExportPublication::Measure,
    );
    check(
        budget.head()? == head && budget.usage()? == usage,
        "PUBLIC_RECOVERY_MEASUREMENT_SOURCE_CHANGED",
    )?;
    result
}
fn export_inner(
    directory: &Path,
    keyring: &Path,
    metadata: Value,
    mut inputs: Vec<Input>,
    budget: Option<&cec_swap_core::public_store::SharedRoleBudget>,
    version: PolicyVersion,
    prepared: Option<(
        CodecExportPlan,
        &cec_swap_core::public_store::ExportJobAuthority,
    )>,
    publication: ExportPublication,
) -> Result<SerializedManifestMeasurement> {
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
    check(
        inputs.len() as u64 <= version.max_files(),
        "PUBLIC_RECOVERY_FILES",
    )?;
    inputs.sort_by(|a, b| a.name.cmp(&b.name));
    check(
        inputs.windows(2).all(|w| w[0].name != w[1].name)
            && inputs.iter().all(|f| safe_name(&f.name)),
        "PUBLIC_RECOVERY_MEMBER",
    )?;
    let projected = inputs.iter().try_fold(0u64, |sum, f| -> Result<u64> {
        let size = match &f.source {
            Source::File(p) => export_source(p, publication)?.metadata()?.len(),
            Source::Bytes(b) => b.len() as u64,
        };
        sum.checked_add(size)
            .ok_or_else(|| "PUBLIC_RECOVERY_SIZE".into())
    })?;
    check(projected <= TOTAL, "PUBLIC_RECOVERY_TOTAL")?;
    if publication.writes() {
        check_disk(
            directory.parent().ok_or("PUBLIC_RECOVERY_PARENT")?,
            projected
                .checked_add(version.max_manifest_bytes() + CHUNKS as u64 * 1024)
                .ok_or("PUBLIC_RECOVERY_SIZE")?,
            inputs.len() as u64,
            version,
        )?;
    }
    let authority = prepared.as_ref().map(|(_, authority)| *authority);
    let (id, limits) = match prepared {
        Some((plan, _)) => {
            check(
                projected <= plan.source_bytes,
                "PUBLIC_RECOVERY_EXPORT_PLAN",
            )?;
            let limits = (
                plan.chunk_count,
                plan.chunk_usage,
                plan.manifest_plaintext_bound,
                plan.manifest_ciphertext_bound,
            );
            (plan.identity, Some(limits))
        }
        None => (x25519::Identity::generate(), None),
    };
    if let Some(authority) = authority {
        authority.authorize_directory(directory)?;
        authority.authorize_directory(keyring)?;
    }
    if publication.writes() {
        new_dir(directory)?;
        new_dir(keyring)?;
    }
    if let Some(authority) = authority {
        authority.authorize_output(
            &keyring.join("identity.txt"),
            cec_swap_core::public_store::Usage {
                metadata_bytes: id.to_string().expose_secret().len() as u64,
                files: 1,
                ..Default::default()
            },
        )?;
    }
    if publication.writes() {
        write_new(
            &keyring.join("identity.txt"),
            id.to_string().expose_secret().as_bytes(),
        )?;
    }
    let mut m = Manifest {
        schema: schema(version).into(),
        policy: version.digest(),
        policy_version: (version != PolicyVersion::V1).then_some(version),
        metadata,
        members: Vec::new(),
        chunks: Vec::new(),
        ciphertext_bytes: 0,
        retained_usage: budget.map(|b| b.usage()).transpose()?,
        export_job_accounting: authority.map(|cap| ExportJobAccounting {
            revision: 1,
            budget_head: cap.source_head(),
        }),
    };
    let mut raw = Zeroizing::new(Vec::with_capacity(CHUNK_PLAIN));
    let mut raw_domains = [0u64; 4];
    let mut published_chunks = cec_swap_core::public_store::Usage::default();
    for input in inputs {
        check(
            !matches!(&input.source,Source::File(p) if p.starts_with(directory) || p.starts_with(keyring)),
            "PUBLIC_RECOVERY_SOURCE_OVERLAP",
        )?;
        let mut reader: Box<dyn Read> = match &input.source {
            Source::File(p) => Box::new(export_source(p, publication)?),
            Source::Bytes(b) => Box::new(std::io::Cursor::new(b)),
        };
        let expected = match &input.source {
            Source::File(p) => export_source(p, publication)?.metadata()?.len(),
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
                commit_chunk(
                    &id,
                    directory,
                    &mut raw,
                    &mut m.chunks,
                    version,
                    &mut raw_domains,
                    &mut published_chunks,
                    authority,
                    publication,
                )?;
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
            let domain = match input.domain {
                Domain::Observation | Domain::ObservationObject => 0,
                Domain::Snapshot | Domain::SnapshotObject => 1,
                Domain::Native => 2,
                Domain::Metadata => 3,
            };
            raw_domains[domain] += n as u64;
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
                export_source(p, publication)?.metadata()?.len() == length,
                "PUBLIC_RECOVERY_FILE_CHANGED",
            )?;
        }
        m.members.push(f);
    }
    commit_chunk(
        &id,
        directory,
        &mut raw,
        &mut m.chunks,
        version,
        &mut raw_domains,
        &mut published_chunks,
        authority,
        publication,
    )?;
    m.ciphertext_bytes = m.chunks.iter().map(|c| c.bytes).sum();
    let body_counters = counters_inner(&m, !inclusive_export_job(&m)?)?;
    let cipher = encrypt_manifest(&id, &mut m, version)?;
    if let Some((chunks, chunk_usage, plain, encrypted)) = limits {
        check(
            m.chunks.len() as u64 <= chunks
                && encoded_size(&m, plain)? <= plain
                && cipher.len() as u64 <= encrypted,
            "PUBLIC_RECOVERY_EXPORT_PLAN",
        )?;
        check(
            published_chunks.observation_bytes <= chunk_usage.observation_bytes
                && published_chunks.snapshot_bytes <= chunk_usage.snapshot_bytes
                && published_chunks.native_bytes <= chunk_usage.native_bytes
                && published_chunks.metadata_bytes <= chunk_usage.metadata_bytes,
            "PUBLIC_RECOVERY_EXPORT_PLAN",
        )?;
    }
    check(
        cipher.len() as u64 <= version.max_manifest_bytes(),
        "PUBLIC_RECOVERY_MANIFEST_LIMIT",
    )?;
    let c = finish_counters(&m, body_counters, cipher.len() as u64)?;
    c.usage().validate_for_policy(
        cec_swap_core::public_store::WriteClass::EssentialRecovery,
        version,
    )?;
    if let Some(budget) = budget.filter(|_| publication.writes()) {
        budget.export_preflight(c.usage())?;
    }
    if publication.writes() {
        check_disk(directory, c.ciphertext_bytes, c.files, version)?;
    }
    let manifest_path = directory.join("manifest.age");
    if let Some(authority) = authority {
        authority.authorize_output(
            &manifest_path,
            cec_swap_core::public_store::Usage {
                metadata_bytes: cipher.len() as u64,
                files: 1,
                ..Default::default()
            },
        )?;
    }
    if publication.writes() {
        write_new(&manifest_path, &cipher)?;
    }
    let complete = serde_json::to_vec(
        &serde_json::json!({"schema":schema(version),"manifest_sha256":digest(&cipher)}),
    )?;
    let complete_path = directory.join("complete.json");
    if let Some(authority) = authority {
        authority.authorize_output(
            &complete_path,
            cec_swap_core::public_store::Usage {
                metadata_bytes: complete.len() as u64,
                files: 1,
                ..Default::default()
            },
        )?;
    }
    if publication.writes() {
        write_new(&complete_path, &complete)?;
    }
    Ok(SerializedManifestMeasurement {
        plaintext_bytes: encoded_size(&m, version.max_manifest_bytes())?,
        ciphertext_bytes: cipher.len() as u64,
        counters: c,
    })
}

/// Initial-role diagnostic only: read the actual maintained encrypted manifest
/// without reconstructing members or claiming a full Bundle restore.
#[cfg(all(test, feature = "local-fault-tests"))]
pub(super) fn qualification_manifest_sizes(
    directory: &Path,
    keyring: &Path,
    budget: &cec_swap_core::public_store::SharedRoleBudget,
) -> Result<(u64, u64)> {
    let version = budget.policy_version()?;
    let cap = usize::try_from(version.max_manifest_bytes())?;
    let cipher = bounded(&directory.join("manifest.age"), cap)?;
    let complete: Value =
        serde_json::from_slice(&bounded(&directory.join("complete.json"), 4096)?)?;
    check(
        complete["schema"] == schema(version)
            && complete["manifest_sha256"] == serde_json::to_value(digest(&cipher))?,
        "PUBLIC_RECOVERY_COMPLETE",
    )?;
    let id = identity(keyring)?;
    let raw = decrypt(&id, &cipher, cap)?;
    let manifest: Manifest = serde_json::from_slice(&raw)?;
    check(
        manifest.policy == version.digest()
            && schema_version(&manifest.schema)? == version
            && manifest.retained_usage == Some(budget.usage()?),
        "PUBLIC_RECOVERY_SCHEMA_POLICY",
    )?;
    complete_counters(&manifest, cipher.len() as u64)?;
    if let Some(marker) = &manifest.export_job_accounting {
        budget.verify_imported_export_job(
            marker.budget_head,
            manifest
                .retained_usage
                .ok_or("PUBLIC_RECOVERY_EXPORT_ACCOUNTING")?,
        )?;
    }
    let canonical = Zeroizing::new(serde_json::to_vec(&manifest)?);
    check(
        canonical.as_slice() == raw.as_slice(),
        "PUBLIC_RECOVERY_MANIFEST_ENCODING",
    )?;
    Ok((raw.len() as u64, cipher.len() as u64))
}

pub(super) struct Restored {
    pub version: PolicyVersion,
    pub metadata: Value,
    pub files: BTreeMap<String, PathBuf>,
    pub identities: BTreeMap<String, Zeroizing<Vec<u8>>>,
    pub counters: Counters,
    /// An authenticated manifest claim, still requiring original-budget replay
    /// verification by the Bundle importer before any dependent native effect.
    pub export_job_accounting: Option<((u64, Hash), cec_swap_core::public_store::Usage)>,
}
/// Verify the complete encrypted manifest/layout before writing reconstructed
/// files. Key identities remain memory-only until the actual keyring restore.
pub(super) fn import(directory: &Path, keyring: &Path, staging: &Path) -> Result<Restored> {
    owner_dir(directory)?;
    let id = identity(keyring)?;
    let complete: Value =
        serde_json::from_slice(&bounded(&directory.join("complete.json"), 4096)?)?;
    let version = schema_version(
        complete["schema"]
            .as_str()
            .ok_or("PUBLIC_RECOVERY_SCHEMA_POLICY")?,
    )?;
    let manifest_limit = version.max_manifest_bytes() as usize;
    let cipher = bounded(&directory.join("manifest.age"), manifest_limit)?;
    check(
        complete["schema"] == schema(version)
            && complete["manifest_sha256"] == serde_json::to_value(digest(&cipher))?,
        "PUBLIC_RECOVERY_INCOMPLETE",
    )?;
    let raw = decrypt(&id, &cipher, manifest_limit)?;
    let m: Manifest = serde_json::from_slice(&raw)?;
    check(m.schema == schema(version), "PUBLIC_RECOVERY_SCHEMA_POLICY")?;
    let c = complete_counters(&m, cipher.len() as u64)?;
    check_disk(
        staging.parent().ok_or("PUBLIC_RECOVERY_PARENT")?,
        c.ciphertext_bytes,
        c.files,
        version,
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
    let export_job_accounting = m
        .export_job_accounting
        .as_ref()
        .map(|marker| -> Result<_> {
            Ok((
                marker.budget_head,
                m.retained_usage
                    .ok_or("PUBLIC_RECOVERY_EXPORT_ACCOUNTING")?,
            ))
        })
        .transpose()?;
    Ok(Restored {
        version,
        metadata: m.metadata,
        files,
        identities,
        counters: c,
        export_job_accounting,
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
        let mut measurement = if !secret {
            target
                .as_ref()
                .map(|path| retention_events::PathMutation::begin(&[path.as_path()]))
                .transpose()?
        } else {
            None
        };
        let mut output = if !secret {
            target.as_ref().map(|p| new_file(p)).transpose()?
        } else {
            None
        };
        if let Some(measurement) = &mut measurement {
            measurement.checkpoint()?;
        }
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
                if let Some(measurement) = &mut measurement {
                    measurement.checkpoint()?;
                }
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
                &serde_json::json!({"schema":m.schema,"manifest_sha256":digest(&encrypted)}),
            )
            .unwrap(),
        )
        .unwrap();
    }
    #[cfg(feature = "local-fault-tests")]
    #[test]
    fn public_v4_export_plan_and_measurement_are_bounded_without_publication() -> Result<()> {
        use cec_swap_core::public_store::{RoleLease, SharedRoleBudget, Usage};
        fn inventory(root: &Path) -> Result<BTreeMap<PathBuf, (u64, Hash)>> {
            let mut result = BTreeMap::new();
            let mut pending = vec![root.to_path_buf()];
            while let Some(directory) = pending.pop() {
                for entry in fs::read_dir(directory)? {
                    let path = entry?.path();
                    let meta = fs::symlink_metadata(&path)?;
                    if meta.is_dir() {
                        pending.push(path);
                    } else {
                        check(meta.is_file(), "TEST_SOURCE")?;
                        result.insert(path.clone(), (meta.len(), digest(&fs::read(&path)?)));
                    }
                }
            }
            Ok(result)
        }
        let root = root("manifest-measure-only");
        let public_source = root.join("original-public.json");
        let metadata_bytes = vec![23; 4096];
        write_new(&public_source, &metadata_bytes)?;
        fs::set_permissions(&public_source, fs::Permissions::from_mode(0o644))?;
        let address = super::super::random()?[..20].try_into()?;
        let agreement = super::super::random()?;
        let budget = SharedRoleBudget::create(
            &root,
            &root.join("budget"),
            &root.join("budget-keys"),
            PolicyVersion::V1_1.digest(),
            Usage::default(),
            RoleLease::acquire_for_role_root(
                cec_swap_core::public_policy::CHAIN_ID,
                address,
                &root,
            )?,
            agreement,
        )?;
        let before = inventory(&root)?;
        let head = budget.head()?;
        let usage = budget.usage()?;
        let host = budget
            .role_authority_inventory()?
            .members()
            .iter()
            .map(|m| (m.kind(), m.bytes(), m.digest()))
            .collect::<Vec<_>>();
        let mut inputs = vec![
            input("a/observation", vec![7; 65536], Domain::Observation),
            input("b/snapshot", vec![8; 2 * MIB as usize], Domain::Snapshot),
            input("c/native", vec![9; CHUNK_PLAIN + 17], Domain::Native),
            Input {
                name: "d/metadata".into(),
                domain: Domain::Metadata,
                source: Source::File(public_source.clone()),
                mode: 0o600,
                expected_sha256: Some(digest(&metadata_bytes)),
            },
        ];
        for input in &mut inputs {
            if let Source::Bytes(bytes) = &input.source {
                input.expected_sha256 = Some(digest(bytes));
            }
        }
        let mut shapes = inputs
            .iter()
            .map(|i| {
                let bytes = match &i.source {
                    Source::File(_) => metadata_bytes.len() as u64,
                    Source::Bytes(b) => b.len() as u64,
                };
                ExportSourceShape {
                    name: i.name.clone(),
                    domain: i.domain,
                    bytes,
                    minimum_bytes: bytes,
                    mode: i.mode,
                    sha256: i.expected_sha256,
                }
            })
            .collect::<Vec<_>>();
        shapes.push(ExportSourceShape {
            name: "budget/private/future.age".into(),
            domain: Domain::Metadata,
            bytes: cec_swap_core::public_store::export_job_record_bound()?.max_cipher_bytes(),
            minimum_bytes: 0,
            mode: 0o600,
            sha256: None,
        });
        let plan = plan_export(serde_json::json!({"diagnostic":"no publication"}), shapes)?;
        let measured = measure_serialized_manifest(
            serde_json::json!({"diagnostic":"no publication"}),
            inputs,
            &budget,
        )?;
        assert_eq!(measured.counters.chunks, 2);
        assert!(measured.plaintext_bytes <= plan.manifest_plaintext_bound);
        assert!(measured.ciphertext_bytes <= plan.manifest_ciphertext_bound);
        assert!(measured.counters.observation_bytes <= plan.chunk_usage.observation_bytes);
        assert!(measured.counters.snapshot_bytes <= plan.chunk_usage.snapshot_bytes);
        assert!(measured.counters.native_bytes <= plan.chunk_usage.native_bytes);
        assert_eq!(plan.chunk_usage.files, plan.chunk_usage.chunks);
        assert_eq!(plan.chunk_usage.observation_records, 0);
        assert_eq!(plan.chunk_usage.snapshots, 0);
        assert_eq!(plan.chunk_usage.native_heights, 0);
        assert_eq!(inventory(&root)?, before);
        assert_eq!(budget.head()?, head);
        assert_eq!(budget.usage()?, usage);
        assert_eq!(
            budget
                .role_authority_inventory()?
                .members()
                .iter()
                .map(|m| (m.kind(), m.bytes(), m.digest()))
                .collect::<Vec<_>>(),
            host
        );
        let bad = measure_serialized_manifest(
            serde_json::json!({}),
            vec![Input {
                name: "bad/hash".into(),
                domain: Domain::Metadata,
                source: Source::File(public_source),
                mode: 0o600,
                expected_sha256: Some([0; 32]),
            }],
            &budget,
        )
        .err()
        .ok_or("TEST_HASH_ACCEPTED")?;
        assert_eq!(bad.to_string(), "PUBLIC_RECOVERY_FILE_CHANGED");
        assert_eq!(inventory(&root)?, before);
        assert_eq!((budget.head()?, budget.usage()?), (head, usage));
        Ok(())
    }
    #[cfg(feature = "local-fault-tests")]
    #[test]
    fn public_v4_export_plan_bounds_future_quota_before_existing_chunk_boundary() -> Result<()> {
        use cec_swap_core::public_store::{
            RoleLease, SharedRoleBudget, Usage, export_job_record_bound,
        };
        let role = root("future-quota-order");
        let address = super::super::random()?[..20].try_into()?;
        let budget = SharedRoleBudget::create(
            &role,
            &role.join("budget"),
            &role.join("keys"),
            PolicyVersion::V1_1.digest(),
            Usage::default(),
            RoleLease::acquire_for_role_root(
                cec_swap_core::public_policy::CHAIN_ID,
                address,
                &role,
            )?,
            super::super::random()?,
        )?;
        let head = budget.head()?;
        let usage = budget.usage()?;
        let known = vec![
            input(
                &format!("budget/private/{}.age", "4".repeat(64)),
                vec![41; CHUNK_PLAIN - 1],
                Domain::Metadata,
            ),
            input(
                &format!("budget/private/{}.age", "8".repeat(64)),
                vec![42; 2],
                Domain::Metadata,
            ),
        ];
        let mut shapes = known
            .iter()
            .map(|i| {
                let Source::Bytes(bytes) = &i.source else {
                    unreachable!()
                };
                ExportSourceShape {
                    name: i.name.clone(),
                    domain: i.domain,
                    bytes: bytes.len() as u64,
                    minimum_bytes: bytes.len() as u64,
                    mode: i.mode,
                    sha256: Some(digest(bytes)),
                }
            })
            .collect::<Vec<_>>();
        shapes.push(ExportSourceShape {
            name: format!("budget/private/{}.age", "f".repeat(64)),
            domain: Domain::Metadata,
            bytes: export_job_record_bound()?.max_cipher_bytes(),
            minimum_bytes: 0,
            mode: 0o600,
            sha256: None,
        });
        let plan = plan_export(serde_json::json!({}), shapes)?;
        // The genuine future row name is unknown at planning time. Exercise a
        // name before BOTH existing rows, shifting the first one's last byte
        // into the second chunk; also exercise a name after the existing rows.
        for prefix in ["0", "f"] {
            let mut inputs = known.clone();
            inputs.push(input(
                &format!("budget/private/{}.age", prefix.repeat(64)),
                vec![43; 2],
                Domain::Metadata,
            ));
            for i in &mut inputs {
                let Source::Bytes(bytes) = &i.source else {
                    unreachable!()
                };
                i.expected_sha256 = Some(digest(bytes));
            }
            let actual = measure_serialized_manifest(serde_json::json!({}), inputs, &budget)?;
            assert_eq!(actual.counters.chunks, 2);
            assert!(actual.plaintext_bytes <= plan.manifest_plaintext_bound);
            assert!(actual.ciphertext_bytes <= plan.manifest_ciphertext_bound);
            assert!(
                actual.counters.metadata_bytes
                    <= plan.chunk_usage.metadata_bytes + actual.ciphertext_bytes
            );
        }
        assert_eq!((budget.head()?, budget.usage()?), (head, usage));
        assert!(!role.join(".manifest-measurement").exists());
        assert!(!role.join(".manifest-measurement-keyring").exists());
        Ok(())
    }
    #[cfg(feature = "local-fault-tests")]
    #[test]
    fn public_v4_sealed_export_retains_failed_floor_and_captures_its_quota_row() -> Result<()> {
        use cec_swap_core::public_store::{
            ExportJobAuthority, ExportJobNamespaces, ExportJobPlan, ExportOutputGroup,
            ExportOutputKind, RoleLease, SharedRoleBudget, Usage, export_job_record_bound,
        };
        fn prepare(
            base: &Path,
            number: u8,
            budget: &SharedRoleBudget,
        ) -> Result<(
            CodecExportPlan,
            ExportJobAuthority,
            Vec<Input>,
            PathBuf,
            PathBuf,
        )> {
            let directory = base.join(format!("job-{number}"));
            let capture = base.join(format!("capture-{number}"));
            let keyring = base.join(format!("keys-{number}"));
            let mut inputs = vec![input("original/data", vec![17; 4096], Domain::Native)];
            inputs[0].expected_sha256 = Some(digest(&[17; 4096]));
            let quota = export_job_record_bound()?;
            let plan = plan_export(
                serde_json::json!({"component":"sealed export"}),
                vec![
                    ExportSourceShape {
                        name: "original/data".into(),
                        domain: Domain::Native,
                        bytes: 4096,
                        minimum_bytes: 4096,
                        mode: 0o600,
                        sha256: inputs[0].expected_sha256,
                    },
                    ExportSourceShape {
                        name: format!("budget/private/{}.age", "f".repeat(64)),
                        domain: Domain::Metadata,
                        bytes: quota.max_cipher_bytes(),
                        minimum_bytes: 0,
                        mode: 0o600,
                        sha256: None,
                    },
                ],
            )?;
            let metadata = |bytes| Usage {
                metadata_bytes: bytes,
                files: 1,
                ..Usage::default()
            };
            let codec = directory.join("v4");
            let groups = vec![
                ExportOutputGroup::new(
                    ExportOutputKind::WrappingIdentity,
                    &keyring.join("identity.txt"),
                    metadata(plan.identity_bytes),
                )?,
                ExportOutputGroup::new(ExportOutputKind::CodecChunks, &codec, plan.chunk_usage)?,
                ExportOutputGroup::new(
                    ExportOutputKind::Manifest,
                    &codec.join("manifest.age"),
                    metadata(plan.manifest_ciphertext_bound),
                )?,
                ExportOutputGroup::new(
                    ExportOutputKind::CodecCompletion,
                    &codec.join("complete.json"),
                    metadata(plan.complete_bytes_bound),
                )?,
                ExportOutputGroup::new(
                    ExportOutputKind::OuterCompletion,
                    &directory.join("complete.json"),
                    metadata(2),
                )?,
            ];
            let authority = budget.reserve_export_job(ExportJobPlan::new(
                [number; 32],
                [71; 32],
                budget.head()?,
                ExportJobNamespaces::new(&directory, &capture, &keyring)?,
                groups,
            )?)?;
            let source = budget
                .paths()?
                .1
                .join(format!("{}.age", hex::encode(authority.source_head().1)));
            let bytes = open(&source)?.metadata()?.len();
            assert!(bytes <= quota.max_cipher_bytes());
            inputs.push(Input {
                name: format!(
                    "budget/private/{}.age",
                    hex::encode(authority.source_head().1)
                ),
                domain: Domain::Metadata,
                source: Source::File(source),
                mode: 0o600,
                expected_sha256: Some(authority.source_head().1),
            });
            authority.check_captured_source(budget.head()?)?;
            authority.authorize_directory(&directory)?;
            new_dir(&directory)?;
            Ok((plan, authority, inputs, directory, keyring))
        }
        let base = root("sealed-export-jobs");
        let role = base.join("original");
        new_dir(&role)?;
        let address = super::super::random()?[..20].try_into()?;
        let agreement = super::super::random()?;
        let budget = SharedRoleBudget::create(
            &role,
            &role.join("budget"),
            &role.join("budget-keys"),
            PolicyVersion::V1_1.digest(),
            Usage::default(),
            RoleLease::acquire_for_role_root(
                cec_swap_core::public_policy::CHAIN_ID,
                address,
                &role,
            )?,
            agreement,
        )?;
        let before = budget.usage()?;
        let no_job_output = base.join("no-job-output");
        let no_job_keys = base.join("no-job-keys");
        assert_eq!(
            export_with_budget(
                &no_job_output,
                &no_job_keys,
                serde_json::json!({}),
                vec![input("original/data", vec![17; 4096], Domain::Native)],
                &budget
            )
            .err()
            .ok_or("TEST_UNSEALED_EXPORT_COMPLETED")?
            .to_string(),
            "PUBLIC_RECOVERY_EXPORT_JOB_REQUIRED"
        );
        assert!(!no_job_output.exists() && !no_job_keys.exists());
        assert_eq!(budget.usage()?, before);
        let (plan, authority, inputs, directory, keyring) = prepare(&base, 1, &budget)?;
        let failed_head = budget.head()?;
        let failed_floor = budget.usage()?;
        struct ClearFault;
        impl Drop for ClearFault {
            fn drop(&mut self) {
                FAIL_EXPORT_BEFORE_CHUNK.with(|fault| fault.set(false));
            }
        }
        let _clear_fault = ClearFault;
        FAIL_EXPORT_BEFORE_CHUNK.with(|fault| fault.set(true));
        let error = export_with_job(
            &directory.join("v4"),
            &keyring,
            serde_json::json!({"component":"sealed export"}),
            inputs,
            &budget,
            plan,
            &authority,
        )
        .err()
        .ok_or("TEST_EXPORT_COMPLETED")?;
        assert_eq!(
            error.to_string(),
            "PUBLIC_RECOVERY_EXPORT_PERSISTENCE_INJECTED"
        );
        let retained_identity = digest(&bounded(&keyring.join("identity.txt"), 4096)?);
        assert!(!directory.join("v4/complete.json").exists());
        assert!(
            failed_floor.files > before.files && failed_floor.native_bytes > before.native_bytes
        );
        assert_eq!(
            (budget.head()?, budget.usage()?),
            (failed_head, failed_floor)
        );
        drop(authority);
        drop(budget);
        let budget = SharedRoleBudget::open(
            &role,
            &role.join("budget"),
            &role.join("budget-keys"),
            PolicyVersion::V1_1.digest(),
            RoleLease::acquire_for_role_root(
                cec_swap_core::public_policy::CHAIN_ID,
                address,
                &role,
            )?,
            agreement,
        )?;
        assert_eq!(
            (budget.head()?, budget.usage()?),
            (failed_head, failed_floor)
        );
        let (plan, authority, inputs, successful, successful_keys) = prepare(&base, 2, &budget)?;
        let captured_head = budget.head()?;
        let source_floor = budget.usage()?;
        assert!(
            source_floor.files > failed_floor.files
                && source_floor.native_bytes > failed_floor.native_bytes
        );
        let quota_name = inputs[1].name.clone();
        let successful_counters = export_with_job(
            &successful.join("v4"),
            &successful_keys,
            serde_json::json!({"component":"sealed export"}),
            inputs,
            &budget,
            plan,
            &authority,
        )?;
        assert_eq!(
            successful_counters.metadata_bytes,
            source_floor.metadata_bytes
        );
        assert_eq!(
            (budget.head()?, budget.usage()?),
            (captured_head, source_floor)
        );
        authority.check_captured_source(captured_head)?;
        authority.authorize_output(
            &successful.join("complete.json"),
            Usage {
                metadata_bytes: 2,
                files: 1,
                ..Usage::default()
            },
        )?;
        write_new(&successful.join("complete.json"), b"{}")?;
        let restored = import(
            &successful.join("v4"),
            &successful_keys,
            &base.join("verified-stage"),
        )?;
        let (claimed_head, claimed_usage) = restored
            .export_job_accounting
            .ok_or("TEST_EXPORT_JOB_ACCOUNTING_MISSING")?;
        assert_eq!((claimed_head, claimed_usage), (captured_head, source_floor));
        budget.verify_imported_export_job(claimed_head, claimed_usage)?;
        assert_eq!(
            restored.counters.metadata_bytes,
            successful_counters.metadata_bytes
        );
        let row = restored
            .files
            .get(&quota_name)
            .ok_or("TEST_QUOTA_ROW_MISSING")?;
        assert_eq!(digest(&fs::read(row)?), captured_head.1);
        assert_eq!(
            digest(&bounded(&keyring.join("identity.txt"), 4096)?),
            retained_identity
        );
        assert!(!directory.join("v4/complete.json").exists());
        Ok(())
    }
    #[test]
    #[cfg(feature = "local-fault-tests")]
    fn public_streaming_retention_observer_tracks_export_extract_and_retained_aliases() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let base = root("event-retention");
            let role = base.join("role");
            let archive = base.join("archive");
            let keys = base.join("keys");
            let staging = base.join("staging");
            let measurement = cec_swap_core::store::retention_measurement::register(&role).unwrap();
            for path in [&archive, &keys, &staging] {
                measurement.add_root(path).unwrap();
            }
            new_dir(&role).unwrap();
            let bytes = vec![71; 131073];
            write_new(&role.join("original"), &bytes).unwrap();
            export_for_version(
                &archive,
                &keys,
                serde_json::json!({}),
                vec![input("actor/original", bytes.clone(), Domain::Metadata)],
                version,
            )
            .unwrap();
            let exported = measurement.verify_current().unwrap();
            assert!(exported.complete && exported.empty_baseline && exported.verified_current);
            let restored = import(&archive, &keys, &staging).unwrap();
            let extracted = measurement.verify_current().unwrap();
            assert_eq!(extracted.current_files, exported.current_files + 1);
            assert_eq!(
                extracted.current_bytes,
                exported.current_bytes + bytes.len() as u64
            );
            assert_eq!(extracted.peak_bytes, extracted.current_bytes);
            let member = restored.files.get("actor/original").unwrap();
            assert_eq!(fs::read(member).unwrap(), bytes);
            // A retained output alias and its staged source coexist at this
            // actual event; cleanup must not hide that temporary peak.
            write_new(&role.join("restored-alias"), &bytes).unwrap();
            let peak = measurement.verify_current().unwrap();
            assert_eq!(peak.current_files, extracted.current_files + 1);
            assert_eq!(
                peak.current_bytes,
                extracted.current_bytes + bytes.len() as u64
            );
            let mut event = cec_swap_core::store::retention_measurement::PathMutation::begin(&[
                member.as_path(),
            ])
            .unwrap();
            fs::remove_file(member).unwrap();
            event.checkpoint().unwrap();
            drop(event);
            let cleaned = measurement.verify_current().unwrap();
            assert_eq!(cleaned.peak_files, peak.current_files);
            assert_eq!(cleaned.peak_bytes, peak.current_bytes);
            assert_eq!(cleaned.current_files, peak.current_files - 1);
            assert_eq!(
                cleaned.current_bytes,
                peak.current_bytes - bytes.len() as u64
            );
            assert!(
                cleaned.complete && cleaned.verified_current && cleaned.events > exported.events
            );
        }
    }
    #[test]
    fn public_v3_streaming_chunks_restore_exact_bytes_and_refuse_all_mutations() {
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let root = root(&format!("stream-v{}", version.recovery_version()));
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
            let c = export_for_version(
                &dir,
                &key,
                serde_json::json!({"protected_height":11520,"generation":8}),
                inputs,
                version,
            )
            .unwrap();
            let export_ms = started.elapsed().as_millis();
            assert_eq!(c.files, 2);
            assert!(c.chunks >= 3);
            assert!(c.ciphertext_bytes > 40 * MIB);
            let started = Instant::now();
            let restored = import(&dir, &key, &root.join("restore")).unwrap();
            let import_ms = started.elapsed().as_millis();
            assert_eq!(restored.version, version);
            let complete: Value =
                serde_json::from_slice(&fs::read(dir.join("complete.json")).unwrap()).unwrap();
            assert_eq!(complete["schema"], schema(version));
            assert_eq!(restored.metadata["protected_height"], 11520);
            assert_eq!(restored.identities.len(), 1);
            assert!(!restored.files.contains_key("actor/keyring/identity.txt"));
            assert_eq!(
                fs::read(restored.files.get("native/wallet.age").unwrap()).unwrap(),
                fs::read(&source).unwrap()
            );
            assert_eq!(restored.counters.ciphertext_bytes, c.ciphertext_bytes);
            println!(
                "PUBLIC_V{}_MEASURED {}",
                version.recovery_version(),
                serde_json::json!({"policy_version":version,"plain_bytes":40*MIB,"ciphertext_bytes":c.ciphertext_bytes,"files":c.files,"chunks":c.chunks,"export_ms":export_ms,"import_ms":import_ms})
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
    }
    #[test]
    fn public_v4_file_bound_is_separate_and_v3_cannot_be_relabelled() {
        let mut m = Manifest {
            schema: SCHEMA_V4.into(),
            policy: PolicyVersion::V1_1.digest(),
            policy_version: Some(PolicyVersion::V1_1),
            metadata: Value::Null,
            members: (0..524288)
                .map(|i| Member {
                    name: format!("metadata/{i:06}"),
                    domain: Domain::Metadata,
                    bytes: 0,
                    sha256: digest(&[]),
                    mode: 0o600,
                    spans: vec![],
                })
                .collect(),
            chunks: vec![],
            ciphertext_bytes: 0,
            retained_usage: None,
            export_job_accounting: None,
        };
        assert_eq!(counters(&m).unwrap().files, 524288);
        m.members.push(Member {
            name: "metadata/524288".into(),
            domain: Domain::Metadata,
            bytes: 0,
            sha256: digest(&[]),
            mode: 0o600,
            spans: vec![],
        });
        assert!(counters(&m).is_err());
        m.members.pop();
        m.schema = SCHEMA.into();
        assert!(counters(&m).is_err());
        m.policy = PolicyVersion::V1.digest();
        m.policy_version = None;
        assert!(counters(&m).is_err());
        m.members.truncate(131072);
        assert_eq!(counters(&m).unwrap().files, 131072);
        m.policy = PolicyVersion::V1_1.digest();
        assert!(counters(&m).is_err());
        m.schema = SCHEMA_V4.into();
        assert!(counters(&m).is_err());
    }
    #[test]
    fn public_v4_streaming_restart_tamper_and_failed_persistence() {
        let root = root("v4");
        let dir = root.join("archive");
        let key = root.join("key");
        let bytes = vec![97; CHUNK_PLAIN + 17];
        let original_hash = digest(&bytes);
        export_for_version(
            &dir,
            &key,
            serde_json::json!({"role":"cec_contributor"}),
            vec![input("native/wallet.age", bytes.clone(), Domain::Native)],
            PolicyVersion::V1_1,
        )
        .unwrap();
        for attempt in 0..2 {
            let imported = import(&dir, &key, &root.join(format!("restart-{attempt}"))).unwrap();
            assert_eq!(imported.version, PolicyVersion::V1_1);
            assert_eq!(
                digest(&fs::read(&imported.files["native/wallet.age"]).unwrap()),
                original_hash
            );
        }
        rewrite(&dir, &key, |m| m.policy = PolicyVersion::V1.digest());
        assert!(import(&dir, &key, &root.join("wrong-digest")).is_err());
        assert!(!root.join("wrong-digest").exists());
        rewrite(&dir, &key, |m| m.policy = PolicyVersion::V1_1.digest());
        rewrite(&dir, &key, |m| m.policy_version = None);
        assert!(import(&dir, &key, &root.join("missing-version")).is_err());
        let failed = root.join("failed");
        let failed_key = root.join("failed-key");
        let mut changed = input("native/wallet.age", bytes, Domain::Native);
        changed.expected_sha256 = Some([0; 32]);
        assert!(
            export_for_version(
                &failed,
                &failed_key,
                Value::Null,
                vec![changed],
                PolicyVersion::V1_1
            )
            .is_err()
        );
        assert!(failed.join("chunk-0000.age").exists());
        assert!(failed_key.join("identity.txt").exists());
        assert!(!failed.join("complete.json").exists());
        assert!(import(&failed, &failed_key, &root.join("failed-import")).is_err());
    }
    // Exercise the real encrypted format and maintained exporter/importer. The
    // manifest has no members, so metadata and aggregate quotas cannot mask the
    // separate plaintext and ciphertext boundaries.
    fn padded_manifest(version: PolicyVersion, padding: usize) -> Manifest {
        Manifest {
            schema: schema(version).into(),
            policy: version.digest(),
            policy_version: (version != PolicyVersion::V1).then_some(version),
            metadata: serde_json::json!({"padding":"x".repeat(padding)}),
            members: vec![],
            chunks: vec![],
            ciphertext_bytes: 0,
            retained_usage: None,
            export_job_accounting: None,
        }
    }
    #[test]
    fn public_v4_inclusive_export_job_metadata_boundary_preserves_unmarked_interpretation() {
        use cec_swap_core::public_store::Usage;
        let mut m = padded_manifest(PolicyVersion::V1_1, 0);
        let inherited = Usage {
            metadata_bytes: 2 * GIB,
            native_bytes: 8 * GIB,
            observation_bytes: 4 * GIB,
            snapshot_bytes: 2 * GIB,
            files: 19,
            chunks: 7,
            observation_records: 23,
            snapshots: 11,
            native_heights: 17,
            audit_entries: 29,
        };
        m.retained_usage = Some(inherited);
        // Old V4 and V3 interpret the inherited floor before adding the
        // encrypted manifest. An absent new marker must retain that refusal.
        assert_eq!(
            complete_counters(&m, 1000).err().unwrap().to_string(),
            "PUBLIC_RECOVERY_METADATA_QUOTA"
        );
        let encoded_old = serde_json::to_value(&m).unwrap();
        assert!(encoded_old.get("export_job_accounting").is_none());
        m.export_job_accounting = Some(ExportJobAccounting {
            revision: 1,
            budget_head: (7, [19; 32]),
        });
        let inclusive = complete_counters(&m, 1000).unwrap();
        assert_eq!(inclusive.usage(), inherited);
        assert_eq!(inclusive.ciphertext_bytes, 1000);
        let mut wrong = serde_json::to_value(&m).unwrap();
        wrong["export_job_accounting"] = Value::Null;
        assert!(serde_json::from_value::<Manifest>(wrong).is_err());
        m.export_job_accounting.as_mut().unwrap().revision = 2;
        assert!(complete_counters(&m, 1000).is_err());
        m.export_job_accounting.as_mut().unwrap().revision = 1;
        m.schema = SCHEMA.into();
        m.policy = PolicyVersion::V1.digest();
        m.policy_version = None;
        assert!(complete_counters(&m, 1000).is_err());
        m.export_job_accounting = None;
        assert_eq!(
            complete_counters(&m, 1000).err().unwrap().to_string(),
            "PUBLIC_RECOVERY_METADATA_QUOTA"
        );

        // Valid stream descriptors exercise actual body+manifest exact/+1
        // accounting without allocating a two-GiB test plaintext. Real AGE
        // publication/import symmetry is checked by the sealed-job test.
        let body_cipher = 2 * GIB - 1000;
        let chunk_count = body_cipher.div_ceil(CHUNK_PLAIN as u64);
        let body_plain = body_cipher - 16 * chunk_count;
        let mut m = padded_manifest(PolicyVersion::V1_1, 0);
        m.retained_usage = Some(Usage {
            metadata_bytes: 2 * GIB,
            files: 19,
            audit_entries: 29,
            ..Usage::default()
        });
        m.export_job_accounting = Some(ExportJobAccounting {
            revision: 1,
            budget_head: (7, [19; 32]),
        });
        let mut spans = Vec::new();
        let mut left = body_plain;
        while left > 0 {
            let plain = left.min(CHUNK_PLAIN as u64);
            let index = m.chunks.len();
            spans.push(Span {
                chunk: index,
                offset: 0,
                bytes: plain,
            });
            m.chunks.push(Chunk {
                sequence: index,
                bytes: plain + 16,
                plaintext: plain,
                sha256: [1; 32],
            });
            left -= plain;
        }
        assert_eq!(m.chunks.len() as u64, chunk_count);
        m.ciphertext_bytes = m.chunks.iter().map(|k| k.bytes).sum();
        assert_eq!(m.ciphertext_bytes, body_cipher);
        m.members.push(Member {
            name: "metadata/body".into(),
            domain: Domain::Metadata,
            bytes: body_plain,
            sha256: [2; 32],
            mode: 0o600,
            spans,
        });
        let exact = complete_counters(&m, 1000).unwrap();
        assert_eq!(exact.metadata_bytes, 2 * GIB);
        assert_eq!(exact.files, 19);
        assert_eq!(exact.audit_entries, 29);
        assert_eq!(
            complete_counters(&m, 1001).err().unwrap().to_string(),
            "PUBLIC_RECOVERY_METADATA_QUOTA"
        );
        m.retained_usage.as_mut().unwrap().metadata_bytes += 1;
        assert!(complete_counters(&m, 1000).is_err());
    }
    #[test]
    fn public_v4_manifest_limits_preserve_v3_plaintext_and_ciphertext_caps() {
        let root = root("manifest-exact");
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let cap = version.max_manifest_bytes() as usize;
            let base = serde_json::to_vec(&padded_manifest(version, 0))
                .unwrap()
                .len();
            MANIFEST_CIPHER_BOUNDARY.with(|target| target.set(Some(cap)));
            let label = format!("v{}", version.recovery_version());
            let dir = root.join(format!("{label}-exact"));
            let key = root.join(format!("{label}-key"));
            let accepted = export_for_version(
                &dir,
                &key,
                padded_manifest(version, 0).metadata,
                vec![],
                version,
            )
            .unwrap();
            let (prefix_bytes, plain, actual_cipher) = MANIFEST_BOUNDARY_LENGTHS
                .with(|lengths| lengths.take())
                .unwrap();
            let padding = plain - base;
            assert_eq!(actual_cipher, cap);
            assert!(plain < cap);
            assert_eq!(accepted.ciphertext_bytes, cap as u64);
            assert_eq!(accepted.metadata_bytes, cap as u64);
            assert_eq!(
                fs::metadata(dir.join("manifest.age")).unwrap().len(),
                cap as u64
            );
            {
                let exported_id = identity(&key).unwrap();
                let cipher = bounded(&dir.join("manifest.age"), cap).unwrap();
                let raw = decrypt(&exported_id, &cipher, cap).unwrap();
                assert_eq!(raw.len(), plain);
                let captured: Manifest = serde_json::from_slice(&raw).unwrap();
                assert_eq!(
                    captured.metadata["padding"].as_str().unwrap().len(),
                    padding
                );
                assert_eq!(counters(&captured).unwrap().files, 0);
            }
            let restored = import(&dir, &key, &root.join(format!("{label}-import"))).unwrap();
            assert_eq!(restored.version, version);
            assert_eq!(
                restored.metadata["padding"].as_str().unwrap().len(),
                padding
            );
            assert_eq!(restored.counters.ciphertext_bytes, cap as u64);
            drop(restored);

            // Each real age encryption has its own random-sized GREASE
            // prefix. Calibrate the adjacent valid ciphertext against its OWN
            // prepared prefix, and assert the exact one-byte payload relation
            // after accounting for that measured prefix difference.
            MANIFEST_CIPHER_BOUNDARY.with(|target| target.set(Some(cap + 1)));
            let next_dir = root.join(format!("{label}-cipher-plus-one"));
            let next_key = root.join(format!("{label}-cipher-plus-one-key"));
            let error = export_for_version(
                &next_dir,
                &next_key,
                padded_manifest(version, 0).metadata,
                vec![],
                version,
            )
            .err()
            .unwrap();
            let (next_prefix, next_plain, next_cipher) = MANIFEST_BOUNDARY_LENGTHS
                .with(|lengths| lengths.take())
                .unwrap();
            assert_eq!(next_cipher, cap + 1);
            assert_eq!(
                next_plain as i128 - plain as i128,
                1 + prefix_bytes as i128 - next_prefix as i128
            );
            assert!(next_plain <= cap);
            assert_eq!(error.to_string(), "PUBLIC_RECOVERY_MANIFEST_LIMIT");
            assert!(next_key.join("identity.txt").exists());
            assert!(next_dir.is_dir());
            assert!(
                !next_dir.join("manifest.age").exists() && !next_dir.join("complete.json").exists()
            );

            // Keep the valid archive immutable. A distinct retained input with
            // one extra encrypted byte must refuse before staging or decrypting.
            let oversized = root.join(format!("{label}-oversized-import"));
            new_dir(&oversized).unwrap();
            fs::copy(dir.join("manifest.age"), oversized.join("manifest.age")).unwrap();
            fs::copy(dir.join("complete.json"), oversized.join("complete.json")).unwrap();
            let mut extra = OpenOptions::new()
                .append(true)
                .open(oversized.join("manifest.age"))
                .unwrap();
            extra.write_all(&[0]).unwrap();
            extra.sync_all().unwrap();
            drop(extra);
            assert_eq!(
                fs::metadata(oversized.join("manifest.age")).unwrap().len(),
                (cap + 1) as u64
            );
            let destination = root.join(format!("{label}-oversized-refused"));
            assert_eq!(
                import(&oversized, &key, &destination)
                    .err()
                    .unwrap()
                    .to_string(),
                "PUBLIC_RECOVERY_SIZE"
            );
            assert!(!destination.exists());

            // Plaintext exactly at the scalar cap passes its <= bound, but the
            // required encryption overhead violates the independent cipher cap.
            // The conjunction therefore rejects it; do not call it a valid
            // export merely because the plaintext scalar fits.
            let at_plain_cap = padded_manifest(version, cap - base);
            let at_plain_raw = Zeroizing::new(serde_json::to_vec(&at_plain_cap).unwrap());
            assert_eq!(at_plain_raw.len(), cap);
            drop(at_plain_raw);
            let plain_dir = root.join(format!("{label}-plaintext-at-cap"));
            let plain_key = root.join(format!("{label}-plaintext-at-cap-key"));
            assert_eq!(
                export_for_version(
                    &plain_dir,
                    &plain_key,
                    at_plain_cap.metadata,
                    vec![],
                    version
                )
                .err()
                .unwrap()
                .to_string(),
                "PUBLIC_RECOVERY_MANIFEST_LIMIT"
            );
            let (at_plain_prefix, at_plain_bytes, at_plain_cipher_bytes) =
                MANIFEST_BOUNDARY_LENGTHS
                    .with(|lengths| lengths.take())
                    .unwrap();
            assert_eq!(at_plain_bytes, cap);
            assert!(at_plain_cipher_bytes > cap);
            assert!(plain_key.join("identity.txt").exists());
            assert!(!plain_dir.join("complete.json").exists());
            let above_plain = padded_manifest(version, cap + 1 - base);
            assert_eq!(serde_json::to_vec(&above_plain).unwrap().len(), cap + 1);
            let above_dir = root.join(format!("{label}-plaintext-plus-one"));
            let above_key = root.join(format!("{label}-plaintext-plus-one-key"));
            assert_eq!(
                export_for_version(
                    &above_dir,
                    &above_key,
                    above_plain.metadata,
                    vec![],
                    version
                )
                .err()
                .unwrap()
                .to_string(),
                "PUBLIC_RECOVERY_MANIFEST_LIMIT"
            );
            assert!(above_key.join("identity.txt").exists());
            assert!(!above_dir.join("complete.json").exists());
            assert_eq!(
                fs::metadata(dir.join("manifest.age")).unwrap().len(),
                cap as u64
            );
            println!(
                "PUBLIC_MANIFEST_EXACT_BOUNDARY {}",
                serde_json::json!({
                    "policy_version":version,"scalar_plaintext_cap":cap,"scalar_ciphertext_cap":cap,
                    "valid_serialized_plaintext_bytes":plain,"exact_ciphertext_bytes":cap,
                    "accepted_age_prefix_bytes":prefix_bytes,
                    "next_plaintext_bytes":next_plain,"next_ciphertext_bytes":next_cipher,
                    "rejected_age_prefix_bytes":next_prefix,
                    "plaintext_at_cap_age_prefix_bytes":at_plain_prefix,
                    "plaintext_at_cap_ciphertext_bytes":at_plain_cipher_bytes,
                    "plaintext_at_cap_export_refused_by_conjunction":true,
                    "plaintext_plus_one_export_refused":true,"ciphertext_plus_one_import_refused":true,
                    "metadata_quota_unchanged":true,"aggregate_quota_unchanged":true
                })
            );
        }
    }
    #[test]
    fn public_v3_domain_and_aggregate_quotas_refuse_independently() {
        let empty = || Manifest {
            schema: SCHEMA.into(),
            policy: cec_swap_core::public_policy::policy_digest(),
            policy_version: None,
            metadata: Value::Null,
            members: vec![],
            chunks: vec![],
            ciphertext_bytes: 0,
            retained_usage: None,
            export_job_accounting: None,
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
