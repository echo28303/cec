//! TEST ONLY: offline formation from existing public T/RC/PUBLISH signatures.
//! No signing keys, wallet keys, database access, network or receipt submission.
//! A pinned offline native observer validates the genesis contract. Formation
//! alone is NOT live withholding, continued conflict, privacy or gate evidence.
use cec_abci::genesis::ApplicationGenesis;
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, put_bytes},
};
use cec_crypto::{NativeCrypto, ProfileArtifacts};
use cec_ledger::Ledger;
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("Linux x86_64 only");
type Result<T> = std::result::Result<T, &'static str>;
const NOFOLLOW: i32 = 0o400000;
const NONBLOCK: i32 = 0o4000;
const DIRECTORY: i32 = 0o200000;
const JSON_MAX: usize = 1024 * 1024;
const GENESIS_MAX: usize = 16 * 1024 * 1024;
const ARTIFACT_MAX: usize = 65536;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Image {
    path: PathBuf,
    sha256: String,
    bytes: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VoteInput {
    file: String,
    sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    run_id: String,
    run_path: PathBuf,
    config_hash_hex: String,
    profile_id_hex: String,
    input_directory: PathBuf,
    manifest_sha256: String,
    genesis_sha256: String,
    helper_sha256: String,
    observer: Image,
    payment_sha256: String,
    rc_sha256: String,
    publish_votes: Vec<VoteInput>,
    output_directory: PathBuf,
}

fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn id(s: &str) -> Result<[u8; 32]> {
    cec_lab::id(s).map_err(|_| "HEX_ID")
}

// Existing manifest/native wrappers are not CJ serialization. Reject duplicate
// keys before selecting public fields; never lose a duplicate through Value.
// Their command-accounting metadata may contain finite decimal durations.
// This parser does not change typed Job fields or canonical protocol decoders.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bounded unique JSON")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|number| Unique(Value::Number(number)))
                    .ok_or_else(|| E::custom("nonfinite wrapper number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(v)) = a.next_element()? {
                    out.push(v);
                }
                Ok(Unique(out.into()))
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut a: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
                    if out.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Unique(out.into()))
            }
        }
        d.deserialize_any(V)
    }
}
fn unique(raw: &[u8]) -> Result<Value> {
    serde_json::from_slice::<Unique>(raw)
        .map(|v| v.0)
        .map_err(|_| "UNIQUE_JSON")
}
fn path_shape(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path.as_os_str().len() <= 4096
            && path.to_str().is_some_and(str::is_ascii),
        "PATH_SHAPE",
    )?;
    let pieces = path.components().collect::<Vec<_>>();
    need(
        (2..=64).contains(&pieces.len())
            && pieces[0] == Component::RootDir
            && pieces[1..]
                .iter()
                .all(|p| matches!(p, Component::Normal(_))),
        "PATH_COMPONENTS",
    )?;
    // Components normalizes embedded '.' and repeated '/', so compare exactly.
    need(
        pieces.iter().collect::<PathBuf>() == path
            && path.to_string_lossy() == pieces.iter().collect::<PathBuf>().to_string_lossy(),
        "PATH_NORMALIZED",
    )
}
fn open_path(path: &Path, directory: bool) -> Result<File> {
    path_shape(path)?;
    let parts = path.components().skip(1).collect::<Vec<_>>();
    let mut parent = File::open("/").map_err(|_| "ROOT_OPEN")?;
    for (i, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err("PATH_COMPONENTS");
        };
        let dir = directory || i + 1 < parts.len();
        let child = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name);
        parent = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | NONBLOCK | if dir { DIRECTORY } else { 0 })
            .open(child)
            .map_err(|_| "NOFOLLOW_OPEN")?;
        need(
            if dir {
                parent.metadata().map_err(|_| "META")?.is_dir()
            } else {
                parent.metadata().map_err(|_| "META")?.is_file()
            },
            "FILE_TYPE",
        )?;
    }
    Ok(parent)
}
fn owner(meta: &fs::Metadata, private: bool) -> Result<()> {
    need(
        meta.uid() == fs::metadata("/proc/self").map_err(|_| "SELF_META")?.uid()
            && (!private || meta.mode() & 0o077 == 0),
        "OWNER_MODE",
    )
}
fn identity(m: &fs::Metadata) -> (u64, u64, u64, u64, u32, u32, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.nlink(),
        m.mode(),
        m.uid(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
struct Held {
    path: PathBuf,
    file: File,
    meta: fs::Metadata,
    raw: Vec<u8>,
}
impl Held {
    fn load(path: &Path, max: usize, private: bool) -> Result<Self> {
        let mut file = open_path(path, false)?;
        let meta = file.metadata().map_err(|_| "META")?;
        owner(&meta, private)?;
        need(
            meta.nlink() == 1 && meta.len() > 0 && meta.len() <= max as u64,
            "FILE_BOUND_LINK",
        )?;
        let mut raw = Vec::new();
        (&mut file)
            .take(max as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "READ")?;
        need(
            raw.len() == meta.len() as usize
                && identity(&meta) == identity(&file.metadata().map_err(|_| "META")?),
            "FILE_CHANGED",
        )?;
        Ok(Self {
            path: path.to_owned(),
            file,
            meta,
            raw,
        })
    }
    fn pinned(path: &Path, max: usize, expected: &str, private: bool) -> Result<Self> {
        id(expected)?;
        let held = Self::load(path, max, private)?;
        need(sha(&held.raw) == expected, "INPUT_PIN")?;
        Ok(held)
    }
    fn recheck(&mut self) -> Result<()> {
        need(
            identity(&self.meta)
                == identity(
                    &open_path(&self.path, false)?
                        .metadata()
                        .map_err(|_| "META")?,
                ),
            "HELD_PATH_CHANGED",
        )?;
        need(
            identity(&self.meta) == identity(&self.file.metadata().map_err(|_| "META")?),
            "HELD_CHANGED",
        )?;
        self.file.seek(SeekFrom::Start(0)).map_err(|_| "SEEK")?;
        let mut hash = Sha256::new();
        let mut buf = [0u8; 65536];
        let mut count = 0;
        loop {
            let n = self.file.read(&mut buf).map_err(|_| "REREAD")?;
            if n == 0 {
                break;
            }
            count += n;
            need(count <= self.raw.len(), "HELD_CHANGED")?;
            hash.update(&buf[..n]);
        }
        need(
            count == self.raw.len()
                && hex::encode(hash.finalize()) == sha(&self.raw)
                && identity(&self.meta) == identity(&self.file.metadata().map_err(|_| "META")?),
            "HELD_CHANGED",
        )
    }
    fn child_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        ))
    }
}
fn self_hash() -> Result<String> {
    // Kernel-owned procfs executable reference, not a caller-supplied symlink.
    let mut f = File::open("/proc/self/exe").map_err(|_| "SELF_IMAGE")?;
    let m = f.metadata().map_err(|_| "SELF_IMAGE")?;
    need(
        m.is_file() && m.len() <= 1024 * 1024 * 1024,
        "SELF_IMAGE_BOUND",
    )?;
    let mut h = Sha256::new();
    let mut b = [0u8; 65536];
    loop {
        let n = f.read(&mut b).map_err(|_| "SELF_IMAGE")?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    need(
        identity(&m) == identity(&f.metadata().map_err(|_| "SELF_IMAGE")?),
        "SELF_IMAGE_CHANGED",
    )?;
    Ok(hex::encode(h.finalize()))
}
fn swap_guard() -> Result<()> {
    let raw = fs::read_to_string("/proc/self/cgroup").map_err(|_| "CGROUP")?;
    let name = raw.trim().strip_prefix("0::/").ok_or("CGROUP")?;
    need(
        !name.contains('\n') && !name.contains("..") && name.contains("cec-"),
        "CEC_CGROUP",
    )?;
    let base = Path::new("/sys/fs/cgroup").join(name);
    for key in ["memory.swap.max", "memory.swap.current", "memory.swap.peak"] {
        need(
            fs::read_to_string(base.join(key))
                .map_err(|_| "SWAP")?
                .trim()
                == "0",
            "ZERO_SWAP",
        )?;
    }
    Ok(())
}
fn check_job(j: &Job) -> Result<()> {
    need(
        j.schema == "cec-offline-formed-receipt-job-v1",
        "JOB_SCHEMA",
    )?;
    need(
        j.run_id.len() == 32
            && j.run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "RUN_ID",
    )?;
    for s in [
        &j.config_hash_hex,
        &j.profile_id_hex,
        &j.manifest_sha256,
        &j.genesis_sha256,
        &j.helper_sha256,
        &j.payment_sha256,
        &j.rc_sha256,
        &j.observer.sha256,
    ] {
        id(s)?;
    }
    path_shape(&j.run_path)?;
    path_shape(&j.input_directory)?;
    path_shape(&j.output_directory)?;
    need(
        !j.output_directory.starts_with(&j.input_directory)
            && !j.input_directory.starts_with(&j.output_directory),
        "OUTPUT_INPUT_OVERLAP",
    )?;
    need(j.publish_votes.len() == 3, "EXACT_Q_INPUTS")?;
    for (i, v) in j.publish_votes.iter().enumerate() {
        need(v.file == format!("vote-{i}.bin"), "VOTE_FILENAME")?;
        id(&v.sha256)?;
    }
    need(
        j.observer.bytes > 0 && j.observer.bytes <= 256 * 1024 * 1024,
        "OBSERVER_BOUND",
    )
}
fn form(
    crypto: &NativeCrypto,
    ledger: &Ledger,
    payment: &[u8],
    rc_raw: &[u8],
    votes: &[Vec<u8>],
) -> Result<(Vec<u8>, Vec<u32>)> {
    let roster = ledger.descriptor().roster();
    need(
        ledger.height() == 0
            && ledger.descriptor().mode() == cec_ledger::Mode::Cec
            && roster.len() == 4
            && roster.quorum() == 3
            && votes.len() == 3,
        "GENESIS_N4_Q3_ONLY",
    )?;
    let valid = crypto
        .verify_payment(payment, &ledger.payment_context(), ledger.accepted_roots())
        .map_err(|_| "NATIVE_PAYMENT")?;
    need(valid.anchor() == &ledger.root(), "GENESIS_ANCHOR_ONLY")?;
    let rc = Certificate::decode(rc_raw, roster).map_err(|_| "RC_ENCODING")?;
    rc.verify(&ledger.context(), roster)
        .map_err(|_| "RC_SIGNATURES")?;
    need(
        rc.phase() == Phase::Reserve
            && rc.tx_id() == *valid.tx_id()
            && rc.encode().map_err(|_| "RC_ENCODING")? == rc_raw,
        "RC_CONTEXT",
    )?;
    let mut seen = BTreeSet::new();
    let mut decoded = Vec::new();
    for raw in votes {
        let v = Vote::decode(raw).map_err(|_| "VOTE_ENCODING")?;
        need(
            v.phase == Phase::Publish && v.tx == *valid.tx_id() && seen.insert(v.signer),
            "VOTE_CONTEXT_OR_DUPLICATE",
        )?;
        roster
            .verify_vote(&ledger.context(), &v)
            .map_err(|_| "VOTE_SIGNATURE")?;
        decoded.push(v);
    }
    let pc = Certificate::collect(
        &ledger.context(),
        roster,
        Phase::Publish,
        *valid.tx_id(),
        &decoded,
    )
    .map_err(|_| "PC_COLLECT")?;
    let receipt = Receipt::encode(payment, &rc, &pc).map_err(|_| "RECEIPT_ENCODING")?;
    need(receipt.len() <= ARTIFACT_MAX, "RECEIPT_BOUND")?;
    Receipt::decode(
        &receipt,
        &ledger.context(),
        roster,
        ledger.descriptor().limits().max_transaction_bytes,
    )
    .map_err(|_| "RECEIPT_VERIFY")?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).map_err(|_| "ENTRY_ENCODING")?;
    let verified = ledger
        .validate_entry(crypto, &entry)
        .map_err(|_| "COMPLETE_LEDGER_VALIDATION")?;
    need(verified.bytes() == payment, "RECEIPT_EXACT_T")?;
    Ok((receipt, seen.into_iter().collect()))
}
fn place(output: &Path, receipt: &[u8], result: &Value) -> Result<()> {
    path_shape(output)?;
    let parent = open_path(output.parent().ok_or("OUTPUT_PARENT")?, true)?;
    owner(&parent.metadata().map_err(|_| "META")?, true)?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .join(output.file_name().ok_or("OUTPUT_NAME")?);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|_| "CREATE_ONLY_DIRECTORY")?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | DIRECTORY)
        .open(&path)
        .map_err(|_| "OUTPUT_OPEN")?;
    let dir_meta = dir.metadata().map_err(|_| "OUTPUT_META")?;
    let named = open_path(output, true)?
        .metadata()
        .map_err(|_| "OUTPUT_META")?;
    need(
        (dir_meta.dev(), dir_meta.ino()) == (named.dev(), named.ino()),
        "OUTPUT_PATH_CHANGED",
    )?;
    for (name, raw) in [
        ("receipt.bin", receipt.to_vec()),
        (
            "result.json",
            serde_json::to_vec_pretty(result).map_err(|_| "RESULT_JSON")?,
        ),
    ] {
        let file = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(NOFOLLOW | NONBLOCK)
            .open(file)
            .map_err(|_| "CREATE_ONLY_FILE")?;
        f.write_all(&raw).map_err(|_| "OUTPUT_WRITE")?;
        f.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    }
    dir.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    parent.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    let named = open_path(output, true)?
        .metadata()
        .map_err(|_| "OUTPUT_META")?;
    need(
        (dir_meta.dev(), dir_meta.ino()) == (named.dev(), named.ino()),
        "OUTPUT_PATH_CHANGED",
    )
}
fn manifest_native_roster(manifest: &Value, ledger: &Ledger) -> Result<()> {
    let validators = manifest["validators"].as_array().ok_or("MANIFEST_ROSTER")?;
    need(
        validators.len() == 4 && ledger.descriptor().members().len() == 4,
        "N4_MANIFEST",
    )?;
    let mut operators = BTreeSet::new();
    for row in validators {
        let operator = row["operator_id"].as_str().ok_or("MANIFEST_OPERATOR")?;
        need(
            !operator.is_empty()
                && operator.len() <= 64
                && operator.as_bytes()[0].is_ascii_alphanumeric()
                && operator
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "MANIFEST_OPERATOR",
        )?;
        need(operators.insert(operator), "MANIFEST_ROSTER_DUPLICATE")?;
    }
    // scripts/cec-lab records operational paths in validators, and binds public
    // keys through the immutable canonical descriptor. ApplicationGenesis::load
    // has already verified that descriptor against the actual native genesis.
    let expected = manifest["immutable_files_sha256"]["network-descriptor.json"]
        .as_str()
        .ok_or("MANIFEST_DESCRIPTOR_PIN")?;
    id(expected)?;
    need(
        expected == sha(ledger.descriptor().bytes()),
        "MANIFEST_NATIVE_ROSTER_JOIN",
    )
}
fn execute(job_path: &Path, job_sha: &str) -> Result<()> {
    swap_guard()?;
    let mut job_input = Held::pinned(job_path, JSON_MAX, job_sha, true)?;
    let j: Job = serde_json::from_slice(&job_input.raw).map_err(|_| "JOB_JSON")?;
    check_job(&j)?;
    need(self_hash()? == j.helper_sha256, "HELPER_IMAGE_PIN")?;
    let input = open_path(&j.input_directory, true)?;
    owner(&input.metadata().map_err(|_| "META")?, true)?;
    let mut held = Vec::new();
    for (name, max, pin) in [
        ("manifest.json", JSON_MAX, j.manifest_sha256.as_str()),
        (
            "engine-genesis.json",
            GENESIS_MAX,
            j.genesis_sha256.as_str(),
        ),
        ("payment.bin", ARTIFACT_MAX, j.payment_sha256.as_str()),
        ("rc.bin", ARTIFACT_MAX, j.rc_sha256.as_str()),
    ] {
        held.push(Held::pinned(&j.input_directory.join(name), max, pin, true)?);
    }
    for v in &j.publish_votes {
        held.push(Held::pinned(
            &j.input_directory.join(&v.file),
            Vote::SIZE,
            &v.sha256,
            true,
        )?);
    }
    let manifest = unique(&held[0].raw)?;
    unique(&held[1].raw)?;
    need(
        manifest["schema"] == "cec-lab-manifest-v0"
            && manifest["run_id"] == j.run_id
            && manifest["canonical_path"] == j.run_path.to_string_lossy().as_ref()
            && manifest["mode"] == "cec"
            && manifest["config_hash_hex"] == j.config_hash_hex
            && manifest["profile_id_hex"] == j.profile_id_hex
            && manifest["engine_genesis_sha256"] == j.genesis_sha256,
        "MANIFEST_CONTEXT",
    )?;
    let active = cec_lab::profile_identity().map_err(|_| "ACTIVE_PROFILE")?;
    need(
        active["profile_name"] == "CEC-IRONWOOD-V3" && active["profile_id_hex"] == j.profile_id_hex,
        "ACTIVE_PROFILE",
    )?;
    let observer_lock = unique(include_bytes!("../../../artifacts/abci-observer-lock.json"))?;
    need(
        observer_lock["status"] == "VERIFIED_LOCAL_BUILD"
            && observer_lock["binary_sha256"] == j.observer.sha256
            && manifest["binaries"]["helper"]["sha256"] == j.observer.sha256,
        "OBSERVER_LOCK_JOIN",
    )?;
    let mut observer = Held::pinned(
        &j.observer.path,
        256 * 1024 * 1024,
        &j.observer.sha256,
        true,
    )?;
    need(
        observer.meta.len() == j.observer.bytes && observer.meta.mode() & 0o111 != 0,
        "OBSERVER_IMAGE",
    )?;
    // Both procfs references are to held exact files in this parent. The native
    // library rehashes/reopens those descriptors, parses the locked native
    // InitChain contract and waits for successful child exit. No network mode.
    let genesis = ApplicationGenesis::load(
        &observer.child_path(),
        &held[1].child_path(),
        id(&j.genesis_sha256)?,
        id(&j.config_hash_hex)?,
        ProfileArtifacts::embedded(),
    )
    .map_err(|_| "NATIVE_GENESIS_CONTRACT")?;
    let ledger = genesis.ledger();
    need(
        hex::encode(ledger.context().profile) == j.profile_id_hex
            && hex::encode(ledger.context().config) == j.config_hash_hex,
        "VERIFIED_CONTEXT",
    )?;
    manifest_native_roster(&manifest, ledger)?;
    let votes = held[4..].iter().map(|h| h.raw.clone()).collect::<Vec<_>>();
    let (receipt, signers) = form(
        &genesis.crypto(),
        ledger,
        &held[2].raw,
        &held[3].raw,
        &votes,
    )?;
    for value in &mut held {
        value.recheck()?;
    }
    observer.recheck()?;
    job_input.recheck()?;
    swap_guard()?;
    let result = json!({"schema":"cec-offline-formed-receipt-result-v1","status":"PASS_FORMATION_ONLY",
        "job_sha256":job_sha,"run_id":j.run_id,"manifest_sha256":j.manifest_sha256,"engine_genesis_sha256":j.genesis_sha256,
        "config_hash_hex":j.config_hash_hex,"profile_id_hex":j.profile_id_hex,"helper_sha256":j.helper_sha256,
        "observer_sha256":j.observer.sha256,"payment_sha256":j.payment_sha256,"rc_sha256":j.rc_sha256,
        "publish_vote_sha256":j.publish_votes.iter().map(|v|v.sha256.clone()).collect::<Vec<_>>(),
        "publish_signers":signers,"tx_id_hex":hex::encode(cec_crypto::transaction_id(&held[2].raw)),
        "receipt_sha256":sha(&receipt),"receipt_bytes":receipt.len(),"genesis_anchor_only":true,
        "native_contract":"ApplicationGenesis::load complete parsed contract and ordinary child exit0; raw nested stdout and PID are private to existing API; external process trace required",
        "scope":"Offline canonical formation and complete validation only. No live withholding, continued conflict, privacy, native-network or acceptance evidence. No votes created or receipt submitted."});
    place(&j.output_directory, &receipt, &result)
}
fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = if args.len() == 4 && args[0] == "--job" && args[2] == "--job-sha256" {
        args[3]
            .to_str()
            .ok_or("JOB_HASH_ENCODING")
            .and_then(|pin| execute(Path::new(&args[1]), pin))
    } else {
        Err("ARGUMENTS")
    };
    if let Err(code) = result {
        eprintln!("WITHHELD_RECEIPT_{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_abci::genesis::EngineAppState;
    use cec_core::wire::Reader;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "cec-formed-public-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
        fn write(&self, name: &str, raw: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .unwrap();
            f.write_all(raw).unwrap();
            p
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn corpus() -> (NativeCrypto, Ledger, Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
        let crypto = NativeCrypto::checked_new().unwrap();
        // These are committed, explicitly PUBLIC genuine native vectors. No
        // secret, signer, proof generation or existing private run is accessed.
        let ledger = Ledger::initialize(
            &crypto,
            include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
            include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
            include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
        )
        .unwrap();
        let raw = include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin");
        let mut entry = Reader::new(raw, ARTIFACT_MAX).unwrap();
        let receipt = entry.bytes(ARTIFACT_MAX).unwrap();
        entry.finish().unwrap();
        let mut r = Reader::new(receipt, ARTIFACT_MAX).unwrap();
        let t = r.bytes(ARTIFACT_MAX).unwrap().to_vec();
        let rc = r.bytes(ARTIFACT_MAX).unwrap().to_vec();
        let pc = r.bytes(ARTIFACT_MAX).unwrap();
        r.finish().unwrap();
        let mut p = Reader::new(pc, ARTIFACT_MAX).unwrap();
        assert_eq!(p.u8().unwrap(), Phase::Publish as u8);
        let tx = p.fixed().unwrap();
        let bitmap = p.bytes(1).unwrap()[0];
        let n = p.u32().unwrap();
        let mut votes = Vec::new();
        for signer in 0..4 {
            if bitmap & (1 << signer) != 0 {
                votes.push(
                    Vote {
                        phase: Phase::Publish,
                        tx,
                        signer,
                        signature: p.fixed().unwrap(),
                    }
                    .encode(),
                );
            }
        }
        p.finish().unwrap();
        assert_eq!(votes.len(), n as usize);
        assert_eq!(votes.len(), 3);
        (crypto, ledger, t, rc, votes)
    }
    #[test]
    fn genuine_public_receipt_complete_verification_and_vote_negatives() {
        swap_guard().unwrap();
        let (crypto, ledger, t, rc, votes) = corpus();
        let (receipt, signers) = form(&crypto, &ledger, &t, &rc, &votes).unwrap();
        assert_eq!(signers.len(), 3);
        let (other, _) = form(
            &crypto,
            &ledger,
            &t,
            &rc,
            &votes.iter().rev().cloned().collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(receipt, other);
        assert!(form(&crypto, &ledger, &t, &rc, &votes[..2]).is_err());
        let mut v = votes.clone();
        v[2] = v[0].clone();
        assert_eq!(
            form(&crypto, &ledger, &t, &rc, &v).unwrap_err(),
            "VOTE_CONTEXT_OR_DUPLICATE"
        );
        let mut v = votes.clone();
        v[2][100] ^= 1;
        assert_eq!(
            form(&crypto, &ledger, &t, &rc, &v).unwrap_err(),
            "VOTE_SIGNATURE"
        );
        let mut v = votes.clone();
        v[0][0] = Phase::Reserve as u8;
        assert!(form(&crypto, &ledger, &t, &rc, &v).is_err());
        let mut v = votes.clone();
        v[0][1] ^= 1;
        assert!(form(&crypto, &ledger, &t, &rc, &v).is_err());
        let mut v = votes.clone();
        v[0][33..37].copy_from_slice(&4u32.to_le_bytes());
        assert!(form(&crypto, &ledger, &t, &rc, &v).is_err());
        let mut v = votes.clone();
        v[0].push(0);
        assert!(form(&crypto, &ledger, &t, &rc, &v).is_err());
        let mut changed = rc.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(form(&crypto, &ledger, &t, &changed, &votes).is_err());
        for pos in [0, t.len() / 2, t.len() - 1] {
            let mut invalid = t.clone();
            invalid[pos] ^= 1;
            assert!(form(&crypto, &ledger, &invalid, &rc, &votes).is_err());
        }
        assert_eq!(ledger.height(), 0);
        swap_guard().unwrap();
    }
    #[test]
    fn non_cj_manifest_duration_metadata_is_accepted() {
        // Public counterexample for real initializer command accounting, not
        // protocol/CJ bytes and not retained private run values.
        let minimal = unique(br#"{"commands":[{"duration_seconds":0.25}]}"#)
            .expect("finite non-CJ command duration must parse");
        assert_eq!(minimal["commands"][0]["duration_seconds"], json!(0.25));
        let manifest = json!({
            "schema":"cec-lab-manifest-v0",
            "commands":(0..20).map(|_| json!({"duration_seconds":0.25,"exit_code":0})).collect::<Vec<_>>(),
            "nested_public_metadata":{"seconds":1.5,"sample":0,"ok":true}
        });
        let raw = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(unique(&raw).unwrap(), manifest);
    }
    #[test]
    fn non_cj_nonfinite_overflow_and_duplicate_metadata_are_refused() {
        for raw in [
            br#"{"seconds":NaN}"#.as_slice(),
            br#"{"seconds":Infinity}"#,
            br#"{"seconds":-Infinity}"#,
            br#"{"seconds":1e400}"#,
            br#"{"seconds":-1e400}"#,
            br#"{"seconds":0.25,"seconds":0.5}"#,
            br#"{"commands":[{"duration_seconds":0.25,"duration_seconds":0.5}]}"#,
            br#"{"seconds":0.25} trailing"#,
        ] {
            assert_eq!(unique(raw).unwrap_err(), "UNIQUE_JSON");
        }
    }
    #[test]
    fn wrapper_floats_do_not_relax_typed_job_fields() {
        let job = json!({
            "schema":"cec-offline-formed-receipt-job-v1","run_id":"11".repeat(16),
            "run_path":"/public/run","config_hash_hex":"22".repeat(32),
            "profile_id_hex":"33".repeat(32),"input_directory":"/public/input",
            "manifest_sha256":"44".repeat(32),"genesis_sha256":"55".repeat(32),
            "helper_sha256":"66".repeat(32),
            "observer":{"path":"/public/observer","sha256":"77".repeat(32),"bytes":1},
            "payment_sha256":"88".repeat(32),"rc_sha256":"99".repeat(32),
            "publish_votes":[],"output_directory":"/public/output"
        });
        assert!(serde_json::from_value::<Job>(job.clone()).is_ok());
        for bytes in [json!(0.25), json!(1.0), json!(-1), json!(true)] {
            let mut bad = job.clone();
            bad["observer"]["bytes"] = bytes;
            assert!(serde_json::from_value::<Job>(bad).is_err());
        }
        let mut bad = job.clone();
        bad["observer"]["extra"] = json!(0.25);
        assert!(serde_json::from_value::<Job>(bad).is_err());
        let mut bad = job;
        bad["duration_seconds"] = json!(0.25);
        assert!(serde_json::from_value::<Job>(bad).is_err());
    }
    #[test]
    fn duplicate_json_unknown_job_fields_and_paths_refused() {
        assert!(unique(br#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(unique(br#"{"a":1,"a":2}"#).is_err());
        assert!(
            serde_json::from_slice::<VoteInput>(br#"{"file":"vote-0.bin","sha256":"x","extra":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_slice::<VoteInput>(br#"{"file":"a","file":"b","sha256":"x"}"#)
                .is_err()
        );
        for path in ["relative", "/a/../b", "/a/./b", "/a//b"] {
            assert!(path_shape(Path::new(path)).is_err(), "{path}");
        }
    }
    #[test]
    fn held_file_and_create_only_output_boundaries() {
        let tmp = Temp::new();
        let p = tmp.write("input", b"public");
        assert!(Held::pinned(&p, 6, &sha(b"different"), true).is_err());
        assert!(Held::load(&p, 5, true).is_err());
        let link = tmp.0.join("link");
        symlink(&p, &link).unwrap();
        assert!(Held::load(&link, 6, true).is_err());
        fs::hard_link(&p, tmp.0.join("hard")).unwrap();
        assert!(Held::load(&p, 6, true).is_err());
        fs::remove_file(tmp.0.join("hard")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Held::load(&p, 6, true).is_err());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        let mut held = Held::load(&p, 6, true).unwrap();
        fs::write(&p, b"change").unwrap();
        assert!(held.recheck().is_err());
        let out = tmp.0.join("output");
        place(
            &out,
            b"public receipt",
            &json!({"scope":"public IO fixture"}),
        )
        .unwrap();
        assert!(place(&out, b"overwrite", &json!({})).is_err());
        assert_eq!(
            fs::read(out.join("receipt.bin")).unwrap(),
            b"public receipt"
        );
        let symbolic = tmp.0.join("output-link");
        symlink(&out, &symbolic).unwrap();
        assert!(place(&symbolic, b"x", &json!({})).is_err());
    }
    // Public-key base64 encoding exists only to construct the public native
    // wrapper for the existing observer. Production parses no native key JSON.
    fn b64(raw: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for p in raw.chunks(3) {
            let n = (u32::from(p[0]) << 16)
                | (u32::from(*p.get(1).unwrap_or(&0)) << 8)
                | u32::from(*p.get(2).unwrap_or(&0));
            for (i, shift) in [18, 12, 6, 0].iter().enumerate() {
                out.push(if i > p.len() {
                    '='
                } else {
                    A[((n >> shift) & 63) as usize] as char
                });
            }
        }
        out
    }
    fn public_inputs(tmp: &Temp) -> (Job, Vec<u8>) {
        let (_, ledger, t, rc, votes) = corpus();
        let artifacts = ProfileArtifacts::embedded();
        let app = EngineAppState {
            network_descriptor: ledger.descriptor().bytes().to_vec(),
            crypto_profile_descriptor: artifacts.profile.unwrap().to_vec(),
            genesis_metadata: ledger.genesis_artifacts().metadata.clone(),
            genesis_bundles: ledger.genesis_artifacts().bundles.clone(),
            config_hash: ledger.context().config,
        };
        let validators=ledger.descriptor().members().iter().enumerate().map(|(i,m)|json!({
            "pub_key":{"type":"tendermint/PubKeyEd25519","value":b64(&m.comet_public_key)},"power":"10","name":format!("PUBLIC-{i}")
        })).collect::<Vec<_>>();
        let genesis=serde_json::to_vec(&json!({"genesis_time":"2026-09-18T00:00:00Z","chain_id":ledger.chain_id(),"initial_height":"1",
            "validators":validators,"app_hash":"","consensus_params":{"block":{"max_bytes":"4194304","max_gas":"-1"},
            "evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"1048576"},
            "validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}},
            "app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap()})).unwrap();
        let observer = PathBuf::from(
            std::env::var_os("CEC_WITHHELD_OBSERVER")
                .expect("explicit pinned public observer image required"),
        );
        let held = Held::load(&observer, 256 * 1024 * 1024, true).unwrap();
        let input = tmp.0.join("inputs");
        fs::DirBuilder::new().mode(0o700).create(&input).unwrap();
        let mut j = Job {
            schema: "cec-offline-formed-receipt-job-v1".into(),
            run_id: "11".repeat(16),
            run_path: tmp.0.join("PUBLIC-RUN-IDENTITY-ONLY"),
            config_hash_hex: hex::encode(ledger.context().config),
            profile_id_hex: hex::encode(ledger.context().profile),
            input_directory: input.clone(),
            manifest_sha256: String::new(),
            genesis_sha256: sha(&genesis),
            helper_sha256: self_hash().unwrap(),
            observer: Image {
                path: observer,
                sha256: sha(&held.raw),
                bytes: held.raw.len() as u64,
            },
            payment_sha256: sha(&t),
            rc_sha256: sha(&rc),
            publish_votes: votes
                .iter()
                .enumerate()
                .map(|(i, v)| VoteInput {
                    file: format!("vote-{i}.bin"),
                    sha256: sha(v),
                })
                .collect(),
            output_directory: tmp.0.join("formed"),
        };
        let manifest=serde_json::to_vec(&json!({"schema":"cec-lab-manifest-v0","run_id":j.run_id,"canonical_path":j.run_path,
            "mode":"cec","config_hash_hex":j.config_hash_hex,"profile_id_hex":j.profile_id_hex,"engine_genesis_sha256":j.genesis_sha256,
            "commands":(0..20).map(|_|json!({"duration_seconds":0.25,"exit_code":0})).collect::<Vec<_>>(),
            "binaries":{"helper":{"sha256":j.observer.sha256}},
            "immutable_files_sha256":{"network-descriptor.json":sha(ledger.descriptor().bytes())},
            // Match scripts/cec-lab init: operational manifest rows have no
            // public-key fields. The immutable descriptor binds the real keys.
            "validators":(0..ledger.descriptor().members().len()).map(|i|json!({
                "operator_id":format!("v{i:03}"),"node_config":format!("validators/v{i:03}/node.json"),
                "engine_home":format!("validators/v{i:03}/comet-home"),
                "api_address":format!("127.0.0.1:{}",20000+i*5),
                "abci_address":format!("127.0.0.1:{}",20001+i*5),
                "engine_rpc":format!("127.0.0.1:{}",20002+i*5),
                "engine_node_id":format!("{i:040x}"),
                "native_guard_directory":format!("validators/v{i:03}/native-guard")
            })).collect::<Vec<_>>() })).unwrap();
        j.manifest_sha256 = sha(&manifest);
        for (name, data) in [
            ("manifest.json", manifest),
            ("engine-genesis.json", genesis),
            ("payment.bin", t),
            ("rc.bin", rc),
        ] {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(input.join(name))
                .unwrap();
            f.write_all(&data).unwrap();
        }
        for (i, v) in votes.iter().enumerate() {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(input.join(format!("vote-{i}.bin")))
                .unwrap();
            f.write_all(v).unwrap();
        }
        let raw = serde_json::to_vec(&j).unwrap();
        (j, raw)
    }
    #[test]
    fn real_manifest_descriptor_binding_rejects_wrong_or_missing_identity() {
        swap_guard().unwrap();
        let (_, ledger, _, _, _) = corpus();
        let manifest = json!({
            "validators": (0..4).map(|i| json!({"operator_id":format!("v{i:03}")})).collect::<Vec<_>>(),
            "immutable_files_sha256":{"network-descriptor.json":sha(ledger.descriptor().bytes())}
        });
        manifest_native_roster(&manifest, &ledger).unwrap();
        let mut wrong = manifest.clone();
        wrong["immutable_files_sha256"]["network-descriptor.json"] = json!("00".repeat(32));
        assert_eq!(
            manifest_native_roster(&wrong, &ledger).unwrap_err(),
            "MANIFEST_NATIVE_ROSTER_JOIN"
        );
        wrong["immutable_files_sha256"]
            .as_object_mut()
            .unwrap()
            .remove("network-descriptor.json");
        assert_eq!(
            manifest_native_roster(&wrong, &ledger).unwrap_err(),
            "MANIFEST_DESCRIPTOR_PIN"
        );
        let mut wrong = manifest.clone();
        wrong["validators"][1]["operator_id"] = wrong["validators"][0]["operator_id"].clone();
        assert_eq!(
            manifest_native_roster(&wrong, &ledger).unwrap_err(),
            "MANIFEST_ROSTER_DUPLICATE"
        );
        for bad in [
            json!(null),
            json!(1),
            json!(""),
            json!("../escape"),
            json!("bad/name"),
            json!("a".repeat(65)),
        ] {
            let mut wrong = manifest.clone();
            wrong["validators"][0]["operator_id"] = bad;
            assert_eq!(
                manifest_native_roster(&wrong, &ledger).unwrap_err(),
                "MANIFEST_OPERATOR"
            );
        }
        let mut wrong = manifest;
        wrong["validators"].as_array_mut().unwrap().pop();
        assert_eq!(
            manifest_native_roster(&wrong, &ledger).unwrap_err(),
            "N4_MANIFEST"
        );
        swap_guard().unwrap();
    }
    #[test]
    fn actual_offline_observer_and_create_only_formation() {
        swap_guard().unwrap();
        let tmp = Temp::new();
        let (j, raw) = public_inputs(&tmp);
        let path = tmp.write("job.json", &raw);
        execute(&path, &sha(&raw)).unwrap();
        let result = unique(&fs::read(j.output_directory.join("result.json")).unwrap()).unwrap();
        assert_eq!(result["status"], "PASS_FORMATION_ONLY");
        assert_eq!(
            result["receipt_sha256"],
            sha(&fs::read(j.output_directory.join("receipt.bin")).unwrap())
        );
        assert_eq!(
            execute(&path, &sha(&raw)).unwrap_err(),
            "CREATE_ONLY_DIRECTORY"
        );
        assert_eq!(execute(&path, &"00".repeat(32)).unwrap_err(), "INPUT_PIN");
        let mut bad = j.clone();
        bad.helper_sha256 = "00".repeat(32);
        let raw = serde_json::to_vec(&bad).unwrap();
        let path = tmp.write("bad-image-job.json", &raw);
        assert_eq!(execute(&path, &sha(&raw)).unwrap_err(), "HELPER_IMAGE_PIN");
        // Native validator set differs from the descriptor although all outer
        // file hashes and manifest labels are updated consistently.
        let mut native =
            unique(&fs::read(j.input_directory.join("engine-genesis.json")).unwrap()).unwrap();
        native["validators"][0]["power"] = json!("11");
        let raw = serde_json::to_vec(&native).unwrap();
        fs::write(j.input_directory.join("engine-genesis.json"), &raw).unwrap();
        let mut bad = j.clone();
        bad.genesis_sha256 = sha(&raw);
        bad.output_directory = tmp.0.join("bad-native-output");
        let mut manifest =
            unique(&fs::read(j.input_directory.join("manifest.json")).unwrap()).unwrap();
        manifest["engine_genesis_sha256"] = json!(bad.genesis_sha256);
        let raw = serde_json::to_vec(&manifest).unwrap();
        fs::write(j.input_directory.join("manifest.json"), &raw).unwrap();
        bad.manifest_sha256 = sha(&raw);
        let raw = serde_json::to_vec(&bad).unwrap();
        let path = tmp.write("bad-native-job.json", &raw);
        assert_eq!(
            execute(&path, &sha(&raw)).unwrap_err(),
            "NATIVE_GENESIS_CONTRACT"
        );
        assert!(!bad.output_directory.exists());
        swap_guard().unwrap();
    }

    #[test]
    fn actual_release_cli_public_formation() {
        swap_guard().unwrap();
        let tmp = Temp::new();
        let (mut j, _) = public_inputs(&tmp);
        let image = PathBuf::from(
            std::env::var_os("CEC_WITHHELD_RELEASE_IMAGE")
                .expect("explicit reviewed release image required"),
        );
        let held = Held::load(&image, 1024 * 1024 * 1024, false).unwrap();
        j.helper_sha256 = sha(&held.raw);
        let raw = serde_json::to_vec(&j).unwrap();
        let job = tmp.write("cli-job.json", &raw);
        let status = std::process::Command::new(held.child_path())
            .args(["--job", job.to_str().unwrap(), "--job-sha256", &sha(&raw)])
            .status()
            .unwrap();
        assert!(status.success());
        let result = unique(&fs::read(j.output_directory.join("result.json")).unwrap()).unwrap();
        assert_eq!(result["status"], "PASS_FORMATION_ONLY");
        assert_eq!(result["helper_sha256"], j.helper_sha256);
        assert_eq!(result["job_sha256"], sha(&raw));
        assert_eq!(
            result["receipt_sha256"],
            sha(&fs::read(j.output_directory.join("receipt.bin")).unwrap())
        );
        let status = std::process::Command::new(held.child_path())
            .args(["--job", job.to_str().unwrap(), "--job-sha256", &sha(&raw)])
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(1));
        assert_eq!(status.stderr, b"WITHHELD_RECEIPT_CREATE_ONLY_DIRECTORY\n");
        swap_guard().unwrap();
    }
}
