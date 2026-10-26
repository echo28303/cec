//! S12i-only offline provenance oracle. Inputs must be independently selected PUBLIC
//! genesis/profile and the exact three-block/six-file signed corpus. No wallet,
//! private database, signing, authority transport, or network client is used.
//! A success manifest is written only after genuine native EOF/exit, CEC replay,
//! paged replay equivalence, input stability, and generated-object checks succeed.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_crypto::ProfileArtifacts;
use cec_ledger::{
    BlockContext,
    page_store::{Budget, Change, Context, Coverage, PageStore},
    paged_state::{PagedLedger, PagedStateDescriptor},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr, OsString},
    fs::{self, File, Metadata},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, &'static str>;
const MAX_PUBLIC: usize = 64 * 1024 * 1024;
const NOFOLLOW: i32 = 0x20000;
const NONBLOCK: i32 = 0x800;
const DIRECTORY: i32 = 0x10000;
const CLOEXEC: i32 = 0x80000;
unsafe extern "C" {
    fn geteuid() -> u32;
    fn umask(mask: u32) -> u32;
    fn openat(directory: i32, path: *const i8, flags: i32, ...) -> i32;
    fn mkdirat(directory: i32, path: *const i8, mode: u32) -> i32;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    profile_directory: PathBuf,
    native_helper: PathBuf,
    native_helper_sha256: String,
    engine_genesis: PathBuf,
    engine_genesis_sha256: String,
    config_hash: String,
    blocks_directory: PathBuf,
    height: u64,
    destination: PathBuf,
    deadline_seconds: u64,
}

fn need(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn digest(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn id(raw: &str) -> Result<[u8; 32]> {
    need(
        raw.len() == 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "PIN",
    )?;
    hex::decode(raw)
        .map_err(|_| "PIN")?
        .try_into()
        .map_err(|_| "PIN")
}
fn uid() -> u32 {
    // Linux workstation ABI; this executable is local qualification tooling.
    unsafe { geteuid() }
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.nlink() == b.nlink()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn name(raw: &OsStr) -> Result<CString> {
    need(
        !raw.is_empty() && raw != "." && raw != ".." && !raw.as_bytes().contains(&b'/'),
        "PATH",
    )?;
    CString::new(raw.as_bytes()).map_err(|_| "PATH")
}
fn at(parent: &File, leaf: &OsStr, flags: i32, mode: u32) -> Result<File> {
    let leaf = name(leaf)?;
    // O_NONBLOCK is present even before the type check: opening a FIFO never
    // waits for a writer. O_NOFOLLOW applies to each individual path component.
    let fd = unsafe {
        openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            flags | NOFOLLOW | NONBLOCK | CLOEXEC,
            mode,
        )
    };
    need(fd >= 0, "BOUND_OPEN")?;
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn directory_identity(a: &Metadata, b: &Metadata) -> bool {
    a.is_dir()
        && b.is_dir()
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.uid() == b.uid()
        && a.mode() == b.mode()
}
struct Directory {
    // The root and every traversed directory remain open until final validation.
    chain: Vec<(File, Option<OsString>, Metadata)>,
}
impl Directory {
    fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            chain: self
                .chain
                .iter()
                .map(|(f, n, m)| {
                    Ok((
                        f.try_clone().map_err(|_| "BOUND_CLONE")?,
                        n.clone(),
                        m.clone(),
                    ))
                })
                .collect::<Result<Vec<_>>>()?,
        })
    }
    fn open(path: &Path) -> Result<Self> {
        need(
            path.is_absolute() && path.components().count() <= 128,
            "PATH",
        )?;
        let root = File::open("/").map_err(|_| "BOUND_ROOT")?;
        let metadata = root.metadata().map_err(|_| "BOUND_ROOT")?;
        let mut value = Self {
            chain: vec![(root, None, metadata)],
        };
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(leaf) => {
                    let child = at(value.file(), leaf, DIRECTORY, 0)?;
                    let metadata = child.metadata().map_err(|_| "BOUND_DIRECTORY")?;
                    need(metadata.is_dir(), "BOUND_DIRECTORY")?;
                    value
                        .chain
                        .push((child, Some(leaf.to_os_string()), metadata));
                }
                _ => return Err("PATH"),
            }
        }
        value.validate()?;
        Ok(value)
    }
    fn file(&self) -> &File {
        &self.chain.last().expect("bound root").0
    }
    fn validate(&self) -> Result<()> {
        for (index, (held, leaf, metadata)) in self.chain.iter().enumerate() {
            need(
                directory_identity(metadata, &held.metadata().map_err(|_| "BOUND_CHANGED")?),
                "BOUND_CHANGED",
            )?;
            if let Some(leaf) = leaf {
                let named = at(&self.chain[index - 1].0, leaf, DIRECTORY, 0)?;
                need(
                    directory_identity(metadata, &named.metadata().map_err(|_| "BOUND_CHANGED")?),
                    "BOUND_CHANGED",
                )?;
            }
        }
        Ok(())
    }
    fn child(&self, leaf: &OsStr) -> Result<Self> {
        self.validate()?;
        let mut chain = self
            .chain
            .iter()
            .map(|(f, n, m)| {
                Ok((
                    f.try_clone().map_err(|_| "BOUND_CLONE")?,
                    n.clone(),
                    m.clone(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let file = at(self.file(), leaf, DIRECTORY, 0)?;
        let metadata = file.metadata().map_err(|_| "BOUND_DIRECTORY")?;
        chain.push((file, Some(leaf.to_os_string()), metadata));
        let result = Self { chain };
        result.validate()?;
        Ok(result)
    }
    fn create(&self, leaf: &OsStr) -> Result<Self> {
        self.validate()?;
        let encoded = name(leaf)?;
        need(
            unsafe { mkdirat(self.file().as_raw_fd(), encoded.as_ptr(), 0o700) } == 0,
            "DESTINATION_CREATE",
        )?;
        let result = self.child(leaf)?;
        let metadata = result
            .file()
            .metadata()
            .map_err(|_| "DESTINATION_METADATA")?;
        need(
            metadata.uid() == uid() && metadata.mode() & 0o7777 == 0o700,
            "DESTINATION_METADATA",
        )?;
        self.file().sync_all().map_err(|_| "DESTINATION_SYNC")?;
        Ok(result)
    }
    fn proc_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file().as_raw_fd()
        ))
    }
    fn names(&self, maximum: usize) -> Result<Vec<OsString>> {
        self.validate()?;
        let mut output = Vec::new();
        // This procfs link addresses our held directory descriptor. It never
        // resolves the caller's replaceable ancestor names for enumeration.
        for entry in fs::read_dir(self.proc_path()).map_err(|_| "BOUND_ENUMERATE")? {
            need(output.len() < maximum, "BOUND_ENUMERATE_LIMIT")?;
            output.push(entry.map_err(|_| "BOUND_ENUMERATE")?.file_name());
        }
        self.validate()?;
        Ok(output)
    }
    fn write_new(&self, leaf: &OsStr, raw: &[u8], mode: u32) -> Result<()> {
        self.validate()?;
        let mut file = at(self.file(), leaf, 1 | 0x40 | 0x80, 0o600)?;
        file.write_all(raw).map_err(|_| "OUTPUT_WRITE")?;
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|_| "OUTPUT_MODE")?;
        file.sync_all().map_err(|_| "OUTPUT_SYNC")?;
        self.file().sync_all().map_err(|_| "OUTPUT_SYNC")?;
        self.validate()
    }
}
// Maintained public stores require canonical absolute paths and reject procfs
// descriptor aliases. Keep their controlled new output quiescent; validate the
// held named chain before AND after every call. This detects observed swaps;
// hostile transient same-UID mutation inside those unchanged APIs is not audited.
fn guarded<T>(binding: &Directory, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    binding.validate()?;
    let result = operation();
    binding.validate()?;
    result
}
struct Input {
    parent: Directory,
    leaf: OsString,
    file: File,
    metadata: Metadata,
    sha256: String,
}
fn read(path: &Path, maximum: usize) -> Result<(Vec<u8>, Input)> {
    let parent = Directory::open(path.parent().ok_or("PATH")?)?;
    read_at(
        parent,
        path.file_name().ok_or("PATH")?.to_os_string(),
        maximum,
    )
}
fn read_at(parent: Directory, leaf: OsString, maximum: usize) -> Result<(Vec<u8>, Input)> {
    parent.validate()?;
    let mut file = at(parent.file(), &leaf, 0, 0)?;
    let before = file.metadata().map_err(|_| "INPUT_METADATA")?;
    need(
        before.is_file() && before.uid() == uid() && before.len() <= maximum as u64,
        "INPUT_METADATA",
    )?;
    let mut raw = Vec::with_capacity(before.len() as usize);
    Read::by_ref(&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "INPUT_READ")?;
    let after = file.metadata().map_err(|_| "INPUT_METADATA")?;
    let named = at(parent.file(), &leaf, 0, 0)?
        .metadata()
        .map_err(|_| "INPUT_METADATA")?;
    need(
        raw.len() == before.len() as usize && same(&before, &after) && same(&before, &named),
        "INPUT_CHANGED",
    )?;
    parent.validate()?;
    let pin = Input {
        parent,
        leaf,
        file,
        metadata: before,
        sha256: digest(&raw),
    };
    Ok((raw, pin))
}
fn stable(input: &Input, maximum: usize) -> Result<()> {
    input.parent.validate()?;
    need(
        same(
            &input.metadata,
            &input.file.metadata().map_err(|_| "INPUT_CHANGED")?,
        ),
        "INPUT_CHANGED",
    )?;
    let mut named = at(input.parent.file(), &input.leaf, 0, 0)?;
    let metadata = named.metadata().map_err(|_| "INPUT_CHANGED")?;
    need(
        same(&input.metadata, &metadata) && metadata.is_file(),
        "INPUT_CHANGED",
    )?;
    let mut raw = Vec::new();
    Read::by_ref(&mut named)
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "INPUT_CHANGED")?;
    need(
        raw.len() == input.metadata.len() as usize
            && digest(&raw) == input.sha256
            && same(&metadata, &named.metadata().map_err(|_| "INPUT_CHANGED")?),
        "INPUT_CHANGED",
    )?;
    input.parent.validate()
}
fn alive(deadline: Instant) -> Result<()> {
    need(Instant::now() < deadline, "DEADLINE")
}
fn private_directory(path: &Path) -> Result<Directory> {
    Directory::open(path.parent().ok_or("PATH")?)?.create(path.file_name().ok_or("PATH")?)
}

// Strict RFC4648 base64: no whitespace, alternate alphabet, omitted padding,
// nonzero padding bits, or arbitrary decoder fallback. Comet RPC txs use base64.
fn base64(raw: &str) -> Result<Vec<u8>> {
    fn digit(c: u8) -> Result<u8> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("BLOCK_BASE64"),
        }
    }
    need(
        raw.len().is_multiple_of(4) && raw.len() <= MAX_PUBLIC,
        "BLOCK_BASE64",
    )?;
    let mut output = Vec::with_capacity(raw.len() / 4 * 3);
    let chunks = raw.as_bytes().chunks_exact(4);
    let n = chunks.len();
    for (i, chunk) in chunks.enumerate() {
        let a = digit(chunk[0])?;
        let b = digit(chunk[1])?;
        output.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            need(
                i + 1 == n && chunk[3] == b'=' && b & 15 == 0,
                "BLOCK_BASE64",
            )?;
        } else {
            let c = digit(chunk[2])?;
            output.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                need(i + 1 == n && c & 3 == 0, "BLOCK_BASE64")?;
            } else {
                output.push((c << 6) | digit(chunk[3])?);
            }
        }
    }
    Ok(output)
}
fn entries(raw: &[u8], height: u64, app_hash: [u8; 32]) -> Result<Vec<Vec<u8>>> {
    let v = rpc_json(raw)?;
    let value = if v.get("result").is_some() {
        need(v.get("error").is_none_or(Value::is_null), "BLOCK_JSON")?;
        &v["result"]
    } else {
        &v
    };
    let header = &value["block"]["header"];
    need(
        header["height"].as_str() == Some(height.to_string().as_str()),
        "BLOCK_HEIGHT",
    )?;
    // Native hashes use uppercase hexadecimal in RPC exports. Decode bytes,
    // rather than accepting alternate transaction encodings.
    let advertised = header["app_hash"].as_str().ok_or("BLOCK_APP_HASH")?;
    need(
        hex::decode(advertised).map_err(|_| "BLOCK_APP_HASH")? == app_hash,
        "BLOCK_APP_HASH",
    )?;
    match &value["block"]["data"]["txs"] {
        Value::Null => Ok(Vec::new()),
        Value::Array(txs) => {
            need(txs.len() <= 4096, "BLOCK_BOUND")?;
            txs.iter()
                .map(|tx| base64(tx.as_str().ok_or("BLOCK_TX")?))
                .collect()
        }
        _ => Err("BLOCK_TX"),
    }
}

// Comet RPC is ordinary JSON, not CJ-CEC wire bytes. Preserve every exact input
// byte for the authenticated file hash, while accepting transport whitespace and
// field order. This local visitor rejects duplicate keys at every object level;
// deserializing directly to Value would silently discard those duplicates.
struct RpcJson(Value);
impl<'de> Deserialize<'de> for RpcJson {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> std::result::Result<Self, D::Error> {
        struct RpcVisitor;
        impl<'de> serde::de::Visitor<'de> for RpcVisitor {
            type Value = RpcJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded public RPC JSON")
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<RpcJson, E> {
                Ok(RpcJson(Value::Null))
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<RpcJson, E> {
                Ok(RpcJson(Value::Bool(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<RpcJson, E> {
                Ok(RpcJson(Value::Number(v.into())))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<RpcJson, E> {
                Ok(RpcJson(Value::Number(v.into())))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<RpcJson, E> {
                Ok(RpcJson(Value::String(v.to_owned())))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<RpcJson, A::Error> {
                let mut values = Vec::new();
                while let Some(RpcJson(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(RpcJson(Value::Array(values)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut object: A,
            ) -> std::result::Result<RpcJson, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some(key) = object.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate RPC field"));
                    }
                    let RpcJson(value) = object.next_value()?;
                    values.insert(key, value);
                }
                Ok(RpcJson(Value::Object(values)))
            }
        }
        decoder.deserialize_any(RpcVisitor)
    }
}
fn rpc_json(raw: &[u8]) -> Result<Value> {
    need(raw.len() <= MAX_PUBLIC && raw.is_ascii(), "BLOCK_JSON")?;
    // from_slice enforces EOF (apart from legal trailing whitespace) and its
    // normal recursion bound. CJ encoding is used only for existing semantic
    // bounds (ASCII strings, integral scalar range, depth<=64), never to demand
    // that the original RPC transport bytes equal a canonical re-encoding.
    let RpcJson(value) = serde_json::from_slice(raw).map_err(|_| "BLOCK_JSON")?;
    cec_core::cj::encode(&value).map_err(|_| "BLOCK_JSON")?;
    need(value.is_object(), "BLOCK_JSON")?;
    Ok(value)
}
fn publication_name(raw: &str) -> bool {
    fn decimal<T: std::str::FromStr + ToString>(raw: &str) -> Option<T> {
        let value = raw.parse::<T>().ok()?;
        (value.to_string() == raw).then_some(value)
    }
    let Some(suffix) = raw.strip_prefix(".publication-") else {
        return false;
    };
    let mut parts = suffix.split('-');
    let Some(pid) = parts.next().and_then(decimal::<u32>) else {
        return false;
    };
    let Some(_epoch) = parts.next().and_then(decimal::<u128>) else {
        return false;
    };
    let Some(_sequence) = parts.next().and_then(decimal::<u64>) else {
        return false;
    };
    // This is a fresh, isolated closure generated solely by this process. The
    // maintained temporary() spelling is necessary, never sufficient provenance.
    pid == std::process::id() && parts.next().is_none()
}
fn directory_objects(directory: &Directory, class: &str, deadline: Instant) -> Result<Vec<Value>> {
    need(matches!(class, "page_store" | "orchard"), "OBJECT_CLASS")?;
    let mut names = directory.names(100_000)?;
    names.sort();
    let mut canonical = BTreeMap::<String, (Vec<u8>, Input, usize)>::new();
    let mut aliases = Vec::new();
    let mut total_bytes = 0usize;
    for leaf in &names {
        alive(deadline)?;
        let text = leaf.to_str().ok_or("OBJECT_NAME")?;
        if class == "page_store" && publication_name(text) {
            aliases.push(leaf.clone());
            continue;
        }
        let hash = if class == "orchard" {
            text.strip_suffix(".tree").ok_or("OBJECT_NAME")?
        } else {
            text
        };
        id(hash).map_err(|_| "OBJECT_NAME")?;
        let (raw, pin) = read_at(directory.duplicate()?, leaf.clone(), 3 * 1024 * 1024)?;
        need(
            pin.metadata.mode() & 0o7777 == 0o444
                && pin.sha256 == hash
                && pin.metadata.nlink() == if class == "page_store" { 2 } else { 1 },
            "OBJECT_METADATA",
        )?;
        total_bytes = total_bytes.checked_add(raw.len()).ok_or("OBJECT_BOUND")?;
        need(total_bytes <= MAX_PUBLIC, "OBJECT_BOUND")?;
        need(
            canonical.insert(hash.to_owned(), (raw, pin, 0)).is_none(),
            "OBJECT_DUPLICATE",
        )?;
    }
    for leaf in aliases {
        alive(deadline)?;
        let (raw, pin) = read_at(directory.duplicate()?, leaf, 3 * 1024 * 1024)?;
        let (expected, canonical_pin, count) = canonical
            .get_mut(&pin.sha256)
            .ok_or("PUBLICATION_CANONICAL")?;
        // A matching spelling/digest alone grants nothing. Both actual directory
        // entries must address the same stable inode and the independently
        // generated canonical bytes, with exactly the maintained two links.
        need(
            raw == *expected
                && same(&pin.metadata, &canonical_pin.metadata)
                && pin.metadata.mode() & 0o7777 == 0o444
                && pin.metadata.nlink() == 2
                && *count == 0,
            "PUBLICATION_BINDING",
        )?;
        *count += 1;
        stable(&pin, 3 * 1024 * 1024)?;
    }
    let mut output = Vec::new();
    for (hash, (raw, pin, count)) in canonical {
        need(
            count == usize::from(class == "page_store"),
            "PUBLICATION_COUNT",
        )?;
        stable(&pin, 3 * 1024 * 1024)?;
        // Only canonical generated bytes contribute a logical allowlist object.
        output.push(json!({"class":class,"sha256":hash,"bytes":raw.len()}));
    }
    let mut after = directory.names(100_000)?;
    after.sort();
    need(names == after, "OBJECT_CHANGED")?;
    directory.validate()?;
    Ok(output)
}
fn objects(public: &Path, deadline: Instant) -> Result<(Vec<Value>, usize, usize)> {
    let mut sources: Vec<(PathBuf, &str)> = PagedStateDescriptor::index_names()
        .iter()
        .map(|name| (public.join(name).join("objects"), "page_store"))
        .collect();
    sources.push((public.join("block-evidence/objects"), "page_store"));
    sources.push((public.join("orchard"), "orchard"));
    let mut output = Vec::new();
    let mut seen = BTreeSet::new();
    let mut page_count = 0;
    let mut tree_count = 0;
    for (path, class) in sources {
        alive(deadline)?;
        let directory = Directory::open(&path)?;
        let m = directory
            .file()
            .metadata()
            .map_err(|_| "OBJECT_DIRECTORY")?;
        need(
            m.is_dir() && m.uid() == uid() && m.mode() & 0o7777 == 0o700,
            "OBJECT_DIRECTORY",
        )?;
        for object in directory_objects(&directory, class, deadline)? {
            need(output.len() < 100_000, "OBJECT_BOUND")?;
            let hash = object["sha256"].as_str().ok_or("OBJECT_NAME")?;
            need(
                seen.insert((class.to_owned(), hash.to_owned())),
                "OBJECT_DUPLICATE",
            )?;
            output.push(object);
            if class == "orchard" {
                tree_count += 1;
            } else {
                page_count += 1;
            }
        }
    }
    output.sort_by_key(|v| {
        (
            v["class"].as_str().unwrap_or_default().to_owned(),
            v["sha256"].as_str().unwrap_or_default().to_owned(),
        )
    });
    Ok((output, page_count, tree_count))
}
fn run() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let request_path = PathBuf::from(args.next().ok_or("ARGUMENTS")?);
    need(args.next().is_none(), "ARGUMENTS")?;
    let (raw, request_pin) = read(&request_path, 65536)?;
    need(
        request_pin.metadata.mode() & 0o7777 == 0o600,
        "REQUEST_MODE",
    )?;
    let request: Request = serde_json::from_slice(&raw).map_err(|_| "REQUEST")?;
    need(
        request.schema == "cec-pndr-s12i-public-metadata-request-v1"
            && request.height == 3
            && (30..=1800).contains(&request.deadline_seconds),
        "REQUEST_SCOPE",
    )?;
    let deadline = Instant::now() + Duration::from_secs(request.deadline_seconds);
    let genesis_hash = id(&request.engine_genesis_sha256)?;
    let config_hash = id(&request.config_hash)?;
    id(&request.native_helper_sha256)?;
    let mut inputs = vec![(request_pin, 65536)];
    let (helper_bytes, helper_pin) = read(&request.native_helper, 256 * 1024 * 1024)?;
    need(
        helper_pin.sha256 == request.native_helper_sha256
            && helper_pin.metadata.mode() & 0o222 == 0
            && helper_pin.metadata.mode() & 0o111 != 0,
        "HELPER_PIN",
    )?;
    drop(helper_bytes);
    inputs.push((helper_pin, 256 * 1024 * 1024));
    let (_, genesis_pin) = read(&request.engine_genesis, MAX_PUBLIC)?;
    need(
        genesis_pin.sha256 == request.engine_genesis_sha256,
        "GENESIS_PIN",
    )?;
    inputs.push((genesis_pin, MAX_PUBLIC));
    let mut profile = Vec::new();
    for name in [
        "crypto-profile.json",
        "crypto-lock.json",
        "verification-key.bin",
        "Cargo.lock",
    ] {
        let (bytes, pin) = read(&request.profile_directory.join(name), MAX_PUBLIC)?;
        profile.push(bytes);
        inputs.push((pin, MAX_PUBLIC));
    }
    let mut blocks = Vec::new();
    let mut corpus = Vec::new();
    let expected_names: BTreeSet<_> = (1..=request.height)
        .flat_map(|h| [format!("block-{h}.json"), format!("commit-{h}.json")])
        .collect();
    let corpus_directory = Directory::open(&request.blocks_directory)?;
    let mut actual_names = BTreeSet::new();
    for entry in corpus_directory.names(6)? {
        let name = entry.into_string().map_err(|_| "CORPUS_DIRECTORY")?;
        need(actual_names.insert(name), "CORPUS_SCOPE")?;
    }
    need(actual_names == expected_names, "CORPUS_SCOPE")?;
    for h in 1..=request.height {
        for kind in ["block", "commit"] {
            let (bytes, pin) = read_at(
                corpus_directory.duplicate()?,
                OsString::from(format!("{kind}-{h}.json")),
                MAX_PUBLIC,
            )?;
            corpus.push(json!({"height":h,"kind":kind,"sha256":pin.sha256,"bytes":bytes.len()}));
            if kind == "block" {
                blocks.push(bytes);
            }
            inputs.push((pin, MAX_PUBLIC));
        }
    }
    for (input, maximum) in &inputs {
        alive(deadline)?;
        stable(input, *maximum)?;
    }
    let genesis = ApplicationGenesis::load_with_cancel(
        &request.native_helper,
        &request.engine_genesis,
        genesis_hash,
        config_hash,
        ProfileArtifacts {
            profile: Some(&profile[0]),
            lock: Some(&profile[1]),
            verification_key: Some(&profile[2]),
            cargo_lock: Some(&profile[3]),
        },
        Arc::new(AtomicBool::new(false)),
        deadline,
    )
    .map_err(|_| "GENESIS_VERIFY")?;
    need(
        !genesis.ledger().descriptor().swaps_enabled(),
        "PAYMENT_ONLY_SCOPE",
    )?;
    for (input, maximum) in &inputs {
        alive(deadline)?;
        stable(input, *maximum)?;
    }
    let verified = VerifiedReplay::replay_until(
        &genesis,
        &request.native_helper,
        &request.engine_genesis,
        &request.blocks_directory,
        request.height,
        deadline,
    )
    .map_err(|_| "SIGNED_REPLAY")?;
    need(
        verified.blocks().len() == request.height as usize,
        "REPLAY_COUNT",
    )?;
    for (i, evidence) in verified.blocks().iter().enumerate() {
        need(
            evidence.height == i as u64 + 1
                && hex::encode(evidence.block_file_sha256)
                    == corpus[2 * i]["sha256"].as_str().ok_or("CORPUS_PIN")?
                && hex::encode(evidence.commit_file_sha256)
                    == corpus[2 * i + 1]["sha256"].as_str().ok_or("CORPUS_PIN")?,
            "CORPUS_PIN",
        )?;
    }
    for (input, maximum) in &inputs {
        alive(deadline)?;
        stable(input, *maximum)?;
    }
    // The absent constructor target is distinct from the newly created private
    // output container. A prior failed output is never reused or overwritten.
    let destination = private_directory(&request.destination)?;
    let public = request.destination.join("public");
    let mut paged = guarded(&destination, || {
        PagedLedger::import_genesis(&public, genesis.ledger()).map_err(|_| "PUBLIC_GENESIS_IMPORT")
    })?;
    let public_binding = destination.child(OsStr::new("public"))?;
    let crypto = genesis.crypto();
    for (i, evidence) in verified.blocks().iter().enumerate() {
        alive(deadline)?;
        let txs = entries(&blocks[i], evidence.height, paged.state_hash())?;
        let prepared = guarded(&public_binding, || {
            paged
                .prepare_with_context(
                    &crypto,
                    BlockContext {
                        engine_hash: Some(evidence.block_hash),
                        height: evidence.height,
                        time: evidence.consensus_time,
                    },
                    &txs,
                )
                .map_err(|_| "PUBLIC_PREPARE")
        })?;
        need(
            prepared.state_hash() == evidence.state_hash,
            "PUBLIC_REPLAY_EQUIVALENCE",
        )?;
        guarded(&public_binding, || {
            paged.activate(&prepared).map_err(|_| "PUBLIC_ACTIVATE")
        })?;
    }
    need(
        paged.state_hash() == verified.ledger().state_hash()
            && paged.root() == verified.ledger().root()
            && paged.tree_size() == verified.ledger().tree_size(),
        "PUBLIC_REPLAY_EQUIVALENCE",
    )?;
    let c = genesis.ledger().context();
    let context = Context {
        network: c.network,
        config: c.config,
        profile: c.profile,
        genesis: genesis.ledger().genesis_hash(),
    };
    let mut hash = Sha256::new();
    hash.update(b"CEC-LLWR-BLOCK-EVIDENCE-v1\0");
    for value in [
        context.network,
        context.config,
        context.genesis,
        context.profile,
    ] {
        hash.update(value);
    }
    let mut evidence = guarded(&public_binding, || {
        PageStore::open(
            &public.join("block-evidence"),
            hash.finalize().into(),
            context,
            "block_evidence",
            Coverage::DenseU64 { first: 1 },
        )
        .map_err(|_| "EVIDENCE_OPEN")
    })?;
    let evidence_binding = public_binding
        .child(OsStr::new("block-evidence"))?
        .child(OsStr::new("objects"))?;
    let mut root = evidence.empty_root();
    for chunk in verified.blocks().chunks(64) {
        let changes = chunk
            .iter()
            .map(|block| {
                Ok(Change::Put(
                    block.height.to_be_bytes().to_vec(),
                    serde_json::to_vec(block).map_err(|_| "EVIDENCE_CODEC")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        root = guarded(&evidence_binding, || {
            evidence
                .apply(&root, &changes, Budget::default())
                .map_err(|_| "EVIDENCE_APPLY")
        })?;
    }
    need(root.count() == request.height, "EVIDENCE_COUNT")?;
    let (object_list, page_count, tree_count) =
        guarded(&public_binding, || objects(&public, deadline))?;
    for (input, maximum) in &inputs {
        alive(deadline)?;
        stable(input, *maximum)?;
    }
    destination.validate()?;
    public_binding.validate()?;
    let (reread, pages, trees) = guarded(&public_binding, || objects(&public, deadline))?;
    need(
        reread == object_list && pages == page_count && trees == tree_count,
        "OBJECT_CHANGED",
    )?;
    let manifest = json!({"schema":"cec-pndr-s12i-public-metadata-closure-v1","complete":true,
        "height":request.height,"native_helper_sha256":request.native_helper_sha256,
        "engine_genesis_sha256":request.engine_genesis_sha256,"config_hash":request.config_hash,
        "profile_sha256":profile.iter().map(|raw|digest(raw)).collect::<Vec<_>>(),
        "corpus":corpus,"context":{"network":hex::encode(context.network),"config":hex::encode(context.config),"genesis":hex::encode(context.genesis),"profile":hex::encode(context.profile)},
        "state_hash":hex::encode(paged.state_hash()),"root":hex::encode(paged.root()),
        "native_tip":hex::encode(verified.native_tip()),"objects":object_list,
        "page_store_objects":page_count,"orchard_objects":tree_count,
        "proofs_generated":0,"native_networks_started":0,"wallets_opened":0});
    let raw = serde_json::to_vec(&manifest).map_err(|_| "MANIFEST_CODEC")?;
    need(raw.len() <= 32 * 1024 * 1024, "MANIFEST_BOUND")?;
    destination.write_new(OsStr::new("closure.json"), &raw, 0o600)?;
    destination.validate()?;
    public_binding.validate()?;
    println!(
        "S12I_PUBLIC_METADATA_CLOSURE_COMPLETE page_store_objects={page_count} orchard_objects={tree_count} height=3"
    );
    Ok(())
}
fn main() {
    // Applies only to this new process and its newly created diagnostic output.
    unsafe {
        umask(0o077);
    }
    std::panic::set_hook(Box::new(|_| {}));
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => {}
        Ok(Err(class)) => {
            eprintln!("S12I_PUBLIC_METADATA_REFUSED_{class}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("S12I_PUBLIC_METADATA_REFUSED_PANIC");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::symlink,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    unsafe extern "C" {
        fn mkfifoat(directory: i32, name: *const i8, mode: u32) -> i32;
    }
    struct Temporary(PathBuf);
    impl Temporary {
        fn new() -> Self {
            let base = std::env::temp_dir()
                .canonicalize()
                .expect("synthetic temp parent");
            let path = base.join(format!(
                "cec-s12i-metadata-controls-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            private_directory(&path).expect("synthetic fresh directory");
            Self(path)
        }
        fn binding(&self) -> Directory {
            Directory::open(&self.0).expect("synthetic binding")
        }
    }
    impl Drop for Temporary {
        fn drop(&mut self) {
            // Test-owned create-only subtree, never a real evidence root.
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn fifo_refuses_immediately_without_a_writer() {
        let temp = Temporary::new();
        let binding = temp.binding();
        let leaf = name(OsStr::new("fabricated-fifo")).unwrap();
        assert_eq!(
            unsafe { mkfifoat(binding.file().as_raw_fd(), leaf.as_ptr(), 0o600) },
            0
        );
        let start = Instant::now();
        assert!(read(&temp.0.join("fabricated-fifo"), 16).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    #[test]
    fn symlink_leaf_and_ancestor_refuse() {
        let temp = Temporary::new();
        let binding = temp.binding();
        let target = binding.create(OsStr::new("target")).unwrap();
        target
            .write_new(OsStr::new("public"), b"fabricated-public", 0o600)
            .unwrap();
        symlink("target/public", temp.0.join("leaf-link")).unwrap();
        symlink("target", temp.0.join("ancestor-link")).unwrap();
        assert!(read(&temp.0.join("leaf-link"), 64).is_err());
        assert!(read(&temp.0.join("ancestor-link/public"), 64).is_err());
    }
    #[test]
    fn ancestor_replacement_refuses_bound_read_and_write() {
        let temp = Temporary::new();
        let binding = temp.binding();
        let original = binding.create(OsStr::new("original")).unwrap();
        original
            .write_new(OsStr::new("public"), b"fabricated-original", 0o600)
            .unwrap();
        let (_, input) = read(&temp.0.join("original/public"), 64).unwrap();
        fs::rename(temp.0.join("original"), temp.0.join("saved")).unwrap();
        let replacement = binding.create(OsStr::new("original")).unwrap();
        replacement
            .write_new(OsStr::new("public"), b"fabricated-replacement", 0o600)
            .unwrap();
        assert!(stable(&input, 64).is_err());
        let invoked = std::cell::Cell::new(false);
        assert!(
            guarded(&original, || {
                invoked.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(!invoked.get());
        assert!(
            original
                .write_new(OsStr::new("must-not-exist"), b"fabricated", 0o600)
                .is_err()
        );
        assert!(!temp.0.join("original/must-not-exist").exists());
        assert!(!temp.0.join("saved/must-not-exist").exists());
    }
    #[test]
    fn replaced_leaf_refuses_stability() {
        let temp = Temporary::new();
        let binding = temp.binding();
        binding
            .write_new(OsStr::new("public"), b"fabricated-original", 0o600)
            .unwrap();
        let (_, input) = read(&temp.0.join("public"), 64).unwrap();
        fs::rename(temp.0.join("public"), temp.0.join("saved")).unwrap();
        binding
            .write_new(OsStr::new("public"), b"fabricated-replacement", 0o600)
            .unwrap();
        assert!(stable(&input, 64).is_err());
    }
    #[test]
    fn create_only_directory_and_file_preserve_existing_bytes() {
        let temp = Temporary::new();
        let binding = temp.binding();
        let output = binding.create(OsStr::new("output")).unwrap();
        output
            .write_new(OsStr::new("sentinel"), b"fabricated-retained", 0o600)
            .unwrap();
        assert!(private_directory(&temp.0.join("output")).is_err());
        assert!(
            output
                .write_new(OsStr::new("sentinel"), b"replace", 0o600)
                .is_err()
        );
        assert_eq!(
            read(&temp.0.join("output/sentinel"), 64).unwrap().0,
            b"fabricated-retained"
        );
    }
    #[test]
    fn base64_has_one_canonical_grammar() {
        assert_eq!(base64("").unwrap(), b"");
        assert_eq!(base64("Zg==").unwrap(), b"f");
        assert_eq!(base64("Zm8=").unwrap(), b"fo");
        assert_eq!(base64("Zm9v").unwrap(), b"foo");
        for bad in [
            "Zg", "Zg=", "Zh==", "Zm9=", "Zg==AAAA", "Zg==\n", "____", "====",
        ] {
            assert!(base64(bad).is_err());
        }
    }
    #[test]
    fn ordinary_noncanonical_rpc_json_preserves_authenticated_bytes() {
        let raw = format!(
            " \n{{\n  \"result\": {{\n    \"block\": {{\n      \"data\": {{\"txs\": [\"Zm9v\"]}},\n      \"header\": {{\"height\": \"1\", \"app_hash\": \"{}\"}}\n    }}\n  }},\n  \"id\": 7, \"jsonrpc\": \"2.0\"\n}}\n",
            "00".repeat(32)
        ).into_bytes();
        let original = raw.clone();
        // This ordinary RPC representation is intentionally not protocol CJ.
        assert!(cec_core::cj::parse(&raw, MAX_PUBLIC).is_err());
        assert_eq!(entries(&raw, 1, [0; 32]).unwrap(), vec![b"foo".to_vec()]);
        assert_eq!(raw, original);
        let direct = format!(
            "{{\n \"block\": {{\"header\": {{\"app_hash\": \"{}\", \"height\": \"1\"}}, \"data\": {{\"txs\": null}}}}\n}}",
            "00".repeat(32)
        );
        assert!(entries(direct.as_bytes(), 1, [0; 32]).unwrap().is_empty());
    }
    #[test]
    fn rpc_json_refuses_duplicates_and_trailing_input() {
        for raw in [
            br#"{"result":{},"result":{}}"#.as_slice(),
            br#"{"result":{"block":{"header":{"height":"1","height":"1"}}}}"#,
            br#"{"unrelated":{"unknown":"first","unknown":"second"}}"#,
            br#"{"array":[{"unknown":1,"unknown":2}]}"#,
            br#"{"result":{}} {}"#,
            br#"{"result":{}} SENTINEL"#,
            br#"{"result":{}} false"#,
            br#"{"number":1.0}"#,
            br#"{"number":9007199254740992}"#,
            br#"{"incomplete":"#,
        ] {
            assert!(rpc_json(raw).is_err());
        }
        assert!(rpc_json(b"{\"result\":{}} \n\t").is_ok());
    }
    fn publication_pair(temp: &Temporary) -> (Directory, String, OsString) {
        let directory = temp.binding().create(OsStr::new("objects")).unwrap();
        let bytes = b"fabricated-public-object";
        let hash = digest(bytes);
        let alias = OsString::from(format!(".publication-{}-0-0", std::process::id()));
        directory
            .write_new(OsStr::new(&hash), bytes, 0o444)
            .unwrap();
        fs::hard_link(
            temp.0.join("objects").join(&hash),
            temp.0.join("objects").join(&alias),
        )
        .unwrap();
        (directory, hash, alias)
    }
    #[test]
    fn publication_pair_is_verified_before_logical_deduplication() {
        let temp = Temporary::new();
        let (directory, hash, _) = publication_pair(&temp);
        let output = directory_objects(
            &directory,
            "page_store",
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(output.len(), 1);
        assert_eq!(output[0]["sha256"], hash);
        assert_eq!(output[0]["bytes"], b"fabricated-public-object".len());
    }
    #[test]
    fn publication_spelling_is_exact_and_never_a_provenance_shortcut() {
        let temp = Temporary::new();
        let (directory, _, alias) = publication_pair(&temp);
        let malformed = format!(".publication-{}-00-0", std::process::id());
        fs::rename(
            temp.0.join("objects").join(alias),
            temp.0.join("objects").join(malformed),
        )
        .unwrap();
        assert!(
            directory_objects(
                &directory,
                "page_store",
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
        );
        for text in [
            ".publication-0-0-0",
            ".publication-1-0",
            ".publication-1-0-0-extra",
            ".publication-1--1-0",
        ] {
            assert!(!publication_name(text));
        }
    }
    #[test]
    fn publication_wrong_bytes_refuse_even_with_a_legitimate_canonical_link_count() {
        let temp = Temporary::new();
        let (directory, hash, alias) = publication_pair(&temp);
        // Keep the canonical inode at two links, but replace the expected alias
        // with a different fabricated payload. The extra link is outside the
        // inspected object directory; no filename-shaped provenance is accepted.
        fs::hard_link(
            temp.0.join("objects").join(&hash),
            temp.0.join("retained-link"),
        )
        .unwrap();
        fs::remove_file(temp.0.join("objects").join(&alias)).unwrap();
        directory
            .write_new(&alias, b"fabricated-secret-bearing-pseudo-object", 0o444)
            .unwrap();
        assert!(
            directory_objects(
                &directory,
                "page_store",
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
        );
    }
    #[test]
    fn publication_copy_refuses_even_when_its_bytes_match() {
        let temp = Temporary::new();
        let (directory, hash, alias) = publication_pair(&temp);
        fs::hard_link(
            temp.0.join("objects").join(&hash),
            temp.0.join("retained-link"),
        )
        .unwrap();
        fs::remove_file(temp.0.join("objects").join(&alias)).unwrap();
        directory
            .write_new(&alias, b"fabricated-public-object", 0o444)
            .unwrap();
        assert!(
            directory_objects(
                &directory,
                "page_store",
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
        );
    }
    #[test]
    fn publication_extra_link_and_missing_alias_refuse() {
        let temp = Temporary::new();
        let (directory, hash, alias) = publication_pair(&temp);
        fs::hard_link(
            temp.0.join("objects").join(&hash),
            temp.0.join("extra-link"),
        )
        .unwrap();
        assert!(
            directory_objects(
                &directory,
                "page_store",
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
        );
        fs::remove_file(temp.0.join("extra-link")).unwrap();
        fs::remove_file(temp.0.join("objects").join(alias)).unwrap();
        assert!(
            directory_objects(
                &directory,
                "page_store",
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
        );
    }
}
