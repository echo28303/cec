//! Bounded native archive validator for the inactive PNDR publication boundary.
//! It receives only owner context, exact candidate DATA, the original retained
//! age identity and archive bytes. No source directory, caller roots, writer
//! capability or history-completion flag is an input. A fresh permanently guarded
//! scratch import reuses the maintained full parser and native domain audits.
//!
//! This validates private archive closure and retention, not independent public
//! history or provider currentness. The parent additionally binds the result to
//! its opaque PreparedPublication and owned source lease; public changes still
//! require the genuine CompletedReplay path.
use crate::{
    WalletError,
    indexed_store::pndr_native::{self, Selection},
    wallet_store::{WalletStore, pndr_recovery},
};
use cec_core::pndr_publication::NativeBinding;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

// Closed helper-only diagnostics. No payload, path, identity or authority is logged.
// Disabled for library callers; binary stdout remains the exact protocol.
thread_local! { static TIMING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
pub(crate) struct Stage {
    label: &'static str,
    started: Option<std::time::Instant>,
}
fn counters() -> String {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    let cpu = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) == 0 {
            let usage = usage.assume_init();
            format!(
                "user_us={} sys_us={}",
                usage.ru_utime.tv_sec * 1_000_000 + usage.ru_utime.tv_usec,
                usage.ru_stime.tv_sec * 1_000_000 + usage.ru_stime.tv_usec
            )
        } else {
            String::new()
        }
    };
    let io = std::fs::read_to_string("/proc/self/io").unwrap_or_default();
    let selected = io
        .lines()
        .filter(|line| {
            [
                "rchar:",
                "wchar:",
                "read_bytes:",
                "write_bytes:",
                "syscr:",
                "syscw:",
            ]
            .iter()
            .any(|key| line.starts_with(key))
        })
        .map(|line| line.replace(": ", "="))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{cpu} {selected}")
}
impl Stage {
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn audit_work(work: (usize, u64, u64, crate::indexed_store::Work)) {
        if TIMING.with(|enabled| enabled.get()) {
            eprintln!(
                "PNDR_ARCHIVE_REUSE objects={} hits={} reused_cipher_bytes={} decrypted_bytes={}",
                work.0, work.1, work.2, work.3.plaintext_decrypted
            );
        }
    }
    pub(crate) fn start(label: &'static str) -> Self {
        let started = TIMING.with(|enabled| enabled.get().then(std::time::Instant::now));
        if started.is_some() {
            eprintln!("PNDR_ARCHIVE_STAGE begin={label} {}", counters());
        }
        Self { label, started }
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if let Some(started) = self.started {
            eprintln!(
                "PNDR_ARCHIVE_STAGE end={} elapsed_us={} {}",
                self.label,
                started.elapsed().as_micros(),
                counters()
            );
        }
    }
}

const INPUT: &[u8] = b"PNDR-NATIVE-ARCHIVE-VERIFY-v1\n";
const OUTPUT: &[u8] = b"PNDR-NATIVE-ARCHIVE-VERIFIED-v1\n";
const IMPORT_INPUT: &[u8] = b"PNDR-NATIVE-ARCHIVE-IMPORT-v1\n";
const IMPORT_OUTPUT: &[u8] = b"PNDR-NATIVE-ARCHIVE-IMPORTED-v1\n";
pub const ARCHIVE_CAP: u64 = 64 * 1024 * 1024;
const HEAD_TAG: &[u8] = b"CEC-WALLET-JOINT-HEAD-v2\n";
const BINDING_BYTES: usize = 201;
const OWNER_DESCRIPTOR_CAP: usize = 24576;

/// Fixture DATA only: exact ordinary helper input, never an output permit.
#[cfg(test)]
pub(crate) fn fixture_request(
    original: &[u8; 160],
    native: &NativeBinding,
    head: &[u8],
    source_private: &[u8],
    identity: &[u8],
    archive: &[u8],
) -> std::result::Result<Zeroizing<Vec<u8>>, WalletError> {
    if archive.len() as u64 > ARCHIVE_CAP
        || archive.len() as u64 != native.archive_length
        || <[u8; 32]>::from(Sha256::digest(archive)) != native.archive_digest
    {
        return Err(WalletError::Artifact);
    }
    let mut out = Zeroizing::new(INPUT.to_vec());
    out.extend(original);
    out.extend(native.encode());
    for (value, cap) in [
        (head, 4096),
        (head, 4096),
        (source_private, 24576),
        (identity, 256),
    ] {
        if value.is_empty() || value.len() > cap {
            return Err(WalletError::Limit);
        }
        out.extend((value.len() as u32).to_be_bytes());
        out.extend(value);
    }
    out.extend((archive.len() as u64).to_be_bytes());
    out.extend(archive);
    Ok(out)
}

#[derive(Clone, Copy)]
pub enum Error {
    Input,
    Owner,
    Io,
    Binding,
    Archive,
    Keys,
    Runtime,
    Retention,
}
impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::Input => "PNDR_NATIVE_ARCHIVE_VERIFY_INPUT",
            Self::Owner => "PNDR_NATIVE_ARCHIVE_VERIFY_OWNER",
            Self::Io => "PNDR_NATIVE_ARCHIVE_VERIFY_IO",
            Self::Binding => "PNDR_NATIVE_ARCHIVE_VERIFY_BINDING",
            Self::Archive => "PNDR_NATIVE_ARCHIVE_VERIFY_ARCHIVE",
            Self::Keys => "PNDR_NATIVE_ARCHIVE_VERIFY_KEYS",
            Self::Runtime => "PNDR_NATIVE_ARCHIVE_VERIFY_RUNTIME",
            Self::Retention => "PNDR_NATIVE_ARCHIVE_VERIFY_RETENTION",
        }
    }
}
type Result<T> = std::result::Result<T, Error>;
fn array<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut value = [0; N];
    input.read_exact(&mut value).map_err(|_| Error::Input)?;
    Ok(value)
}
fn blob(input: &mut impl Read, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    let length = u32::from_be_bytes(array(input)?) as usize;
    if length == 0 || length > cap {
        return Err(Error::Input);
    }
    let mut value = Zeroizing::new(vec![0; length]);
    input.read_exact(&mut value).map_err(|_| Error::Input)?;
    Ok(value)
}
fn binding(raw: &[u8; BINDING_BYTES]) -> NativeBinding {
    let id = |at| raw[at..at + 32].try_into().expect("fixed binding");
    NativeBinding {
        parent: id(0),
        head: id(32),
        private_manifest: id(64),
        public_record: id(96),
        command: id(128),
        command_kind: raw[160],
        archive_digest: id(161),
        archive_length: u64::from_be_bytes(raw[193..201].try_into().expect("fixed binding")),
    }
}
fn context(original: &[u8; 160]) -> cec_abci::joint_head::Context {
    let id = |at| original[at..at + 32].try_into().expect("fixed enrollment");
    cec_abci::joint_head::Context {
        network: id(0),
        config: id(32),
        profile: id(64),
        genesis: id(96),
    }
}
fn private_root(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.canonicalize().map_err(|_| Error::Owner)? != path {
        return Err(Error::Owner);
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Owner)?;
    let metadata = directory.metadata().map_err(|_| Error::Owner)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(Error::Owner);
    }
    Ok(())
}
fn new_validation_directory(root: &Path) -> Result<PathBuf> {
    use rand_core::RngCore;
    private_root(root)?;
    for _ in 0..8 {
        // Random path isolation only; no signing, wallet or age key is generated.
        let mut nonce = [0; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Io)?;
        let path = root.join(format!("native-archive-verify-{}", hex::encode(nonce)));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                private_root(&path)?;
                File::open(root)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| Error::Io)?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(Error::Io),
        }
    }
    Err(Error::Owner)
}
fn write_archive(input: &mut impl Read, path: &Path, native: &NativeBinding) -> Result<()> {
    let length = u64::from_be_bytes(array(input)?);
    if length == 0 || length > ARCHIVE_CAP || length != native.archive_length {
        return Err(Error::Input);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Io)?;
    let mut remaining = length;
    let mut hash = Sha256::new();
    let mut buffer = Zeroizing::new([0; 65536]);
    while remaining != 0 {
        let n = usize::try_from(remaining.min(buffer.len() as u64)).map_err(|_| Error::Input)?;
        input
            .read_exact(&mut buffer[..n])
            .map_err(|_| Error::Input)?;
        hash.update(&buffer[..n]);
        file.write_all(&buffer[..n]).map_err(|_| Error::Io)?;
        remaining -= n as u64;
    }
    let mut tail = [0];
    if input.read(&mut tail).map_err(|_| Error::Input)? != 0 {
        return Err(Error::Input);
    }
    if <[u8; 32]>::from(hash.finalize()) != native.archive_digest {
        return Err(Error::Binding);
    }
    file.sync_all().map_err(|_| Error::Io)?;
    File::open(path.parent().ok_or(Error::Owner)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)
}
fn audit(
    root: &Path,
    original: &[u8; 160],
    native: &NativeBinding,
    head: Zeroizing<Vec<u8>>,
    source_head: Zeroizing<Vec<u8>>,
    source_private: Zeroizing<Vec<u8>>,
    identity: Zeroizing<Vec<u8>>,
    archive: &Path,
) -> Result<Zeroizing<Vec<u8>>> {
    if !matches!(native.command_kind, 1 | 2 | 3)
        || (native.command_kind == 3 && native.parent != [0; 32])
        || <[u8; 32]>::from(Sha256::digest(&head)) != native.head
    {
        return Err(Error::Binding);
    }
    let value: serde_json::Value =
        serde_json::from_slice(head.strip_prefix(HEAD_TAG).ok_or(Error::Binding)?)
            .map_err(|_| Error::Binding)?;
    // The only provisional DATA parse is the generation required by the
    // unchanged native importer. OpenedJointHead later checks the entire strict
    // canonical head and all metadata objects against the independent context.
    let generation = value
        .get("generation")
        .and_then(|v| v.as_u64())
        .ok_or(Error::Binding)?;
    let context = context(original);
    let wallet = original[128..160].try_into().map_err(|_| Error::Binding)?;
    let source = cec_abci::joint_head::validate_rooted_private_data(
        &source_head,
        &source_private,
        &context,
        wallet,
    )
    .map_err(|_| Error::Binding)?;
    if (native.command_kind == 3 && source_head.as_slice() != head.as_slice())
        || (native.command_kind != 3
            && <[u8; 32]>::from(Sha256::digest(&source_head)) != native.parent)
    {
        return Err(Error::Binding);
    }
    let context_hash =
        Sha256::digest(serde_json::to_vec(&context).map_err(|_| Error::Binding)?).into();
    let selection = Selection {
        wallet,
        context: context_hash,
        generation,
        head,
        identity,
    };
    let material: age::x25519::Identity = std::str::from_utf8(&selection.identity)
        .map_err(|_| Error::Keys)?
        .parse()
        .map_err(|_| Error::Keys)?;
    let timer = Stage::start("reconstruct");
    let engine = pndr_native::reconstruct_joint_with_identity(
        &root.join("quarantine"),
        archive,
        &selection,
        context.clone(),
        &material,
    )
    .map_err(|_| Error::Archive)?;
    drop(timer);
    let timer = Stage::start("wallet_open_binding");
    let mut store = WalletStore::from_joint_engine(engine).map_err(|_| Error::Archive)?;
    store
        .check_recovered_joint_binding(&context)
        .map_err(|_| Error::Binding)?;
    let selected = store.joint_head().map_err(|_| Error::Archive)?;
    let private = selected.private_selection().map_err(|_| Error::Binding)?;
    if selected.selection_hash().map_err(|_| Error::Binding)? != native.head
        || selected.public_record_hash().map_err(|_| Error::Binding)? != native.public_record
        || private.manifest_cipher_sha != native.private_manifest
        || (native.command_kind != 3 && private.source_selection_sha != native.parent)
    {
        return Err(Error::Binding);
    }
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend(native.parent);
    command.extend(native.private_manifest);
    command.extend(native.public_record);
    command.push(native.command_kind);
    if <[u8; 32]>::from(Sha256::digest(command)) != native.command {
        return Err(Error::Binding);
    }
    drop(timer);
    let timer = Stage::start("publication_audit");
    pndr_recovery::audit_publication_import_contents(
        &mut store,
        &selection,
        &source,
        native.command_kind == 3,
    )
    .map_err(|error| match error {
        WalletError::Note | WalletError::Encryption => Error::Keys,
        WalletError::JournalRollback => Error::Retention,
        WalletError::RecoveryGuarded => Error::Runtime,
        WalletError::Permissions => Error::Owner,
        _ => Error::Archive,
    })?;
    drop(timer);
    let timer = Stage::start("descriptor");
    let descriptor = pndr_recovery::describe_joint_archive(
        &mut store,
        &pndr_recovery::Original(*original),
        archive,
    )
    .map_err(|_| Error::Archive)?;
    let descriptor = descriptor.encode().map_err(|_| Error::Archive)?;
    if descriptor.is_empty() || descriptor.len() > OWNER_DESCRIPTOR_CAP {
        return Err(Error::Archive);
    }
    drop(timer);
    Ok(descriptor)
}
fn run(root: &Path, input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    let mut magic = vec![0; INPUT.len()];
    input.read_exact(&mut magic).map_err(|_| Error::Input)?;
    if magic != INPUT {
        return Err(Error::Input);
    }
    let original = array::<160>(input)?;
    let raw_binding = array::<BINDING_BYTES>(input)?;
    let native = binding(&raw_binding);
    let head = blob(input, 4096)?;
    let source_head = blob(input, 4096)?;
    let source_private = blob(input, 4096)?;
    let identity = blob(input, 256)?;
    // The launcher root is a public process-scope handle only. Complete native
    // archives and quarantine plaintext live exclusively on verified tmpfs;
    // RAII removes them on success and every refusal/early return.
    private_root(root)?;
    let workspace = crate::protected_worker::MemoryWorkspace::new().map_err(|_| Error::Owner)?;
    let root = new_validation_directory(workspace.path())?;
    let archive = root.join("input.native");
    let timer = Stage::start("input_write_hash_flush");
    write_archive(input, &archive, &native)?;
    drop(timer);
    let descriptor = audit(
        &root,
        &original,
        &native,
        head,
        source_head,
        source_private,
        identity,
        &archive,
    )?;
    // Exact binary result only. The parent additionally requires full stdout
    // EOF, successful child exit and equality with its owned prepared binding.
    output.write_all(OUTPUT).map_err(|_| Error::Io)?;
    output.write_all(&original).map_err(|_| Error::Io)?;
    output.write_all(&raw_binding).map_err(|_| Error::Io)?;
    output
        .write_all(&(descriptor.len() as u32).to_be_bytes())
        .map_err(|_| Error::Io)?;
    output.write_all(&descriptor).map_err(|_| Error::Io)?;
    output.flush().map_err(|_| Error::Io)
}
/// Actual protected destination reconstruction. The launcher admits only the
/// selected encrypted target parent and immutable public binaries. Complete
/// recovered archive bytes exist only in this process's isolated tmpfs mount.
fn run_protected_import(
    target: &Path,
    resume: bool,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<()> {
    if target != Path::new("/target/restored") {
        return Err(Error::Owner);
    }
    let parent = target.parent().ok_or(Error::Owner)?;
    private_root(parent)?;
    cec_abci::local_custody::read_marker(parent)
        .map_err(|_| Error::Owner)?
        .ok_or(Error::Owner)?;
    let mut magic = vec![0; IMPORT_INPUT.len()];
    input.read_exact(&mut magic).map_err(|_| Error::Input)?;
    if magic != IMPORT_INPUT {
        return Err(Error::Input);
    }
    let original = array::<160>(input)?;
    let descriptor = blob(input, 32768)?;
    let supplied = blob(input, 256)?;
    let identity: age::x25519::Identity = std::str::from_utf8(&supplied)
        .map_err(|_| Error::Keys)?
        .parse()
        .map_err(|_| Error::Keys)?;
    let length = u64::from_be_bytes(array(input)?);
    if length == 0 || length > ARCHIVE_CAP {
        return Err(Error::Input);
    }
    let workspace = crate::protected_worker::MemoryWorkspace::new().map_err(|_| Error::Owner)?;
    let archive = workspace.path().join("original.native");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&archive)
        .map_err(|_| Error::Io)?;
    let mut remaining = length;
    let mut hash = Sha256::new();
    let mut buffer = Zeroizing::new([0u8; 65536]);
    while remaining != 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        input
            .read_exact(&mut buffer[..n])
            .map_err(|_| Error::Input)?;
        hash.update(&buffer[..n]);
        file.write_all(&buffer[..n]).map_err(|_| Error::Io)?;
        remaining -= n as u64;
    }
    let mut tail = [0u8];
    if input.read(&mut tail).map_err(|_| Error::Input)? != 0 {
        return Err(Error::Input);
    }
    file.sync_all().map_err(|_| Error::Io)?;
    drop(file);
    let archive_hash: [u8; 32] = hash.finalize().into();
    let head = pndr_recovery::import_joint_in_worker(
        &pndr_recovery::Original(original),
        &descriptor,
        &archive,
        target,
        &identity,
        resume,
    )
    .map_err(|_| Error::Archive)?;
    // The core releases its sole writer before acknowledging. This reply binds
    // exact supplied input DATA, never FENCE, activation or replay authority.
    output.write_all(IMPORT_OUTPUT).map_err(|_| Error::Io)?;
    output.write_all(&original).map_err(|_| Error::Io)?;
    output
        .write_all(&Sha256::digest(&descriptor))
        .map_err(|_| Error::Io)?;
    output.write_all(&archive_hash).map_err(|_| Error::Io)?;
    output.write_all(&head).map_err(|_| Error::Io)?;
    output.flush().map_err(|_| Error::Io)
}

#[cfg(feature = "pndr-send-candidate")]
fn probe_reviewed_change(input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    use crate::wallet_store::pndr_workflow_store::WorkflowOperation;

    if input.read(&mut [0]).map_err(|_| Error::Input)? != 0 {
        return Err(Error::Input);
    }
    // Fixed synthetic DATA in the same operation grammar as the archive audit.
    // Successful decoding must retain a nonempty, exact reviewed change.
    let key = hex::encode([1u8; 32]);
    let native = hex::encode(cec_nam::note::NATIVE);
    let command = [2u8; 16];
    let native_command = [3u8; 32];
    let fixture = serde_json::json!({
        "command": command,
        "native_command": native_command,
        "intent": {
            "kind": "payment",
            "approval": {
                "quote_id": key,
                "legs": [{
                    "payment": {"root_hex": key, "asset_hex": native, "amount": "3"},
                    "bundle_id_hex": key,
                    "policy_commitment_hex": key,
                    "bundle_generation": 1,
                }],
                "sender_bundle_id_hex": key,
                "sender_policy_commitment_hex": key,
                "sender_bundle_generation": 1,
                "network_hex": key,
                "config_hex": key,
                "profile_hex": key,
                "genesis_hex": key,
                "fee": "1",
                "memo": "",
                "request_id": null,
                "valid_until": 1,
                "service_allowance": "covered",
                "reviewed_changes": [{"asset_hex": native, "amount": "2"}],
            },
        },
    });
    let bytes = serde_json::to_vec(&fixture).map_err(|_| Error::Runtime)?;
    let operation: WorkflowOperation =
        serde_json::from_slice(&bytes).map_err(|_| Error::Runtime)?;
    let quote = operation.payment_quote().map_err(|_| Error::Runtime)?;
    if !operation.valid()
        || !matches!(quote.reviewed_changes.as_deref(), Some([change])
            if change.asset_hex == native && change.amount == "2")
    {
        return Err(Error::Runtime);
    }
    output
        .write_all(cec_abci::pndr_archive::REVIEWED_CHANGE_PROBE_REPLY)
        .and_then(|_| output.flush())
        .map_err(|_| Error::Io)
}

/// Run one bounded archive request in a caller-owned private scratch root or
/// the fixed empty-input capability probe.
/// The parent owns the finite child deadline and reaping on every exit path.
pub fn run_stdio() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or(Error::Input)?;
    #[cfg(feature = "pndr-send-candidate")]
    if mode == cec_abci::pndr_archive::REVIEWED_CHANGE_PROBE_MODE {
        if args.next().is_some() {
            return Err(Error::Input);
        }
        return probe_reviewed_change(&mut std::io::stdin().lock(), &mut std::io::stdout().lock());
    }
    let path = PathBuf::from(args.next().ok_or(Error::Input)?);
    if args.next().is_some() {
        return Err(Error::Input);
    }
    TIMING.with(|enabled| {
        enabled.set(
            std::env::var_os("CEC_PNDR_ARCHIVE_TIMINGS").as_deref()
                == Some(std::ffi::OsStr::new("1")),
        )
    });
    let _timer = Stage::start("helper_total");
    match mode.to_str() {
        Some("--private-root") => {
            private_root(&path)?;
            run(
                &path,
                &mut std::io::stdin().lock(),
                &mut std::io::stdout().lock(),
            )
        }
        Some("--protected-import") => run_protected_import(
            &path,
            false,
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
        ),
        Some("--protected-import-resume") => run_protected_import(
            &path,
            true,
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
        ),
        _ => Err(Error::Input),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Cursor,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn reviewed_change_probe_parses_retained_workflow_and_requires_empty_input() {
        let mut output = Vec::new();
        assert!(probe_reviewed_change(&mut Cursor::new(b""), &mut output).is_ok());
        assert_eq!(output, cec_abci::pndr_archive::REVIEWED_CHANGE_PROBE_REPLY);
        output.clear();
        assert!(matches!(
            probe_reviewed_change(&mut Cursor::new(b"unexpected data"), &mut output),
            Err(Error::Input)
        ));
        assert!(output.is_empty());
    }

    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "cec-native-archive-boundary-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(fs::DirBuilder::new().mode(0o700).create(&path).is_ok());
        path
    }
    fn native(bytes: &[u8]) -> NativeBinding {
        NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 1,
            archive_digest: Sha256::digest(bytes).into(),
            archive_length: bytes.len() as u64,
        }
    }
    /// Full new-record compatibility through the actual selected executable.
    /// The immutable DIAG2 DATA request supplies the original cryptographic
    /// preparation; all reconstruction/append/export happens under fresh temp.
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    #[ignore = "explicit immutable DIAG2 request and selected NS3 helper pins only"]
    fn contact_ns3_disposable_archive_selected_helper_accepts_complete_rows() {
        use crate::wallet_store::pndr_workflow_store::contact_ns3_archive_fixture_rows;
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        fn write(path: &Path, bytes: &[u8]) {
            let mut out = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            out.write_all(bytes).unwrap();
            out.sync_all().unwrap();
        }
        let request_path = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_NS3_FIXTURE_REQUEST").expect("immutable DIAG2 request"),
        );
        let helper = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_NS3_FIXTURE_HELPER").expect("selected helper"),
        );
        let helper_sha =
            std::env::var("CEC_SWAPS_S08_NS3_FIXTURE_HELPER_SHA256").expect("selected helper SHA");
        let owner_path = Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT)
            .join(cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE);
        let helper_bytes = fs::read(&helper).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&helper_bytes)), helper_sha);
        assert_eq!(helper.canonicalize().unwrap(), helper);
        let helper_metadata = fs::symlink_metadata(&helper).unwrap();
        assert!(helper_metadata.is_file());
        assert_eq!(helper_metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(helper_metadata.mode() & 0o7777, 0o500);
        assert_eq!(helper_metadata.nlink(), 1);
        let request_sha = std::env::var("CEC_SWAPS_S08_NS3_FIXTURE_REQUEST_SHA256")
            .expect("immutable DIAG2 request SHA");
        let request = Zeroizing::new(
            crate::secret_store::read_private(&request_path, ARCHIVE_CAP as usize + 65536).unwrap(),
        );
        assert_eq!(hex::encode(Sha256::digest(&request)), request_sha);
        let mut input = Cursor::new(request.as_slice());
        let mut magic = vec![0; INPUT.len()];
        input.read_exact(&mut magic).unwrap();
        assert_eq!(magic, INPUT);
        let original = array::<160>(&mut input).unwrap_or_else(|_| panic!("NS3_FIXTURE_INPUT"));
        let old_native = binding(
            &array::<BINDING_BYTES>(&mut input).unwrap_or_else(|_| panic!("NS3_FIXTURE_INPUT")),
        );
        assert_eq!(old_native.command_kind, 1);
        let old_head = blob(&mut input, 4096).unwrap_or_else(|_| panic!("NS3_FIXTURE_INPUT"));
        let source_head = blob(&mut input, 4096).unwrap_or_else(|_| panic!("NS3_FIXTURE_INPUT"));
        let _source_private =
            blob(&mut input, 4096).unwrap_or_else(|_| panic!("NS3_FIXTURE_INPUT"));
        let identity = blob(&mut input, 256).unwrap_or_else(|_| panic!("NS3_FIXTURE_INPUT"));
        let context = context(&original);
        let value: serde_json::Value =
            serde_json::from_slice(old_head.strip_prefix(HEAD_TAG).unwrap()).unwrap();
        assert_eq!(value["generation"], 126);
        let prior: serde_json::Value =
            serde_json::from_slice(source_head.strip_prefix(HEAD_TAG).unwrap()).unwrap();
        assert_eq!(prior["generation"], 125);
        let fixture = root();
        let source_archive = fixture.join("source.native");
        write_archive(&mut input, &source_archive, &old_native)
            .unwrap_or_else(|_| panic!("NS3_FIXTURE_ARCHIVE"));
        let selected = Selection {
            wallet: original[128..].try_into().unwrap(),
            context: Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
            generation: 126,
            head: old_head,
            identity,
        };
        let engine = pndr_native::reconstruct_joint(
            &fixture.join("source-guarded"),
            &source_archive,
            &selected,
            context.clone(),
        )
        .unwrap();
        let mut store = WalletStore::from_joint_engine(engine).unwrap();
        assert!(matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ));
        let owner = crate::secret_store::read_private(&owner_path, 65536).unwrap();
        let rows = contact_ns3_archive_fixture_rows(&mut store, owner).unwrap();
        let archive_path = fixture.join("ns3.native");
        let (successor, private) =
            pndr_recovery::fixture_append_guarded_archive_rows(&mut store, rows, &archive_path)
                .unwrap();
        assert_eq!(successor.generation, 127);
        let private: cec_abci::joint_head::RootedPrivateSelection =
            serde_json::from_slice(&private).unwrap();
        let archive = Zeroizing::new(
            crate::secret_store::read_private(&archive_path, ARCHIVE_CAP as usize).unwrap(),
        );
        let mut native = NativeBinding {
            parent: Sha256::digest(&selected.head).into(),
            head: Sha256::digest(&successor.head).into(),
            private_manifest: private.manifest_cipher_sha,
            public_record: old_native.public_record,
            command: [0; 32],
            command_kind: 1,
            archive_digest: Sha256::digest(&archive).into(),
            archive_length: archive.len() as u64,
        };
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend(native.parent);
        command.extend(native.private_manifest);
        command.extend(native.public_record);
        command.push(native.command_kind);
        native.command = Sha256::digest(command).into();
        // fixture_request uses identical source/target for bootstrap only;
        // this real private successor retains the exact authenticated parent.
        let mut wire = Zeroizing::new(INPUT.to_vec());
        wire.extend(original);
        wire.extend(native.encode());
        let source_private =
            serde_json::to_vec(&store.joint_head().unwrap().private_selection().unwrap()).unwrap();
        for bytes in [
            successor.head.as_slice(),
            selected.head.as_slice(),
            source_private.as_slice(),
            successor.identity.as_slice(),
        ] {
            wire.extend((bytes.len() as u32).to_be_bytes());
            wire.extend(bytes);
        }
        wire.extend((archive.len() as u64).to_be_bytes());
        wire.extend(archive.as_slice());
        let execution = fixture.join("selected-helper");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&execution)
            .unwrap();
        write(&execution.join("stdin"), &wire);
        write(&execution.join("stdout"), &[]);
        write(&execution.join("stderr"), &[]);
        let started = Instant::now();
        let mut child = Command::new(&helper)
            .arg("--private-root")
            .arg(&execution)
            .env_clear()
            .env("RAYON_NUM_THREADS", "4")
            .stdin(Stdio::from(File::open(execution.join("stdin")).unwrap()))
            .stdout(Stdio::from(
                OpenOptions::new()
                    .write(true)
                    .open(execution.join("stdout"))
                    .unwrap(),
            ))
            .stderr(Stdio::from(
                OpenOptions::new()
                    .write(true)
                    .open(execution.join("stderr"))
                    .unwrap(),
            ))
            .spawn()
            .unwrap();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() >= Duration::from_secs(60) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("NS3_SELECTED_HELPER_DEADLINE");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "NS3_SELECTED_HELPER_REFUSED");
        let output = Zeroizing::new(
            crate::secret_store::read_private(&execution.join("stdout"), 32768).unwrap(),
        );
        let mut expected = OUTPUT.to_vec();
        expected.extend(original);
        expected.extend(native.encode());
        assert!(output.starts_with(&expected));
        let mut result = Cursor::new(&output[expected.len()..]);
        let descriptor = blob(&mut result, OWNER_DESCRIPTOR_CAP)
            .unwrap_or_else(|_| panic!("NS3_FIXTURE_OUTPUT"));
        assert_eq!(result.position() as usize, output.len() - expected.len());
        let descriptor =
            pndr_recovery::JointDescriptor::decode(&descriptor, &pndr_recovery::Original(original))
                .unwrap();
        assert_eq!(descriptor.selected_wallet_data(), selected.wallet);
        assert_eq!(descriptor.selected_generation_data(), 127);
        assert_eq!(descriptor.selected_head_data(), successor.head.as_slice());
        let after = fs::metadata(&helper).unwrap();
        assert_eq!(
            (
                helper_metadata.dev(),
                helper_metadata.ino(),
                helper_metadata.len(),
                helper_metadata.mtime(),
                helper_metadata.mtime_nsec(),
                helper_metadata.ctime(),
                helper_metadata.ctime_nsec()
            ),
            (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            )
        );
        assert!(
            pndr_recovery::selected_native_data(&mut store)
                .unwrap()
                .same(&selected)
        );
        assert!(matches!(
            store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ));
        eprintln!(
            "S08_NS3_ARCHIVE_FIXTURE status=PASS generation=127 clock_ordinal=14 paired_rows=2 helper_elapsed_ms={} scope=disposable_encrypted_DATA_only_no_financial_permit",
            started.elapsed().as_millis()
        );
        drop(store);
        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn protected_import_refuses_an_unselected_destination_before_input() {
        let root = root();
        let target = root.join("arbitrary-target");
        let mut output = Vec::new();
        assert!(matches!(
            run_protected_import(&target, false, &mut Cursor::new(IMPORT_INPUT), &mut output),
            Err(Error::Owner)
        ));
        assert!(!target.exists());
        assert!(output.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn helper_refuses_wrong_tag_without_creating_state_or_success() {
        let root = root();
        let mut output = Vec::new();
        assert!(matches!(
            run(&root, &mut Cursor::new(b"WRONG"), &mut output),
            Err(Error::Input)
        ));
        assert!(output.is_empty());
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }
    #[test]
    fn helper_refuses_truncated_binding_without_success() {
        let root = root();
        let mut input = INPUT.to_vec();
        input.extend([0; 160]);
        input.extend([0; 200]);
        let mut output = Vec::new();
        assert!(matches!(
            run(&root, &mut Cursor::new(input), &mut output),
            Err(Error::Input)
        ));
        assert!(output.is_empty());
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }
    #[test]
    fn helper_refuses_archive_over_cap_before_destination_creation() {
        let root = root();
        let path = root.join("input");
        let mut n = native(&[1]);
        n.archive_length = ARCHIVE_CAP + 1;
        assert!(matches!(
            write_archive(&mut Cursor::new((ARCHIVE_CAP + 1).to_be_bytes()), &path, &n),
            Err(Error::Input)
        ));
        assert!(!path.exists());
    }
    #[test]
    fn helper_requires_full_archive_and_eof() {
        for (index, raw) in [vec![7, 8], vec![7, 8, 9, 0]].into_iter().enumerate() {
            let root = root();
            let path = root.join(format!("input-{index}"));
            let n = native(&[7, 8, 9]);
            let mut frame = n.archive_length.to_be_bytes().to_vec();
            frame.extend(raw);
            assert!(matches!(
                write_archive(&mut Cursor::new(frame), &path, &n),
                Err(Error::Input)
            ));
        }
    }
    #[test]
    fn helper_rejects_same_length_archive_digest_substitution() {
        let root = root();
        let mut frame = 3u64.to_be_bytes().to_vec();
        frame.extend([7, 8, 0]);
        assert!(matches!(
            write_archive(
                &mut Cursor::new(frame),
                &root.join("input"),
                &native(&[7, 8, 9])
            ),
            Err(Error::Binding)
        ));
    }
    #[test]
    fn helper_requires_canonical_native_parser_not_hash_only_success() {
        let root = root();
        let archive = b"not a native archive";
        let mut head = HEAD_TAG.to_vec();
        head.extend(b"{\"generation\":0}");
        let mut n = native(archive);
        n.head = Sha256::digest(&head).into();
        let mut frame = INPUT.to_vec();
        frame.extend([7; 160]);
        frame.extend(n.encode());
        frame.extend((head.len() as u32).to_be_bytes());
        frame.extend(&head);
        frame.extend((head.len() as u32).to_be_bytes());
        frame.extend(head);
        frame.extend(2u32.to_be_bytes());
        frame.extend(b"{}");
        frame.extend(7u32.to_be_bytes());
        frame.extend(b"invalid");
        frame.extend(n.archive_length.to_be_bytes());
        frame.extend(archive);
        let mut output = Vec::new();
        assert!(run(&root, &mut Cursor::new(frame), &mut output).is_err());
        assert!(output.is_empty());
        // Failure captures contain no complete native archive or quarantine on
        // ordinary disk; the private memory workspace was dropped on refusal.
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }
}
