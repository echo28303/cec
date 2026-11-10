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
    let engine = pndr_native::reconstruct_joint_with_identity(
        &root.join("quarantine"),
        archive,
        &selection,
        context.clone(),
        &material,
    )
    .map_err(|_| Error::Archive)?;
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
    write_archive(input, &archive, &native)?;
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

/// Run exactly one bounded stdin request in a caller-owned private scratch root.
/// The parent owns the finite child deadline and reaping on every exit path.
pub fn run_stdio() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or(Error::Input)?;
    let path = PathBuf::from(args.next().ok_or(Error::Input)?);
    if args.next().is_some() {
        return Err(Error::Input);
    }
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
