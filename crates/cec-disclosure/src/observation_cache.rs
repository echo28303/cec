//! Independent authenticated observer snapshot. Payloads are opaque evidence,
//! never serialized verifier authority: callers validate their bounded encoding
//! and reconstruct genuine verification results before using a reopened cache.
//!
//! The selected payload must include the protected package or an exact immutable
//! reference to it. Replacement selects that reference and all evidence together.
//! This local lease detects pathname replacement, not whole-directory rollback;
//! independent retained freshness floors are still required for that threat.
use crate::account_view_wire::NativeContext;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInPlace};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CECW03O1";
const FORMAT: u16 = 1;
const PURPOSE: u16 = 1;
const AAD_DOMAIN: &[u8] = b"CEC-W03-OBSERVATION-CACHE-v1\0";
const HEADER: usize = 8 + 2 + 2 + 7 * 32 + 24 + 4;
const SELECTED: &str = "observation.enc";
const LOCK: &str = "observer.lock";
pub const MAX_PLAINTEXT_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENVELOPE: usize = HEADER + MAX_PLAINTEXT_BYTES + 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Limit,
    Identity,
    Authentication,
    Entropy,
    Permissions,
    Io,
    Busy,
    Conflict,
    Uncertain,
    Invalidated,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OBSERVATION_CACHE_{self:?}")
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;
fn io(_: std::io::Error) -> Error {
    Error::Io
}

/// Separately supplied cache secret. No wallet, delivery, or package key derivation.
pub struct CacheKey(Zeroizing<[u8; 32]>);
impl CacheKey {
    pub fn new(secret: Zeroizing<[u8; 32]>) -> Self {
        Self(secret)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub owner: [u8; 32],
    pub context: NativeContext,
    pub initialization: [u8; 32],
    pub package_digest: [u8; 32],
}
impl Identity {
    fn fields(self) -> [[u8; 32]; 7] {
        [
            self.owner,
            self.context.network,
            self.context.configuration,
            self.context.profile,
            self.context.genesis,
            self.initialization,
            self.package_digest,
        ]
    }
    fn validate(self) -> Result<()> {
        if self.fields().iter().any(|field| *field == [0; 32]) {
            return Err(Error::Identity);
        }
        Ok(())
    }
    fn same_account(self, other: Self) -> bool {
        self.owner == other.owner
            && self.context == other.context
            && self.initialization == other.initialization
    }
}

fn seal(key: &CacheKey, identity: Identity, plaintext: &[u8]) -> Result<Vec<u8>> {
    identity.validate()?;
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(Error::Limit);
    }
    let mut nonce = [0; 24];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::Entropy)?;
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT.to_be_bytes());
    header.extend_from_slice(&PURPOSE.to_be_bytes());
    for field in identity.fields() {
        header.extend_from_slice(&field);
    }
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&((plaintext.len() + 16) as u32).to_be_bytes());
    let mut aad = AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&header);
    let mut payload = Zeroizing::new(Vec::with_capacity(plaintext.len() + 16));
    payload.extend_from_slice(plaintext);
    XChaCha20Poly1305::new((&*key.0).into())
        .encrypt_in_place(XNonce::from_slice(&nonce), &aad, &mut *payload)
        .map_err(|_| Error::Authentication)?;
    header.extend_from_slice(&payload);
    Ok(header)
}
fn open(key: &CacheKey, identity: Identity, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    identity.validate()?;
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error::Limit);
    }
    if bytes.len() <= HEADER + 16
        || &bytes[..8] != MAGIC
        || bytes[8..10] != FORMAT.to_be_bytes()
        || bytes[10..12] != PURPOSE.to_be_bytes()
    {
        return Err(Error::Encoding);
    }
    for (i, field) in identity.fields().iter().enumerate() {
        if bytes[12 + i * 32..12 + (i + 1) * 32] != *field {
            return Err(Error::Identity);
        }
    }
    let length = u32::from_be_bytes(
        bytes[HEADER - 4..HEADER]
            .try_into()
            .map_err(|_| Error::Encoding)?,
    ) as usize;
    if length != bytes.len() - HEADER {
        return Err(Error::Encoding);
    }
    let mut aad = AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&bytes[..HEADER]);
    let mut payload = Zeroizing::new(bytes[HEADER..].to_vec());
    XChaCha20Poly1305::new((&*key.0).into())
        .decrypt_in_place(
            XNonce::from_slice(&bytes[HEADER - 28..HEADER - 4]),
            &aad,
            &mut *payload,
        )
        .map_err(|_| Error::Authentication)?;
    Ok(payload)
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn private(metadata: &Metadata, directory: bool) -> Result<()> {
    if metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err(Error::Permissions);
    }
    Ok(())
}
fn checked_directory(path: &Path) -> Result<File> {
    if !path.is_absolute() || fs::canonicalize(path).map_err(io)?.as_os_str() != path.as_os_str() {
        return Err(Error::Permissions);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(io)?;
    private(&file.metadata().map_err(io)?, true)?;
    Ok(file)
}
fn name(value: &str) -> Result<CString> {
    CString::new(value).map_err(|_| Error::Encoding)
}
fn open_at(dir: &File, leaf: &str, create: bool) -> Result<File> {
    let leaf = name(leaf)?;
    let flags = libc::O_RDWR
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if create {
            libc::O_CREAT | libc::O_EXCL
        } else {
            0
        };
    let fd = unsafe { libc::openat(dir.as_raw_fd(), leaf.as_ptr(), flags, 0o600) };
    if fd < 0 {
        return Err(Error::Io);
    }
    let file = unsafe { File::from_raw_fd(fd) };
    private(&file.metadata().map_err(io)?, false)?;
    Ok(file)
}
struct Lease {
    path: PathBuf,
    directory: File,
    lock: File,
}
impl Lease {
    fn acquire(path: &Path, create: bool) -> Result<Self> {
        if create {
            let parent = path.parent().ok_or(Error::Permissions)?;
            // Refuse aliases before creating anything. The cache parent need not
            // itself be private, but the new exclusive child always is.
            if !path.is_absolute()
                || fs::canonicalize(parent).map_err(io)?.as_os_str() != parent.as_os_str()
                || path.file_name().is_none()
            {
                return Err(Error::Permissions);
            }
            DirBuilder::new().mode(0o700).create(path).map_err(io)?;
            File::open(parent).and_then(|f| f.sync_all()).map_err(io)?;
        }
        let directory = checked_directory(path)?;
        let lock = open_at(&directory, LOCK, create)?;
        if lock.metadata().map_err(io)?.len() != 0 {
            return Err(Error::Encoding);
        }
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Error(_) => Error::Io,
        })?;
        let lease = Self {
            path: path.to_owned(),
            directory,
            lock,
        };
        lease.check()?;
        if create {
            lease.lock.sync_all().map_err(io)?;
            lease.directory.sync_all().map_err(io)?;
        }
        Ok(lease)
    }
    fn check(&self) -> Result<()> {
        let visible_dir = checked_directory(&self.path)?;
        let visible_lock = open_at(&self.directory, LOCK, false)?;
        if !same(
            &visible_dir.metadata().map_err(io)?,
            &self.directory.metadata().map_err(io)?,
        ) || !same(
            &visible_lock.metadata().map_err(io)?,
            &self.lock.metadata().map_err(io)?,
        ) || visible_lock.metadata().map_err(io)?.len() != 0
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn read(&self) -> Result<(File, Vec<u8>)> {
        self.check()?;
        let mut file = open_at(&self.directory, SELECTED, false)?;
        if file.metadata().map_err(io)?.len() > MAX_ENVELOPE as u64 {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(MAX_ENVELOPE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        if bytes.len() > MAX_ENVELOPE {
            return Err(Error::Limit);
        }
        let visible = open_at(&self.directory, SELECTED, false)?;
        if !same(
            &file.metadata().map_err(io)?,
            &visible.metadata().map_err(io)?,
        ) {
            return Err(Error::Conflict);
        }
        self.check()?;
        Ok((file, bytes))
    }
}

pub struct ObservationCache {
    lease: Lease,
    key: CacheKey,
    identity: Identity,
    plaintext: Zeroizing<Vec<u8>>,
    selected: Option<(Metadata, [u8; 32])>,
    usable: bool,
}
impl ObservationCache {
    /// Exclusive creation. Existing, missing-on-reopen, or partial stores never reset.
    pub fn create(path: &Path, key: CacheKey, identity: Identity, payload: &[u8]) -> Result<Self> {
        let ciphertext = seal(&key, identity, payload)?;
        let lease = Lease::acquire(path, true)?;
        let mut cache = Self {
            lease,
            key,
            identity,
            plaintext: Zeroizing::new(Vec::new()),
            selected: None,
            usable: true,
        };
        cache.select(identity, payload, &ciphertext, false)?;
        Ok(cache)
    }
    /// Authenticate and synchronize actual selection, then return opaque evidence.
    /// The caller must revalidate that evidence before exposing any derived view.
    pub fn reopen(path: &Path, key: CacheKey, identity: Identity) -> Result<Self> {
        identity.validate()?;
        let lease = Lease::acquire(path, false)?;
        let (file, bytes) = lease.read()?;
        let plaintext = open(&key, identity, &bytes)?;
        file.sync_all().map_err(io)?;
        lease.directory.sync_all().map_err(io)?;
        let (readback, again) = lease.read()?;
        if bytes != again
            || !same(
                &file.metadata().map_err(io)?,
                &readback.metadata().map_err(io)?,
            )
        {
            return Err(Error::Conflict);
        }
        Ok(Self {
            lease,
            key,
            identity,
            plaintext,
            selected: Some((file.metadata().map_err(io)?, Sha256::digest(&bytes).into())),
            usable: true,
        })
    }
    pub fn snapshot(&self) -> Result<&[u8]> {
        if !self.usable {
            return Err(Error::Invalidated);
        }
        self.check_selected()?;
        Ok(&self.plaintext)
    }
    pub fn identity(&self) -> Result<Identity> {
        self.snapshot()?;
        Ok(self.identity)
    }
    fn check_selected(&self) -> Result<()> {
        self.lease.check()?;
        if let Some((prior, digest)) = &self.selected {
            let (current, bytes) = self.lease.read()?;
            let actual: [u8; 32] = Sha256::digest(&bytes).into();
            if !same(prior, &current.metadata().map_err(io)?) || actual != *digest {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }
    /// Caller validates the complete candidate's semantics before calling.
    pub fn publish(&mut self, payload: &[u8]) -> Result<()> {
        self.replace(self.identity, self.identity, payload)
    }
    /// Full replacement, with explicit prior identity and no authority union.
    /// The bound payload includes the replacement protected package/reference.
    pub fn replace(
        &mut self,
        expected_prior: Identity,
        new: Identity,
        payload: &[u8],
    ) -> Result<()> {
        if !self.usable {
            return Err(Error::Invalidated);
        }
        if self.identity != expected_prior || !self.identity.same_account(new) {
            return Err(Error::Identity);
        }
        // Validate before filesystem mutation; refusal leaves accepted memory usable.
        let ciphertext = seal(&self.key, new, payload)?;
        self.select(new, payload, &ciphertext, true)
    }
    fn select(
        &mut self,
        identity: Identity,
        payload: &[u8],
        ciphertext: &[u8],
        replace: bool,
    ) -> Result<()> {
        self.check_selected()?;
        let mut random = [0; 16];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| Error::Entropy)?;
        let temporary = format!(".observation-{}.tmp", hex::encode(random));
        let mut file = open_at(&self.lease.directory, &temporary, true)?;
        file.write_all(ciphertext).map_err(io)?;
        file.sync_all().map_err(io)?;
        #[cfg(test)]
        if BEFORE_SELECTION.with(|v| v.replace(false)) {
            return Err(Error::Io);
        }
        self.check_selected()?;
        // The temporary name must still designate our exact private inode.
        let visible = open_at(&self.lease.directory, &temporary, false)?;
        if !same(
            &file.metadata().map_err(io)?,
            &visible.metadata().map_err(io)?,
        ) {
            return Err(Error::Conflict);
        }
        let from = name(&temporary)?;
        let to = name(SELECTED)?;
        // Every error from this point can have selected the new bytes. Drop all
        // usable old memory before the syscall; only successful durable readback
        // makes a handle usable again. Reopen is the sole recovery operation.
        self.usable = false;
        self.plaintext = Zeroizing::new(Vec::new());
        let result = unsafe {
            if replace {
                libc::renameat(
                    self.lease.directory.as_raw_fd(),
                    from.as_ptr(),
                    self.lease.directory.as_raw_fd(),
                    to.as_ptr(),
                )
            } else {
                libc::renameat2(
                    self.lease.directory.as_raw_fd(),
                    from.as_ptr(),
                    self.lease.directory.as_raw_fd(),
                    to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        };
        if result != 0 {
            return Err(Error::Uncertain);
        }
        #[cfg(test)]
        publication_test_hook()?;
        self.lease
            .directory
            .sync_all()
            .map_err(|_| Error::Uncertain)?;
        let (selected, bytes) = self.lease.read().map_err(|_| Error::Uncertain)?;
        if bytes != ciphertext
            || !same(
                &file.metadata().map_err(|_| Error::Uncertain)?,
                &selected.metadata().map_err(|_| Error::Uncertain)?,
            )
        {
            return Err(Error::Uncertain);
        }
        self.selected = Some((
            selected.metadata().map_err(|_| Error::Uncertain)?,
            Sha256::digest(ciphertext).into(),
        ));
        self.identity = identity;
        self.plaintext = Zeroizing::new(payload.to_vec());
        self.usable = true;
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static AFTER_SELECTION: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static BEFORE_SELECTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(test)]
fn publication_test_hook() -> Result<()> {
    match AFTER_SELECTION.with(|v| v.replace(0)) {
        1 => Err(Error::Uncertain),
        2 => std::process::exit(73),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        process::Command,
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let mut random = [0; 16];
            OsRng.fill_bytes(&mut random);
            let path =
                std::env::temp_dir().join(format!("cec-observation-test-{}", hex::encode(random)));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn cache(&self) -> PathBuf {
            self.0.join("cache")
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn key() -> CacheKey {
        CacheKey::new(Zeroizing::new([9; 32]))
    }
    fn identity() -> Identity {
        Identity {
            owner: [1; 32],
            context: NativeContext {
                network: [2; 32],
                configuration: [3; 32],
                profile: [4; 32],
                genesis: [5; 32],
            },
            initialization: [6; 32],
            package_digest: [7; 32],
        }
    }
    #[test]
    fn authentication_identity_bounds_and_missing_do_not_reset() {
        let temp = Temp::new();
        let id = identity();
        assert!(ObservationCache::reopen(&temp.cache(), key(), id).is_err());
        let cache = ObservationCache::create(&temp.cache(), key(), id, b"strict evidence").unwrap();
        assert_eq!(cache.snapshot().unwrap(), b"strict evidence");
        drop(cache);
        assert!(matches!(
            ObservationCache::reopen(&temp.cache(), CacheKey::new(Zeroizing::new([8; 32])), id),
            Err(Error::Authentication)
        ));
        for field in 0..7 {
            let mut wrong = id;
            match field {
                0 => wrong.owner[0] ^= 1,
                1 => wrong.context.network[0] ^= 1,
                2 => wrong.context.configuration[0] ^= 1,
                3 => wrong.context.profile[0] ^= 1,
                4 => wrong.context.genesis[0] ^= 1,
                5 => wrong.initialization[0] ^= 1,
                _ => wrong.package_digest[0] ^= 1,
            }
            assert!(matches!(
                ObservationCache::reopen(&temp.cache(), key(), wrong),
                Err(Error::Identity)
            ));
        }
        let mut bytes = fs::read(temp.cache().join(SELECTED)).unwrap();
        assert!(
            !bytes
                .windows(b"strict evidence".len())
                .any(|b| b == b"strict evidence")
        );
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(temp.cache().join(SELECTED), &bytes).unwrap();
        assert!(matches!(
            ObservationCache::reopen(&temp.cache(), key(), id),
            Err(Error::Authentication)
        ));
        assert!(ObservationCache::create(&temp.cache(), key(), id, b"reset").is_err());
        assert!(matches!(
            open(&key(), id, &vec![0; MAX_ENVELOPE + 1]),
            Err(Error::Limit)
        ));
        let valid = seal(&key(), id, b"valid").unwrap();
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(matches!(open(&key(), id, &trailing), Err(Error::Encoding)));
        let mut purpose = valid;
        purpose[11] ^= 1;
        assert!(matches!(open(&key(), id, &purpose), Err(Error::Encoding)));
    }
    #[test]
    fn lease_private_files_explicit_replace_and_uncertain_reopen() {
        let temp = Temp::new();
        let id = identity();
        let mut cache =
            ObservationCache::create(&temp.cache(), key(), id, b"old package and evidence")
                .unwrap();
        assert!(matches!(
            ObservationCache::reopen(&temp.cache(), key(), id),
            Err(Error::Busy)
        ));
        let mut foreign = id;
        foreign.owner[0] ^= 1;
        assert_eq!(cache.replace(id, foreign, b"foreign"), Err(Error::Identity));
        assert_eq!(cache.snapshot().unwrap(), b"old package and evidence");
        BEFORE_SELECTION.with(|v| v.set(true));
        assert_eq!(cache.publish(b"not selected"), Err(Error::Io));
        assert_eq!(cache.snapshot().unwrap(), b"old package and evidence");
        let mut replacement = id;
        replacement.package_digest = [11; 32];
        cache
            .replace(id, replacement, b"new package and retained evidence")
            .unwrap();
        assert_eq!(cache.identity().unwrap(), replacement);
        assert_eq!(
            cache.replace(id, replacement, b"stale"),
            Err(Error::Identity)
        );
        AFTER_SELECTION.with(|v| v.set(1));
        assert_eq!(
            cache.publish(b"actual selected evidence"),
            Err(Error::Uncertain)
        );
        assert_eq!(cache.snapshot(), Err(Error::Invalidated));
        assert_eq!(cache.publish(b"retry"), Err(Error::Invalidated));
        drop(cache);
        let cache = ObservationCache::reopen(&temp.cache(), key(), replacement).unwrap();
        assert_eq!(cache.snapshot().unwrap(), b"actual selected evidence");
        drop(cache);
        fs::set_permissions(
            temp.cache().join(SELECTED),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(matches!(
            ObservationCache::reopen(&temp.cache(), key(), replacement),
            Err(Error::Permissions)
        ));
        fs::set_permissions(
            temp.cache().join(SELECTED),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        fs::rename(temp.cache().join(SELECTED), temp.cache().join("retained")).unwrap();
        symlink("retained", temp.cache().join(SELECTED)).unwrap();
        assert!(ObservationCache::reopen(&temp.cache(), key(), replacement).is_err());
        fs::remove_file(temp.cache().join(SELECTED)).unwrap();
        assert!(ObservationCache::reopen(&temp.cache(), key(), replacement).is_err());
        assert!(!temp.cache().join(SELECTED).exists());
        assert!(ObservationCache::create(&temp.cache(), key(), replacement, b"reset").is_err());
    }
    #[test]
    fn interrupted_publication_reopens_actual_atomic_selection() {
        let temp = Temp::new();
        drop(ObservationCache::create(&temp.cache(), key(), identity(), b"before").unwrap());
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "observation_cache::tests::interrupted_child",
                "--nocapture",
            ])
            .env("CEC_OBSERVATION_INTERRUPTED_TEST", temp.cache())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        let cache = ObservationCache::reopen(&temp.cache(), key(), identity()).unwrap();
        assert_eq!(cache.snapshot().unwrap(), b"after interrupted rename");
    }
    #[test]
    fn interrupted_child() {
        let Some(path) = std::env::var_os("CEC_OBSERVATION_INTERRUPTED_TEST") else {
            return;
        };
        let mut cache = ObservationCache::reopen(Path::new(&path), key(), identity()).unwrap();
        AFTER_SELECTION.with(|v| v.set(2));
        cache.publish(b"after interrupted rename").unwrap();
        panic!("publication interruption hook did not terminate child");
    }
}
