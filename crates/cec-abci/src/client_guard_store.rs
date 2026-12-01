//! Bounded local continuity DATA, under one retained ownership lock.
//! Checksums detect damage, not malicious owner writes or whole-device rollback.
//! Semantic record/context checks belong to the caller while this handle is held.
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

pub(crate) const MAX_PAYLOAD_BYTES: usize = 4000;
const MAGIC: &[u8; 8] = b"CECCGRD1";
// One frame serves both stage and selected, permitting an atomic inode rename.
// 8 magic + 1 previous-present + 32 previous digest + 4 length + payload + 32 sum.
const FRAME_OVERHEAD: usize = 77;
const MAX_FRAME_BYTES: usize = FRAME_OVERHEAD + MAX_PAYLOAD_BYTES;
const O_DIRECTORY: i32 = 0x10000;
const O_NOFOLLOW: i32 = 0x20000;
const O_CLOEXEC: i32 = 0x80000;
const O_NONBLOCK: i32 = 0x800;
unsafe extern "C" {
    fn geteuid() -> u32;
}

#[derive(Debug, thiserror::Error)]
pub enum ClientGuardError {
    #[error("CLIENT_GUARD_IO: {0}")]
    Io(#[from] io::Error),
    #[error("CLIENT_GUARD_LOCKED")]
    Locked,
    #[error("CLIENT_GUARD_UNSAFE")]
    Unsafe,
    #[error("CLIENT_GUARD_CORRUPT")]
    Corrupt,
    #[error("CLIENT_GUARD_MISSING")]
    Missing,
    #[error("CLIENT_GUARD_EXISTING")]
    Existing,
    #[error("CLIENT_GUARD_LIMIT")]
    Limit,
    #[error("CLIENT_GUARD_EXACT_RECOVERY_REQUIRED")]
    Recovery,
    #[error("CLIENT_GUARD_UNCERTAIN_REOPEN_REQUIRED")]
    Uncertain,
}
use ClientGuardError as Error;
type Result<T> = std::result::Result<T, Error>;

struct Frame {
    previous: Option<[u8; 32]>,
    payload: Vec<u8>,
    raw: Vec<u8>,
}
struct Loaded {
    file: File,
    frame: Frame,
}
pub(crate) struct ClientGuardFiles {
    path: PathBuf,
    directory: File,
    lock: File,
    selected: Option<Loaded>,
    pending: Option<Loaded>,
    poisoned: bool,
    #[cfg(test)]
    fail_after_stage: bool,
}

fn payload_hash(payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC/S07/client-guard/payload/v1\0");
    hash.update(payload);
    hash.finalize().into()
}
fn checksum(raw: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC/S07/client-guard/frame/v1\0");
    hash.update(raw);
    hash.finalize().into()
}
impl Frame {
    fn new(previous: Option<[u8; 32]>, payload: &[u8]) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::Limit);
        }
        let mut raw = MAGIC.to_vec();
        raw.push(u8::from(previous.is_some()));
        raw.extend(previous.unwrap_or([0; 32]));
        raw.extend((payload.len() as u32).to_le_bytes());
        raw.extend(payload);
        raw.extend(checksum(&raw));
        Ok(Self {
            previous,
            payload: payload.to_vec(),
            raw,
        })
    }
    fn parse(raw: Vec<u8>) -> Result<Self> {
        if !(FRAME_OVERHEAD..=MAX_FRAME_BYTES).contains(&raw.len()) || &raw[..8] != MAGIC {
            return Err(Error::Corrupt);
        }
        let previous_bytes: [u8; 32] = raw[9..41].try_into().map_err(|_| Error::Corrupt)?;
        let previous = match raw[8] {
            0 if previous_bytes == [0; 32] => None,
            1 => Some(previous_bytes),
            _ => return Err(Error::Corrupt),
        };
        let length =
            u32::from_le_bytes(raw[41..45].try_into().map_err(|_| Error::Corrupt)?) as usize;
        if length > MAX_PAYLOAD_BYTES || raw.len() != FRAME_OVERHEAD + length {
            return Err(Error::Corrupt);
        }
        let sum = checksum(&raw[..raw.len() - 32]);
        if raw[raw.len() - 32..] != sum {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            previous,
            payload: raw[45..45 + length].to_vec(),
            raw,
        })
    }
}

fn same_inode(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}
fn check_directory(metadata: &Metadata) -> Result<()> {
    // geteuid has no arguments or memory effects.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { geteuid() }
        || metadata.mode() & 0o7777 != 0o700
        || metadata.nlink() != 2
    {
        return Err(Error::Unsafe);
    }
    Ok(())
}
fn check_file(metadata: &Metadata, maximum: usize) -> Result<()> {
    if !metadata.is_file()
        || metadata.uid() != unsafe { geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Error::Unsafe);
    }
    if metadata.len() > maximum as u64 {
        return Err(Error::Limit);
    }
    Ok(())
}
fn open_error(error: io::Error) -> Error {
    match error.raw_os_error() {
        Some(20 | 40) => Error::Unsafe, // ENOTDIR / ELOOP, including symlink ancestors.
        _ if error.kind() == io::ErrorKind::NotFound => Error::Missing,
        _ => Error::Io(error),
    }
}
fn child(directory: &File, name: impl AsRef<Path>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name)
}
fn canonical_spelling(path: &Path) -> Result<()> {
    let mut normalized = PathBuf::new();
    if !path.is_absolute() {
        return Err(Error::Unsafe);
    }
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => normalized.push(component.as_os_str()),
            _ => return Err(Error::Unsafe),
        }
    }
    if normalized.as_os_str().as_bytes() != path.as_os_str().as_bytes() {
        return Err(Error::Unsafe);
    }
    Ok(())
}
fn open_directory(path: &Path) -> Result<File> {
    canonical_spelling(path)?;
    let options = || {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        options
    };
    let mut directory = options().open("/").map_err(open_error)?;
    for component in path.components() {
        if let Component::Normal(name) = component {
            // Each lookup is relative to the previously pinned descriptor. No
            // checked pathname component is later reopened through an ancestor.
            directory = options()
                .open(child(&directory, Path::new(name)))
                .map_err(open_error)?;
        }
    }
    Ok(directory)
}
fn read_named(directory: &File, name: &str) -> Result<Option<Loaded>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        .open(child(directory, name))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(open_error(error)),
    };
    let before = file.metadata()?;
    check_file(&before, MAX_FRAME_BYTES)?;
    let mut raw = Vec::new();
    (&mut file)
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    let after = file.metadata()?;
    check_file(&after, MAX_FRAME_BYTES)?;
    if before.len() != raw.len() as u64 || after.len() != before.len() {
        return Err(Error::Corrupt);
    }
    Ok(Some(Loaded {
        file,
        frame: Frame::parse(raw)?,
    }))
}
fn open_lock(directory: &File, create: bool) -> Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(create)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        .open(child(directory, "lock"))
        .map_err(open_error)?;
    check_file(&lock.metadata()?, 0)?;
    lock.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => Error::Locked,
        TryLockError::Error(error) => Error::Io(error),
    })?;
    Ok(lock)
}

impl ClientGuardFiles {
    pub(crate) fn create(path: &Path, initial: &[u8]) -> Result<Self> {
        if initial.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::Limit);
        }
        let mut files = Self::create_empty(path)?;
        files.select(initial)?;
        Ok(files)
    }
    fn create_empty(path: &Path) -> Result<Self> {
        canonical_spelling(path)?;
        let parent = open_directory(path.parent().ok_or(Error::Unsafe)?)?;
        let leaf = path.file_name().ok_or(Error::Unsafe)?;
        match DirBuilder::new()
            .mode(0o700)
            .create(child(&parent, Path::new(leaf)))
        {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(Error::Existing);
            }
            Err(error) => return Err(error.into()),
        }
        // Even partial initialization is retained. Never remove/recreate its
        // directory or lock in response to any later failure.
        parent.sync_all()?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            .open(child(&parent, Path::new(leaf)))
            .map_err(open_error)?;
        check_directory(&directory.metadata()?)?;
        let lock = open_lock(&directory, true)?;
        lock.sync_all()?;
        directory.sync_all()?;
        let files = Self {
            path: path.to_path_buf(),
            directory,
            lock,
            selected: None,
            pending: None,
            poisoned: false,
            #[cfg(test)]
            fail_after_stage: false,
        };
        files.check_current()?;
        Ok(files)
    }
    /// Loads only framed DATA. The caller validates retained semantic context
    /// before choosing normal refusal or explicit exact recovery.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let directory = open_directory(path)?;
        check_directory(&directory.metadata()?)?;
        let lock = open_lock(&directory, false)?;
        let selected = read_named(&directory, "selected")?;
        let pending = read_named(&directory, "stage")?;
        if selected.is_none() && pending.is_none() {
            return Err(Error::Missing);
        }
        let files = Self {
            path: path.to_path_buf(),
            directory,
            lock,
            selected,
            pending,
            poisoned: false,
            #[cfg(test)]
            fail_after_stage: false,
        };
        files.check_current()?;
        Ok(files)
    }
    pub(crate) fn selected(&self) -> Option<&[u8]> {
        self.selected
            .as_ref()
            .map(|loaded| loaded.frame.payload.as_slice())
    }
    pub(crate) fn pending(&self) -> Option<&[u8]> {
        self.pending
            .as_ref()
            .map(|loaded| loaded.frame.payload.as_slice())
    }
    fn check_current(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Uncertain);
        }
        let named = open_directory(&self.path)?;
        let opened = self.directory.metadata()?;
        check_directory(&opened)?;
        if !same_inode(&opened, &named.metadata()?) {
            return Err(Error::Unsafe);
        }
        let named_lock = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            .open(child(&self.directory, "lock"))
            .map_err(open_error)?;
        check_file(&self.lock.metadata()?, 0)?;
        check_file(&named_lock.metadata()?, 0)?;
        if !same_inode(&self.lock.metadata()?, &named_lock.metadata()?) {
            return Err(Error::Unsafe);
        }
        for (name, retained) in [("selected", &self.selected), ("stage", &self.pending)] {
            let actual = read_named(&self.directory, name)?;
            match (retained, actual) {
                (None, None) => (),
                (Some(retained), Some(actual))
                    if same_inode(&retained.file.metadata()?, &actual.file.metadata()?)
                        && retained.frame.raw == actual.frame.raw =>
                {
                    ()
                }
                _ => return Err(Error::Corrupt),
            }
        }
        for (index, entry) in fs::read_dir(child(&self.directory, "."))?.enumerate() {
            let entry = entry?;
            if index >= 3
                || !matches!(
                    entry.file_name().to_str(),
                    Some("lock" | "selected" | "stage")
                )
            {
                return Err(Error::Unsafe);
            }
        }
        Ok(())
    }
    pub(crate) fn select(&mut self, candidate: &[u8]) -> Result<()> {
        self.mutate(|files| files.select_inner(candidate))
    }
    fn mutate(&mut self, update: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let result = update(self);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn select_inner(&mut self, candidate: &[u8]) -> Result<()> {
        self.check_current()?;
        if candidate.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::Limit);
        }
        if self.pending.is_some() {
            return Err(Error::Recovery);
        }
        if self.selected() == Some(candidate) {
            return self.sync_selected(candidate);
        }
        self.stage_inner(candidate)?;
        self.finish_selection(candidate)
    }
    pub(super) fn stage_candidate(&mut self, candidate: &[u8]) -> Result<()> {
        self.mutate(|files| {
            files.check_current()?;
            if files.pending.is_some() {
                return Err(Error::Recovery);
            }
            files.stage_inner(candidate)
        })
    }
    fn stage_inner(&mut self, candidate: &[u8]) -> Result<()> {
        let frame = Frame::new(self.selected().map(payload_hash), candidate)?;
        let mut file = OpenOptions::new()
            .write(true)
            .read(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            .open(child(&self.directory, "stage"))
            .map_err(open_error)?;
        // Establish the stage's directory entry even if writing later fails.
        // Incomplete bytes remain an explicit corrupt/refusal state on reopen.
        check_file(&file.metadata()?, MAX_FRAME_BYTES)?;
        file.sync_all()?;
        self.directory.sync_all()?;
        let written = file.write_all(&frame.raw).and_then(|()| file.sync_all());
        if let Err(error) = written {
            let _ = file.sync_all();
            let _ = self.directory.sync_all();
            return Err(Error::Io(error));
        }
        self.directory.sync_all()?;
        self.pending = Some(Loaded { file, frame });
        self.check_current()?;
        #[cfg(test)]
        if std::mem::take(&mut self.fail_after_stage) {
            return Err(Error::Uncertain);
        }
        Ok(())
    }
    /// Retire only the exact stage prepared by this handle, before any rename
    /// was attempted. An interrupted removal remains an ordinary guard error.
    pub(super) fn discard_candidate(&mut self, expected: &[u8]) -> Result<()> {
        self.mutate(|files| {
            files.check_current()?;
            files.check_candidate(expected)?;
            fs::remove_file(child(&files.directory, "stage"))?;
            files.directory.sync_all()?;
            files.pending = None;
            files.check_current()
        })
    }
    pub(crate) fn recover_exact(&mut self, expected: &[u8]) -> Result<()> {
        self.mutate(|files| files.recover_inner(expected))
    }
    fn recover_inner(&mut self, expected: &[u8]) -> Result<()> {
        self.check_current()?;
        if expected.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::Limit);
        }
        let Some(stage) = &self.pending else {
            return if self.selected() == Some(expected) {
                self.sync_selected(expected)
            } else {
                Err(Error::Recovery)
            };
        };
        if stage.frame.payload != expected {
            return Err(Error::Recovery);
        }
        if self.selected() == Some(expected) {
            // A complete exact selected payload can coexist only with the same
            // staged candidate. Resynchronize it before retiring that stage.
            self.sync_selected(expected)?;
            self.check_current()?;
            fs::remove_file(child(&self.directory, "stage"))?;
            self.directory.sync_all()?;
            self.pending = None;
            return self.check_current();
        }
        if stage.frame.previous != self.selected().map(payload_hash) {
            return Err(Error::Recovery);
        }
        stage.file.sync_all()?;
        self.directory.sync_all()?;
        self.finish_selection(expected)
    }
    fn finish_selection(&mut self, expected: &[u8]) -> Result<()> {
        self.check_candidate_current_inner(expected)?;
        self.rename_candidate_inner()?;
        self.confirm_candidate_inner(expected)
    }
    pub(super) fn check_candidate_current(&mut self, expected: &[u8]) -> Result<()> {
        self.mutate(|files| files.check_candidate_current_inner(expected))
    }
    fn check_candidate(&self, expected: &[u8]) -> Result<&Loaded> {
        self.pending
            .as_ref()
            .filter(|stage| stage.frame.payload == expected)
            .ok_or(Error::Recovery)
    }
    fn check_candidate_current_inner(&self, expected: &[u8]) -> Result<()> {
        self.check_current()?;
        self.check_candidate(expected)?;
        Ok(())
    }
    /// The caller holds uninterrupted ownership from check_candidate_current
    /// through its final clock sample and this single selection syscall.
    pub(super) fn rename_candidate(&mut self) -> Result<()> {
        self.mutate(Self::rename_candidate_inner)
    }
    fn rename_candidate_inner(&mut self) -> Result<()> {
        fs::rename(
            child(&self.directory, "stage"),
            child(&self.directory, "selected"),
        )?;
        Ok(())
    }
    pub(super) fn confirm_candidate(&mut self, expected: &[u8]) -> Result<()> {
        self.mutate(|files| files.confirm_candidate_inner(expected))
    }
    fn confirm_candidate_inner(&mut self, expected: &[u8]) -> Result<()> {
        // Keep the actual staged inode through rename, sync and exact readback.
        let stage = self.check_candidate(expected)?;
        stage.file.sync_all()?;
        self.directory.sync_all()?;
        let selected = read_named(&self.directory, "selected")?.ok_or(Error::Missing)?;
        if !same_inode(&stage.file.metadata()?, &selected.file.metadata()?)
            || selected.frame.raw != stage.frame.raw
            || selected.frame.payload != expected
        {
            return Err(Error::Corrupt);
        }
        self.selected = Some(selected);
        self.pending = None;
        self.check_current()
    }
    fn sync_selected(&self, expected: &[u8]) -> Result<()> {
        let selected = self.selected.as_ref().ok_or(Error::Missing)?;
        selected.file.sync_all()?;
        self.directory.sync_all()?;
        self.check_current()?;
        if self.selected() != Some(expected) {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    /// COMPONENT fault: complete stage and its entry are durable; rename has
    /// not started. Scoped per handle, so parallel unrelated tests are unaffected.
    #[cfg(test)]
    pub(crate) fn fail_after_stage_once(&mut self) {
        self.fail_after_stage = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            Self(std::env::temp_dir().join(format!(
                "cec-client-guard-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }
    #[test]
    fn bounded_selection_reopen_lock_and_exact_interruption() {
        let path = Temp::new();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Missing)
        ));
        let mut files = ClientGuardFiles::create(&path.0, b"first DATA").unwrap();
        assert!(matches!(
            ClientGuardFiles::create(&path.0, b"reset"),
            Err(Error::Existing)
        ));
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Locked)
        ));
        files.fail_after_stage_once();
        assert!(matches!(
            files.select(b"second DATA"),
            Err(Error::Uncertain)
        ));
        assert!(matches!(
            files.recover_exact(b"second DATA"),
            Err(Error::Uncertain)
        ));
        drop(files);
        let mut reopened = ClientGuardFiles::open(&path.0).unwrap();
        assert_eq!(reopened.selected(), Some(b"first DATA".as_slice()));
        assert_eq!(reopened.pending(), Some(b"second DATA".as_slice()));
        assert!(matches!(
            reopened.recover_exact(b"competitor"),
            Err(Error::Recovery)
        ));
        drop(reopened);
        let mut reopened = ClientGuardFiles::open(&path.0).unwrap();
        reopened.recover_exact(b"second DATA").unwrap();
        assert_eq!(reopened.selected(), Some(b"second DATA".as_slice()));
        assert!(reopened.pending().is_none());
        reopened.recover_exact(b"second DATA").unwrap();
        for n in 0..8 {
            reopened.select(&vec![n; MAX_PAYLOAD_BYTES]).unwrap();
            assert_eq!(fs::read_dir(&path.0).unwrap().count(), 2);
            assert!(fs::metadata(path.0.join("selected")).unwrap().len() <= 4096);
        }
        assert!(matches!(
            reopened.select(&vec![0; MAX_PAYLOAD_BYTES + 1]),
            Err(Error::Limit)
        ));
        drop(reopened);
        assert_eq!(
            ClientGuardFiles::open(&path.0)
                .unwrap()
                .selected()
                .unwrap()
                .len(),
            MAX_PAYLOAD_BYTES
        );
    }
    #[test]
    fn staged_initialization_is_explicit_and_partial_is_never_reset() {
        let path = Temp::new();
        let mut files = ClientGuardFiles::create_empty(&path.0).unwrap();
        drop(files);
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Missing)
        ));
        assert!(matches!(
            ClientGuardFiles::create(&path.0, b"reset"),
            Err(Error::Existing)
        ));
        // Test-only continuation of the originally created lock, not create
        // accepting a partial instance. Build its complete initial stage DATA.
        let directory = open_directory(&path.0).unwrap();
        let frame = Frame::new(None, b"initial DATA").unwrap();
        let mut stage = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(child(&directory, "stage"))
            .unwrap();
        stage.write_all(&frame.raw).unwrap();
        stage.sync_all().unwrap();
        directory.sync_all().unwrap();
        files = ClientGuardFiles::open(&path.0).unwrap();
        assert!(files.selected().is_none());
        files.recover_exact(b"initial DATA").unwrap();
        assert_eq!(files.selected(), Some(b"initial DATA".as_slice()));
        drop(files);
        fs::remove_file(path.0.join("lock")).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Missing)
        ));
        assert!(!path.0.join("lock").exists());
    }
    #[test]
    fn unsafe_corrupt_and_replaced_files_refuse_without_reset() {
        let path = Temp::new();
        let files = ClientGuardFiles::create(&path.0, b"original DATA").unwrap();
        drop(files);
        let alias_path = Temp::new();
        symlink(&path.0, &alias_path.0).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&alias_path.0),
            Err(Error::Unsafe)
        ));
        fs::set_permissions(&path.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Unsafe)
        ));
        fs::set_permissions(&path.0, fs::Permissions::from_mode(0o700)).unwrap();
        let selected = path.0.join("selected");
        let original = fs::read(&selected).unwrap();
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Unsafe)
        ));
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o600)).unwrap();
        let mut damaged = original.clone();
        damaged[45] ^= 1;
        fs::write(&selected, damaged).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Corrupt)
        ));
        fs::write(&selected, vec![0; MAX_FRAME_BYTES + 1]).unwrap();
        assert!(matches!(ClientGuardFiles::open(&path.0), Err(Error::Limit)));
        fs::write(&selected, &original).unwrap();
        let alias = path.0.join("stage");
        fs::hard_link(&selected, &alias).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Unsafe)
        ));
        fs::remove_file(&alias).unwrap();
        symlink("selected", &alias).unwrap();
        assert!(matches!(
            ClientGuardFiles::open(&path.0),
            Err(Error::Unsafe)
        ));
        fs::remove_file(&alias).unwrap();
        let mut files = ClientGuardFiles::open(&path.0).unwrap();
        let old_lock = path.0.join("displaced-lock");
        fs::rename(path.0.join("lock"), &old_lock).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.0.join("lock"))
            .unwrap();
        assert!(matches!(files.select(b"replacement"), Err(Error::Unsafe)));
        assert_eq!(fs::read(&selected).unwrap(), original);
    }
    #[test]
    fn recovery_checks_previous_payload_and_named_root_identity() {
        let path = Temp::new();
        let mut files = ClientGuardFiles::create(&path.0, b"retained DATA").unwrap();
        let selected = path.0.join("selected");
        let retained = fs::read(&selected).unwrap();
        files.fail_after_stage_once();
        assert!(matches!(
            files.select(b"candidate DATA"),
            Err(Error::Uncertain)
        ));
        drop(files);
        // Valid framing is insufficient: a different retained predecessor
        // cannot be consumed by the original candidate's exact recovery.
        let foreign = Frame::new(None, b"other predecessor DATA").unwrap();
        fs::write(&selected, &foreign.raw).unwrap();
        let mut files = ClientGuardFiles::open(&path.0).unwrap();
        assert!(matches!(
            files.recover_exact(b"candidate DATA"),
            Err(Error::Recovery)
        ));
        assert_eq!(fs::read(&selected).unwrap(), foreign.raw);
        drop(files);
        fs::write(&selected, &retained).unwrap();
        let mut files = ClientGuardFiles::open(&path.0).unwrap();
        files.recover_exact(b"candidate DATA").unwrap();

        let displaced = Temp::new();
        fs::rename(&path.0, &displaced.0).unwrap();
        DirBuilder::new().mode(0o700).create(&path.0).unwrap();
        assert!(matches!(
            files.select(b"wrong directory"),
            Err(Error::Unsafe)
        ));
        assert_eq!(fs::read_dir(&path.0).unwrap().count(), 0);
        assert_eq!(
            Frame::parse(fs::read(displaced.0.join("selected")).unwrap())
                .unwrap()
                .payload,
            b"candidate DATA"
        );
    }
}
