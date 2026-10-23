//! Local-only S23 original carrier worker. PNDRS23E1 + role byte (1 seal,
//! 2 open) + four u32BE path blobs: independent original160, Recovery backend,
//! input payload/carrier, new output. No owner material crosses a remote API.
use pndr_private::{
    authority_vault::{Enrollment, Error, Result, Route, SoftwareBackend},
    s23_enrollment as s23,
};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01";
const S26_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S26/attempt-01";
const TAG: &[u8] = b"PNDRS23E\x01";
fn need(value: bool, error: Error) -> Result<()> {
    if value { Ok(()) } else { Err(error) }
}
fn inside(path: &Path) -> Result<()> {
    let text = path.to_str().ok_or(Error::Encoding)?;
    need(
        path.is_absolute()
            && (path.starts_with(ROOT) || path.starts_with(S26_ROOT))
            && text.len() <= 1000
            && !text.as_bytes().contains(&0)
            && text
                .split('/')
                .skip(1)
                .all(|p| !matches!(p, "" | "." | "..")),
        Error::Storage,
    )
}
fn directory(path: &Path) -> Result<()> {
    inside(path)?;
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
        need(
            meta.is_dir() && !meta.file_type().is_symlink(),
            Error::Storage,
        )?;
        if ancestor.starts_with(ROOT) || ancestor.starts_with(S26_ROOT) {
            need(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700,
                Error::Storage,
            )?;
        }
    }
    Ok(())
}
fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    directory(path.parent().ok_or(Error::Storage)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let before = file.metadata().map_err(|_| Error::Storage)?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.nlink() == 1
            && matches!(before.mode() & 0o7777, 0o400 | 0o600)
            && before.len() <= max as u64,
        Error::Storage,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Storage)?;
    let after = file.metadata().map_err(|_| Error::Storage)?;
    let path_after = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    need(
        raw.len() as u64 == before.len()
            && raw.len() <= max
            && (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
            && !path_after.file_type().is_symlink()
            && before.dev() == path_after.dev()
            && before.ino() == path_after.ino(),
        Error::Storage,
    )?;
    Ok(raw)
}
fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
    inside(path)?;
    let parent = path.parent().ok_or(Error::Storage)?;
    directory(parent)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    file.write_all(raw)
        .and_then(|()| file.sync_all())
        .map_err(|_| Error::Storage)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Storage)
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let bytes = self.raw.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(bytes)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let len =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Encoding)?) as usize;
        need((1..=1000).contains(&len), Error::Bounds)?;
        let value =
            PathBuf::from(std::str::from_utf8(self.take(len)?).map_err(|_| Error::Encoding)?);
        inside(&value)?;
        Ok(value)
    }
}
fn run(plan: &[u8]) -> Result<()> {
    let mut r = Reader { raw: plan, at: 0 };
    need(r.take(TAG.len())? == TAG, Error::Encoding)?;
    let role = r.take(1)?[0];
    need(matches!(role, 1 | 2), Error::Permission)?;
    let original = r.path()?;
    let backend = r.path()?;
    let input = r.path()?;
    let output = r.path()?;
    need(
        r.at == plan.len()
            && original != backend
            && original != input
            && original != output
            && backend != input
            && backend != output
            && input != output,
        Error::Context,
    )?;
    let raw = read(&original, 160)?;
    need(raw.len() == 160, Error::Encoding)?;
    let id = |at: usize| -> Result<[u8; 32]> {
        raw[at..at + 32].try_into().map_err(|_| Error::Encoding)
    };
    let enrollment = Enrollment {
        network: id(0)?,
        config: id(32)?,
        profile: id(64)?,
        genesis: id(96)?,
        vault: id(128)?,
    };
    directory(backend.parent().ok_or(Error::Storage)?)?;
    let backend = SoftwareBackend::read_owner_private(&backend, &enrollment, Route::Recovery)?;
    if role == 1 {
        let payload = read(&input, s23::MAX_PAYLOAD_BYTES)?;
        let carrier = s23::seal_original(&backend, &enrollment, &payload)?;
        need(
            s23::open_original(&backend, &enrollment, &carrier)?.payload() == payload.as_slice(),
            Error::Completeness,
        )?;
        write_new(&output, &carrier)
    } else {
        let carrier = read(&input, s23::MAX_CARRIER_BYTES)?;
        let opened = s23::open_original(&backend, &enrollment, &carrier)?;
        write_new(&output, opened.payload())
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_ENROLL_PANIC")));
    let result = std::panic::catch_unwind(|| -> Result<()> {
        unsafe {
            libc::umask(0o077);
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            need(
                libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0,
                Error::Storage,
            )?;
        }
        let args: Vec<_> = std::env::args_os().collect();
        need(args.len() == 2, Error::Encoding)?;
        run(&read(Path::new(&args[1]), 8192)?)
    })
    .unwrap_or(Err(Error::Storage));
    match result {
        Ok(()) => println!("S23_ENROLL PASS"),
        Err(_) => {
            eprintln!("S23_ENROLL FAIL");
            std::process::exit(1);
        }
    }
}
