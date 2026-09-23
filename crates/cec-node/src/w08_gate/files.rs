//! Fixed owner-private rendezvous. Held directory descriptors; no symlink walk,
//! no overwrite publication, bounded immutable reads and fsynced atomic rename.
use cec_api::{Code, Result};
use rustix::fs::{Mode, OFlags, RenameFlags, open, openat, renameat_with};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::Mutex,
};

pub fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
pub fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
fn directory(path: &Path) -> Result<File> {
    if !path.is_absolute() {
        return Err(Code::Malformed);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = open("/", flags, Mode::empty()).map_err(|_| Code::StorageFailure)?;
    for part in path.components() {
        match part {
            Component::RootDir => (),
            Component::Normal(name) => {
                fd = openat(&fd, name, flags, Mode::empty()).map_err(|_| Code::StorageFailure)?;
            }
            _ => return Err(Code::Malformed),
        }
    }
    Ok(File::from(fd))
}
fn private_dir(file: &File) -> Result<()> {
    let m = file.metadata().map_err(|_| Code::StorageFailure)?;
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o777 != 0o700 {
        return Err(Code::LocalAuthRequired);
    }
    Ok(())
}
fn name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        || value == "."
        || value == ".."
    {
        return Err(Code::Malformed);
    }
    Ok(())
}
pub struct Directory {
    path: PathBuf,
    file: File,
    seen: Mutex<BTreeMap<String, String>>,
}
impl Directory {
    pub fn open(path: &Path) -> Result<Self> {
        let file = directory(path)?;
        private_dir(&file)?;
        let result = Self {
            path: path.to_path_buf(),
            file,
            seen: Mutex::new(BTreeMap::new()),
        };
        result.stable()?;
        Ok(result)
    }
    pub fn stable(&self) -> Result<()> {
        let now = directory(&self.path)?;
        private_dir(&now)?;
        private_dir(&self.file)?;
        let a = self.file.metadata().map_err(|_| Code::StorageFailure)?;
        let b = now.metadata().map_err(|_| Code::StorageFailure)?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(Code::LocalAuthRequired);
        }
        Ok(())
    }
    pub fn read(&self, key: &str, maximum: usize) -> Result<Option<Vec<u8>>> {
        name(key)?;
        self.stable()?;
        let fd = match openat(
            &self.file,
            key,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(v) => v,
            Err(rustix::io::Errno::NOENT) => {
                if self
                    .seen
                    .lock()
                    .map_err(|_| Code::SafetyHalt)?
                    .contains_key(key)
                {
                    return Err(Code::SafetyHalt);
                }
                return Ok(None);
            }
            Err(_) => return Err(Code::StorageFailure),
        };
        let mut f = File::from(fd);
        let m = f.metadata().map_err(|_| Code::StorageFailure)?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != uid()
            || !matches!(m.mode() & 0o777, 0o400 | 0o600)
            || m.len() > maximum as u64
        {
            return Err(Code::LocalAuthRequired);
        }
        let mut b = Vec::new();
        (&mut f)
            .take(maximum as u64 + 1)
            .read_to_end(&mut b)
            .map_err(|_| Code::StorageFailure)?;
        let after = f.metadata().map_err(|_| Code::StorageFailure)?;
        if b.len() > maximum
            || b.len() as u64 != m.len()
            || (
                after.dev(),
                after.ino(),
                after.len(),
                after.nlink(),
                after.mode(),
            ) != (m.dev(), m.ino(), m.len(), m.nlink(), m.mode())
        {
            return Err(Code::StorageFailure);
        }
        self.stable()?;
        let digest = sha(&b);
        let mut seen = self.seen.lock().map_err(|_| Code::SafetyHalt)?;
        if seen.get(key).is_some_and(|old| old != &digest) {
            return Err(Code::SafetyHalt);
        }
        seen.insert(key.to_owned(), digest);
        Ok(Some(b))
    }
    pub fn verify_seen(&self) -> Result<()> {
        let names = self
            .seen
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for key in names {
            self.read(&key, 4 * 1024 * 1024)?.ok_or(Code::SafetyHalt)?;
        }
        Ok(())
    }
    pub fn parse<T: DeserializeOwned>(&self, key: &str) -> Result<Option<(T, String)>> {
        self.read(key, 16384)?
            .map(|b| {
                Ok((
                    serde_json::from_slice(&b).map_err(|_| Code::Malformed)?,
                    sha(&b),
                ))
            })
            .transpose()
    }
    pub fn put(&self, key: &str, b: &[u8]) -> Result<String> {
        name(key)?;
        if b.len() > 4 * 1024 * 1024 {
            return Err(Code::CapacityExhausted);
        }
        self.stable()?;
        let temporary = format!("pending-{key}");
        name(&temporary)?;
        let fd = openat(
            &self.file,
            &temporary,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| Code::StorageFailure)?;
        let mut f = File::from(fd);
        f.write_all(b).map_err(|_| Code::StorageFailure)?;
        f.sync_all().map_err(|_| Code::StorageFailure)?;
        self.stable()?;
        renameat_with(
            &self.file,
            &temporary,
            &self.file,
            key,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Code::StorageFailure)?;
        self.file.sync_all().map_err(|_| Code::StorageFailure)?;
        self.stable()?;
        Ok(sha(b))
    }
    pub fn json<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<String> {
        let mut b = serde_json::to_vec(value).map_err(|_| Code::Malformed)?;
        b.push(b'\n');
        self.put(key, &b)
    }
}
pub fn read_absolute(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let parent = path.parent().ok_or(Code::Malformed)?;
    let key = path
        .file_name()
        .and_then(|x| x.to_str())
        .ok_or(Code::Malformed)?;
    Directory::open(parent)?
        .read(key, maximum)?
        .ok_or(Code::NotFound)
}
pub fn regular_digest(path: &Path, maximum: u64) -> Result<String> {
    // Executable identity is streamed; never copied into a report or loaded whole.
    let mut f = File::open(path).map_err(|_| Code::StorageFailure)?;
    let m = f.metadata().map_err(|_| Code::StorageFailure)?;
    if !m.is_file() || m.len() > maximum {
        return Err(Code::Malformed);
    }
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0; 65536];
    loop {
        let n = f.read(&mut buffer).map_err(|_| Code::StorageFailure)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > maximum {
            return Err(Code::CapacityExhausted);
        }
        h.update(&buffer[..n]);
    }
    if total != m.len() {
        return Err(Code::StorageFailure);
    }
    Ok(hex::encode(h.finalize()))
}
pub fn process_start_ticks() -> Result<u64> {
    let raw = fs::read_to_string("/proc/self/stat").map_err(|_| Code::Unavailable)?;
    raw.rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(19))
        .ok_or(Code::Malformed)?
        .parse()
        .map_err(|_| Code::Malformed)
}
