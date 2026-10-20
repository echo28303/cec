//! Closed S23 public signed-byte backend. Three exact GETs, one bound Host, no
//! owner operations, filesystem selector, request body, redirect or proxying.
//! Files are loaded once before listen; clients independently verify signatures
//! against their original contact/directory pins. Same-UID Tor is not user auth.
use crate::{Error, Result};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const TAG: &[u8] = b"PNDRS23P\x01";
const MAX_HEADER: usize = 4096;
const MAX_FILE: usize = 16384;
const PATHS: [&str; 4] = [
    "/pndr/receiving-bundle-sender",
    "/pndr/receiving-bundle-recipient",
    "/pndr/service-directory",
    "/pndr/authority-renewal",
];
pub struct Config {
    pub socket: PathBuf,
    pub files: [PathBuf; 3],
    pub onion: String,
    pub service_timeout: Duration,
    pub request_timeout: Duration,
    pub max_connections: u32,
}
impl Config {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = TAG.to_vec();
        for path in std::iter::once(&self.socket).chain(self.files.iter()) {
            blob(&mut out, path.to_str().ok_or(Error::Invalid)?.as_bytes())?;
        }
        blob(&mut out, self.onion.as_bytes())?;
        for duration in [self.service_timeout, self.request_timeout] {
            out.extend(
                u32::try_from(duration.as_millis())
                    .map_err(|_| Error::Invalid)?
                    .to_be_bytes(),
            );
        }
        out.extend(self.max_connections.to_be_bytes());
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > 8192 {
            return Err(Error::Invalid);
        }
        let mut r = Reader { raw, at: 0 };
        if r.take(TAG.len())? != TAG {
            return Err(Error::Invalid);
        }
        let socket = r.path()?;
        let files = [r.path()?, r.path()?, r.path()?];
        let onion = std::str::from_utf8(r.blob(62)?)
            .map_err(|_| Error::Invalid)?
            .to_owned();
        let service_timeout = Duration::from_millis(u64::from(r.u32()?));
        let request_timeout = Duration::from_millis(u64::from(r.u32()?));
        let max_connections = r.u32()?;
        let value = Self {
            socket,
            files,
            onion,
            service_timeout,
            request_timeout,
            max_connections,
        };
        if r.at != raw.len() || value.encode() != Ok(raw.to_vec()) {
            return Err(Error::Invalid);
        }
        Ok(value)
    }
    pub fn load(path: &Path) -> Result<Self> {
        Self::decode(&read_private(path, 8192)?)
    }
    fn validate(&self) -> Result<()> {
        if !crate::laboratory::is_s23_path(&self.socket)
            || self.socket.as_os_str().len() > 100
            || self
                .files
                .iter()
                .any(|p| !crate::laboratory::is_s23_path(p))
            || self.files.iter().any(|p| p == &self.socket)
            || self.service_timeout.is_zero()
            || self.service_timeout > Duration::from_secs(86400)
            || self.request_timeout.is_zero()
            || self.request_timeout > Duration::from_secs(120)
            || self.service_timeout.subsec_nanos() % 1_000_000 != 0
            || self.request_timeout.subsec_nanos() % 1_000_000 != 0
            || !(1..=100000).contains(&self.max_connections)
        {
            return Err(Error::Invalid);
        }
        crate::private_gateway::routes::validate_onion(&self.onion).map_err(|_| Error::Denied)
    }
}
fn read_private(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !crate::laboratory::is_s23_path(path) {
        return Err(Error::Denied);
    }
    crate::private_root(path.parent().ok_or(Error::Denied)?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let meta = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
        || meta.len() == 0
        || meta.len() > max as u64
    {
        return Err(Error::Denied);
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    if raw.len() as u64 != meta.len() {
        return Err(Error::Denied);
    }
    Ok(raw)
}
fn parse_header(raw: &[u8], host: &str) -> Result<usize> {
    if raw.len() > MAX_HEADER || !raw.ends_with(b"\r\n\r\n") {
        return Err(Error::Invalid);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Error::Invalid)?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let first = lines.next().ok_or(Error::Invalid)?;
    let path = first
        .strip_prefix("GET ")
        .and_then(|p| p.strip_suffix(" HTTP/1.1"))
        .ok_or(Error::Invalid)?;
    let selected = PATHS.iter().position(|p| *p == path).ok_or(Error::Denied)?;
    let mut names = std::collections::BTreeSet::new();
    let mut has_host = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Error::Invalid)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(Error::Invalid);
        }
        let name = name.to_ascii_lowercase();
        if !names.insert(name.clone()) {
            return Err(Error::Invalid);
        }
        let value = value.trim_matches(' ');
        match name.as_str() {
            "host" if value == host => has_host = true,
            "connection" if value.eq_ignore_ascii_case("close") => (),
            "accept" if value == "application/octet-stream" => (),
            "content-length" if value == "0" => (),
            _ => return Err(Error::Invalid),
        }
    }
    if !has_host {
        return Err(Error::Denied);
    }
    Ok(selected)
}
fn peer(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        ) == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && cred.uid == libc::geteuid()
    }
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Busy)
}
struct State {
    host: String,
    objects: Vec<Zeroizing<Vec<u8>>>,
    timeout: Duration,
}
fn request(mut stream: UnixStream, state: Arc<State>, service_deadline: Instant) -> Result<()> {
    if !peer(&stream) {
        return Err(Error::Denied);
    }
    let deadline = service_deadline.min(Instant::now() + state.timeout);
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= MAX_HEADER {
            return Err(Error::Invalid);
        }
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .map_err(|_| Error::StorageUnavailable)?;
        header.push(byte[0]);
    }
    let selected = parse_header(&header, &state.host)?;
    let body = state.objects.get(selected).ok_or(Error::Denied)?;
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\ncache-control: no-store\r\n\r\n",
        body.len()
    );
    for mut bytes in [response.as_bytes(), body.as_slice()] {
        while !bytes.is_empty() {
            stream
                .set_write_timeout(Some(remaining(deadline)?))
                .map_err(|_| Error::StorageUnavailable)?;
            match stream.write(bytes) {
                Ok(0) => return Err(Error::StorageUnavailable),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                Err(_) => return Err(Error::StorageUnavailable),
            }
        }
    }
    Ok(())
}
pub fn serve(config: Config, stop: &AtomicBool) -> Result<()> {
    config.validate()?;
    let mut objects = vec![
        read_private(&config.files[0], MAX_FILE)?,
        read_private(&config.files[1], MAX_FILE)?,
        read_private(&config.files[2], MAX_FILE)?,
    ];
    let floor = config.files[2]
        .parent()
        .ok_or(Error::Denied)?
        .join("authority-floor");
    if let Some(raw) =
        crate::authority_store::read_selected(&floor, crate::authority_renewal::MAX_BYTES)
            .map_err(|_| Error::Denied)?
    {
        let bundle = crate::authority_renewal::Bundle::decode(&raw).map_err(|_| Error::Denied)?;
        objects[2] = Zeroizing::new(bundle.directory);
        objects.push(Zeroizing::new(raw));
    }
    let state = Arc::new(State {
        host: format!("{}:86", config.onion),
        objects,
        timeout: config.request_timeout,
    });
    crate::private_root(config.socket.parent().ok_or(Error::Denied)?)?;
    if fs::symlink_metadata(&config.socket).is_ok() {
        return Err(Error::Denied);
    }
    let listener = UnixListener::bind(&config.socket).map_err(|_| Error::StorageUnavailable)?;
    let meta = fs::symlink_metadata(&config.socket).map_err(|_| Error::StorageUnavailable)?;
    let mut guard = Guard {
        path: config.socket.clone(),
        dev: meta.dev(),
        ino: meta.ino(),
        removed: false,
    };
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    let deadline = Instant::now()
        .checked_add(config.service_timeout)
        .ok_or(Error::Invalid)?;
    let mut workers: Vec<thread::JoinHandle<Result<()>>> = Vec::new();
    let mut accepted = 0;
    let mut failed = false;
    while !stop.load(Ordering::SeqCst)
        && Instant::now() < deadline
        && accepted < config.max_connections
    {
        let mut at = 0;
        while at < workers.len() {
            if workers[at].is_finished() {
                if workers.swap_remove(at).join().is_err() {
                    failed = true;
                }
            } else {
                at += 1;
            }
        }
        if failed {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                accepted += 1;
                if workers.len() == 2 {
                    continue;
                }
                let state = Arc::clone(&state);
                match thread::Builder::new().spawn(move || request(stream, state, deadline)) {
                    Ok(worker) => workers.push(worker),
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    drop(listener);
    for worker in workers {
        if worker.join().is_err() {
            failed = true;
        }
    }
    guard.cleanup()?;
    if failed {
        Err(Error::StorageUnavailable)
    } else {
        Ok(())
    }
}
struct Guard {
    path: PathBuf,
    dev: u64,
    ino: u64,
    removed: bool,
}
impl Guard {
    fn cleanup(&mut self) -> Result<()> {
        let meta = fs::symlink_metadata(&self.path).map_err(|_| Error::StorageUnavailable)?;
        if !meta.file_type().is_socket()
            || meta.dev() != self.dev
            || meta.ino() != self.ino
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Denied);
        }
        fs::remove_file(&self.path).map_err(|_| Error::StorageUnavailable)?;
        self.removed = true;
        Ok(())
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.cleanup();
        }
    }
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(bytes.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes(),
    );
    out.extend(bytes);
    Ok(())
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(len).ok_or(Error::Invalid)?;
        let raw = self.raw.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(raw)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Error::Invalid);
        }
        self.take(len)
    }
    fn path(&mut self) -> Result<PathBuf> {
        Ok(PathBuf::from(
            std::str::from_utf8(self.blob(1000)?).map_err(|_| Error::Invalid)?,
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_public_paths_host_and_no_request_bodies() {
        let host = "pinned.onion:86";
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\naccept: application/octet-stream\r\nconnection: close\r\n\r\n",
            PATHS[0]
        );
        assert_eq!(parse_header(request.as_bytes(), host), Ok(0));
        for bad in [
            request.replace(host, "other.onion:86"),
            request.replace("GET ", "CONNECT "),
            request.replace(PATHS[0], "/owner"),
            request.replace("connection: close", "content-length: 1"),
            request.replace("connection: close", "transfer-encoding: chunked"),
            request.replace("connection: close", &format!("Host: {host}")),
        ] {
            assert!(parse_header(bad.as_bytes(), host).is_err());
        }
    }
}
