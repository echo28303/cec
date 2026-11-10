//! Finite native-owned loopback transport. No secret-producing entrypoint is
//! exported to the ordinary renderer; only fixed packaged assets are served.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::{Deserializable, Kem as KemTrait, Serializable};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

type Kem = hpke::kem::DhP256HkdfSha256;
type Aead = hpke::aead::AesGcm128;
type Kdf = hpke::kdf::HkdfSha256;
const INFO: &[u8] = b"CEC/S04/passkey/return/v1";
const MAX_BODY: usize = 65_536;
const DRAIN: Duration = Duration::from_secs(2);
static CEREMONY: std::sync::Mutex<()> = std::sync::Mutex::new(());
const INDEX: &str = include_str!("../passkey-broker/dist/index.html");
const SCRIPT: &str = include_str!("../passkey-broker/dist/broker.js");
pub(super) fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
fn unb64(s: &str, max: usize) -> Result<Vec<u8>> {
    if s.len() > max.div_ceil(3) * 4 {
        return Err(Error::Protocol);
    }
    let b = URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Protocol)?;
    if b.len() > max || b64(&b) != s {
        return Err(Error::Protocol);
    }
    Ok(b)
}

/// Finite native-selected package route. Direct network exclusion and the
/// provider-only upstream allowlist belong to the owning namespace/proxy host.
pub(super) fn package_proxy_arguments(profile: &BrowserProfile) -> Result<Vec<String>> {
    let Some(endpoint) = profile.package_proxy else {
        return Ok(Vec::new());
    };
    let binding = profile.binding.as_ref().ok_or(Error::StaleContext)?;
    if *endpoint.ip() != std::net::Ipv4Addr::LOCALHOST
        || endpoint.port() == 0
        || binding.configuration == [0; 32]
        || !matches!(
            binding.purpose,
            CeremonyPurpose::PackageDerive | CeremonyPurpose::PackageOpen
        )
    {
        return Err(Error::StaleContext);
    }
    Ok(vec![
        format!("--proxy-server=http://{endpoint}"),
        "--proxy-bypass-list=localhost;127.0.0.1;[::1]".into(),
        "--disable-quic".into(),
    ])
}

pub(super) fn validate_profile(profile: &BrowserProfile) -> Result<()> {
    package_proxy_arguments(profile)?;
    if !profile.executable.is_absolute() || !profile.directory.is_absolute() {
        return Err(Error::Unavailable);
    }
    let exe = fs::symlink_metadata(&profile.executable).map_err(|_| Error::Unavailable)?;
    let dir = fs::symlink_metadata(&profile.directory).map_err(|_| Error::Unavailable)?;
    let uid = unsafe { libc::geteuid() };
    if !exe.is_file()
        || exe.permissions().mode() & 0o022 != 0
        || ![0, uid].contains(&exe.uid())
        || !dir.is_dir()
        || dir.uid() != uid
        || dir.permissions().mode() & 0o777 != 0o700
        || fs::canonicalize(&profile.executable).map_err(|_| Error::Unavailable)?
            != profile.executable
        || fs::canonicalize(&profile.directory).map_err(|_| Error::Unavailable)?
            != profile.directory
    {
        return Err(Error::Unavailable);
    }
    let mut f = fs::File::open(&profile.executable).map_err(|_| Error::Unavailable)?;
    let mut magic = [0; 4];
    f.read_exact(&mut magic).map_err(|_| Error::Unavailable)?;
    if magic != *b"\x7fELF" {
        return Err(Error::Unavailable);
    }
    // Refuse existing browser ownership rather than attach a new window to an
    // unrelated process. The profile remains retained after owned cleanup.
    if fs::symlink_metadata(profile.directory.join("SingletonLock")).is_ok() {
        return Err(Error::Unavailable);
    }
    let arg = format!(
        "--user-data-dir={}",
        profile.directory.to_str().ok_or(Error::Unavailable)?
    );
    for entry in fs::read_dir("/proc").map_err(|_| Error::Unavailable)? {
        let Ok(entry) = entry else { continue };
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        if let Ok(bytes) = fs::read(entry.path().join("cmdline")) {
            if bytes.split(|b| *b == 0).any(|a| a == arg.as_bytes()) {
                return Err(Error::Unavailable);
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct Request {
    phase: &'static str,
    attempt: String,
    vault: String,
    slot: String,
    operation: String,
    generation: u64,
    configuration: String,
    challenge: String,
    expires_unix_ms: u64,
    origin: String,
    rp_id: &'static str,
    purpose: &'static str,
    credential_id: String,
    prf_input: String,
    user_handle: String,
}
impl Request {
    fn aad(&self, credential: &str, assertion_hash: &str) -> Result<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!([
            "CEC/S04/passkey/return/v1",
            "assertion",
            self.attempt,
            self.vault,
            self.slot,
            self.operation,
            self.generation,
            self.configuration,
            self.challenge,
            self.expires_unix_ms,
            self.origin,
            "localhost",
            self.purpose,
            credential,
            self.prf_input,
            assertion_hash
        ]))
        .map_err(|_| Error::Protocol)
    }
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Completion {
    Registration {
        credential_id: String,
        client_data_json: String,
        attestation_object: String,
        user_handle: String,
        #[serde(deserialize_with = "deserialize_attachment")]
        attachment: Option<Attachment>,
        transports: Vec<Transport>,
        prf_enabled: bool,
        revoked: bool,
    },
    Assertion {
        credential_id: String,
        client_data_json: String,
        authenticator_data: String,
        signature: String,
        user_handle: String,
        enc: String,
        ciphertext: String,
    },
    Failure {
        code: FailureCode,
    },
}
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Attachment {
    Platform,
    CrossPlatform,
}
fn deserialize_attachment<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Attachment>, D::Error> {
    Option::<Attachment>::deserialize(deserializer)
}
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Transport {
    Internal,
    Usb,
    Nfc,
    Ble,
    Hybrid,
    SmartCard,
}
fn valid_transports(transports: &[Transport]) -> bool {
    transports.len() <= 6
        && !transports
            .iter()
            .enumerate()
            .any(|(i, v)| transports[..i].contains(v))
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum FailureCode {
    Unavailable,
    Unsupported,
    DeniedOrCancelled,
    Deadline,
    Malformed,
    Unknown,
}
impl FailureCode {
    fn error(self) -> Error {
        match self {
            Self::Unavailable => Error::Unavailable,
            Self::Unsupported => Error::Unsupported,
            Self::DeniedOrCancelled => Error::DeniedOrCancelled,
            Self::Deadline => Error::Deadline,
            Self::Malformed => Error::Protocol,
            Self::Unknown => Error::ProviderUnknown,
        }
    }
}

struct BoundServer {
    listeners: Vec<TcpListener>,
    origin: String,
    host: String,
}
impl BoundServer {
    fn bind() -> Result<Self> {
        Self::bind_port(0)
    }
    fn bind_port(port: u16) -> Result<Self> {
        let addresses: Vec<_> = ("localhost", 0)
            .to_socket_addrs()
            .map_err(|_| Error::Unavailable)?
            .collect();
        let owned_ip = |ip: std::net::IpAddr| {
            matches!(ip,std::net::IpAddr::V4(v) if v==std::net::Ipv4Addr::LOCALHOST)
                || matches!(ip,std::net::IpAddr::V6(v) if v==std::net::Ipv6Addr::LOCALHOST)
        };
        if addresses.is_empty() || addresses.iter().any(|a| !owned_ip(a.ip())) {
            return Err(Error::Unavailable);
        }
        // Chrome resolves localhost internally to both address families even
        // when the OS resolver returns only IPv4. Own both exact destinations
        // before the capability-bearing bootstrap can navigate, or fail closed.
        let first = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .map_err(|_| Error::Unavailable)?;
        let port = first.local_addr().map_err(|_| Error::Unavailable)?.port();
        let second = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port))
            .map_err(|_| Error::Unavailable)?;
        let listeners = vec![first, second];
        for listener in &listeners {
            listener.set_nonblocking(true).map_err(|_| Error::Io)?;
        }
        // Resolve the actual selected port again: no nonlocal address family may
        // become a browser-selected alternative to the owned listener.
        let final_addresses: Vec<_> = ("localhost", port)
            .to_socket_addrs()
            .map_err(|_| Error::Unavailable)?
            .collect();
        let original: std::collections::BTreeSet<_> = addresses.iter().map(|a| a.ip()).collect();
        let final_set: std::collections::BTreeSet<_> =
            final_addresses.iter().map(|a| a.ip()).collect();
        if original != final_set || final_addresses.iter().any(|a| !owned_ip(a.ip())) {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            listeners,
            origin: format!("http://localhost:{port}"),
            host: format!("localhost:{port}"),
        })
    }
    fn next(&self) -> Result<Option<TcpStream>> {
        for listener in &self.listeners {
            match listener.accept() {
                Ok((stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    return Ok(Some(stream));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Error::Io),
            }
        }
        Ok(None)
    }
}
struct Launch {
    child: Child,
    bootstrap: PathBuf,
    directory: PathBuf,
    profile_directory: PathBuf,
    singleton_target: std::ffi::OsString,
    stopped: bool,
}
fn local_hostname() -> Result<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    let mut host = [0u8; 256];
    if unsafe { libc::gethostname(host.as_mut_ptr().cast(), host.len()) } != 0 {
        return Err(Error::Io);
    }
    let n = host.iter().position(|b| *b == 0).ok_or(Error::Io)?;
    if n == 0 {
        return Err(Error::Io);
    }
    Ok(std::ffi::OsString::from_vec(host[..n].to_vec()))
}
fn singleton_target(hostname: &std::ffi::OsStr, pid: u32) -> std::ffi::OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let mut target = hostname.as_bytes().to_vec();
    target.push(b'-');
    target.extend_from_slice(pid.to_string().as_bytes());
    std::ffi::OsString::from_vec(target)
}
fn group_stopped(pgid: u32) -> Result<bool> {
    for entry in fs::read_dir("/proc").map_err(|_| Error::Io)? {
        let entry = entry.map_err(|_| Error::Io)?;
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(Error::Io),
        };
        let (_, fields) = stat.rsplit_once(") ").ok_or(Error::Io)?;
        let mut fields = fields.split_whitespace();
        let state = fields.next().ok_or(Error::Io)?;
        let _parent = fields.next().ok_or(Error::Io)?;
        let group = fields
            .next()
            .ok_or(Error::Io)?
            .parse::<u32>()
            .map_err(|_| Error::Io)?;
        if group == pgid && !matches!(state, "Z" | "X") {
            return Ok(false);
        }
    }
    Ok(true)
}
/// Called only after the owned process group is stopped while its leader PID
/// remains reserved by waitid(WNOWAIT). Never removes general stale locks.
fn remove_owned_singleton_lock(profile: &Path, expected: &std::ffi::OsStr) -> Result<bool> {
    let path = profile.join("SingletonLock");
    let before = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(Error::Io),
    };
    if !before.file_type().is_symlink()
        || before.uid() != unsafe { libc::geteuid() }
        || fs::read_link(&path).map_err(|_| Error::Io)?.as_os_str() != expected
    {
        return Ok(false);
    }
    let after = fs::symlink_metadata(&path).map_err(|_| Error::Io)?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.file_type().is_symlink()
        || after.uid() != before.uid()
        || fs::read_link(&path).map_err(|_| Error::Io)?.as_os_str() != expected
    {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|_| Error::Io)?;
    Ok(true)
}
impl Launch {
    fn exited(&self) -> Result<bool> {
        // Observe without reaping: retaining the owned process identity until
        // group cleanup prevents a recycled PID from becoming a kill target.
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                self.child.id(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result != 0 {
            return Err(Error::Io);
        }
        Ok(unsafe { info.assume_init().si_pid() != 0 })
    }
    fn bootstrap(origin: &str, capability: &str, receiver: &str) -> Result<BootstrapCleanup> {
        let base = Path::new("/dev/shm");
        let base_meta = fs::metadata(base).map_err(|_| Error::Unavailable)?;
        if !base_meta.is_dir() {
            return Err(Error::Unavailable);
        }
        let directory = base.join(format!("cec-passkey-{}", hex::encode(random::<16>())));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|_| Error::Io)?;
        let bootstrap = directory.join("bootstrap.html");
        let cleanup = BootstrapCleanup {
            directory: directory.clone(),
            bootstrap: bootstrap.clone(),
            armed: true,
        };
        let context=serde_json::to_vec(&serde_json::json!({"version":1,"capability":capability,"receiver_public_key":receiver,"origin":origin})).map_err(|_|Error::Io)?;
        let target = format!("{origin}/#{}", b64(&context));
        let script = format!(
            "location.replace({});",
            serde_json::to_string(&target).map_err(|_| Error::Io)?
        );
        let script_hash =
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(script.as_bytes()));
        let html = format!(
            "<!doctype html><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-{script_hash}'; base-uri 'none'; form-action 'none'\"><meta name=\"referrer\" content=\"no-referrer\"><script>{script}</script>"
        );
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&bootstrap)
            .map_err(|_| Error::Io)?;
        f.write_all(html.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|_| Error::Io)?;
        drop(f);
        Ok(cleanup)
    }
    fn command(profile: &BrowserProfile, bootstrap: &Path) -> Result<Command> {
        let mut command = Command::new(&profile.executable);
        // Do not carry native credentials, loader overrides or crash settings
        // into the browser. These are the ordinary local graphical-session
        // variables required by Chrome/provider UI, never factor material.
        browser_environment(&mut command);
        command.args(package_proxy_arguments(profile)?);
        command
            .arg(format!(
                "--user-data-dir={}",
                profile.directory.to_str().ok_or(Error::Unavailable)?
            ))
            .args([
                "--disable-extensions",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-breakpad",
                "--disable-crash-reporter",
            ])
            .arg(format!(
                "--app=file://{}",
                bootstrap.to_str().ok_or(Error::Unavailable)?
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        Ok(command)
    }
    fn start(
        profile: &BrowserProfile,
        origin: &str,
        capability: &str,
        receiver: &str,
    ) -> Result<Self> {
        validate_profile(profile)?;
        let mut cleanup = Self::bootstrap(origin, capability, receiver)?;
        let mut command = Self::command(profile, &cleanup.bootstrap)?;
        let hostname = local_hostname()?;
        let child = command.spawn().map_err(|_| Error::Unavailable)?;
        let singleton_target = singleton_target(&hostname, child.id());
        cleanup.armed = false;
        Ok(Self {
            child,
            bootstrap: cleanup.bootstrap.clone(),
            directory: cleanup.directory.clone(),
            profile_directory: profile.directory.clone(),
            singleton_target,
            stopped: false,
        })
    }
    fn acknowledge(&self) -> Result<()> {
        fs::remove_file(&self.bootstrap).map_err(|_| Error::Io)
    }
    fn verify_owned(&self, profile: &BrowserProfile) -> Result<()> {
        let proc = PathBuf::from(format!("/proc/{}", self.child.id()));
        if fs::read_link(proc.join("exe")).map_err(|_| Error::Unavailable)? != profile.executable {
            return Err(Error::Unavailable);
        }
        let cmd = fs::read(proc.join("cmdline")).map_err(|_| Error::Unavailable)?;
        let args: Vec<_> = cmd.split(|b| *b == 0).filter(|a| !a.is_empty()).collect();
        let profile_arg = format!(
            "--user-data-dir={}",
            profile.directory.to_str().ok_or(Error::Unavailable)?
        );
        if !args.iter().any(|a| *a == profile_arg.as_bytes())
            || !args.iter().any(|a| *a == b"--disable-extensions")
            || args.iter().any(|a| {
                a.starts_with(b"--remote-debugging")
                    || a.starts_with(b"--no-sandbox")
                    || a.starts_with(b"--disable-web-security")
                    || a.starts_with(b"--enable-automation")
            })
        {
            return Err(Error::Unavailable);
        }
        let expected_proxy = package_proxy_arguments(profile)?;
        let actual_proxy = args
            .iter()
            .copied()
            .filter(|arg| arg.starts_with(b"--proxy-") || *arg == b"--disable-quic")
            .collect::<Vec<_>>();
        if actual_proxy
            != expected_proxy
                .iter()
                .map(|a| a.as_bytes())
                .collect::<Vec<_>>()
        {
            return Err(Error::Unavailable);
        }
        let pg = unsafe { libc::getpgid(self.child.id() as i32) };
        if pg != self.child.id() as i32 {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn stop_owned(&mut self) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        let pg = self.child.id();
        unsafe {
            libc::kill(-(pg as i32), libc::SIGTERM);
        }
        let grace = Instant::now() + Duration::from_secs(2);
        let mut stopped = false;
        while Instant::now() < grace {
            if self.exited().unwrap_or(false) && group_stopped(pg).unwrap_or(false) {
                stopped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !stopped {
            unsafe {
                libc::kill(-(pg as i32), libc::SIGKILL);
            }
            let hard = Instant::now() + Duration::from_millis(500);
            while Instant::now() < hard {
                if self.exited().unwrap_or(false) && group_stopped(pg).unwrap_or(false) {
                    stopped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        if !stopped {
            if self.exited().unwrap_or(false) {
                let _ = self.child.wait();
                self.stopped = true;
            }
            return Err(Error::Io);
        }
        // The leader remains unreaped until its exact lock has been examined,
        // preventing a recycled PID from matching an unrelated future browser.
        let removed = remove_owned_singleton_lock(&self.profile_directory, &self.singleton_target);
        let reaped = self.child.wait().map_err(|_| Error::Io);
        self.stopped = true;
        removed?;
        reaped?;
        Ok(())
    }
}
fn browser_environment(command: &mut Command) {
    command.env_clear();
    for name in [
        "HOME",
        "USER",
        "LOGNAME",
        "PATH",
        "LANG",
        "LC_ALL",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}
use std::os::unix::fs::DirBuilderExt;
struct BootstrapCleanup {
    directory: PathBuf,
    bootstrap: PathBuf,
    armed: bool,
}
impl Drop for BootstrapCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.bootstrap);
            let _ = fs::remove_dir(&self.directory);
        }
    }
}
impl Drop for Launch {
    fn drop(&mut self) {
        // Only this freshly owned process group is signalled. Join/kill has a
        // finite budget; retained GPM profile state is never deleted.
        let _ = self.stop_owned();
        let _ = fs::remove_file(&self.bootstrap);
        let _ = fs::remove_dir(&self.directory);
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}
fn read_http(stream: &mut TcpStream) -> Result<HttpRequest> {
    stream
        .set_read_timeout(Some(Duration::from_millis(150)))
        .map_err(|_| Error::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_millis(150)))
        .map_err(|_| Error::Io)?;
    let until = Instant::now() + Duration::from_millis(200);
    let mut bytes = Vec::with_capacity(2048);
    let split;
    loop {
        if Instant::now() >= until || bytes.len() > 8192 {
            return Err(Error::Protocol);
        }
        if let Some(i) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
            split = i;
            break;
        }
        let mut chunk = [0; 1024];
        let n = stream.read(&mut chunk).map_err(|_| Error::Protocol)?;
        if n == 0 {
            return Err(Error::Protocol);
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    let text = std::str::from_utf8(&bytes[..split]).map_err(|_| Error::Protocol)?;
    let mut lines = text.split("\r\n");
    let line = lines.next().ok_or(Error::Protocol)?;
    let parts: Vec<_> = line.split(' ').collect();
    if parts.len() != 3
        || parts[2] != "HTTP/1.1"
        || !matches!(parts[0], "GET" | "POST")
        || parts[1].len() > 64
    {
        return Err(Error::Protocol);
    }
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        let (key, value) = line.split_once(':').ok_or(Error::Protocol)?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.contains(['\r', '\n', '\0'])
        {
            return Err(Error::Protocol);
        }
        if headers
            .insert(key.to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Err(Error::Protocol);
        }
    }
    if headers.contains_key("transfer-encoding") || headers.contains_key("expect") {
        return Err(Error::Protocol);
    }
    let n = match headers.get("content-length") {
        Some(n) => {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Protocol);
            }
            n.parse::<usize>().map_err(|_| Error::Protocol)?
        }
        None => 0,
    };
    if n > MAX_BODY
        || (method == "GET" && n != 0)
        || (method == "POST" && !headers.contains_key("content-length"))
    {
        return Err(Error::Protocol);
    }
    let mut body = bytes[split + 4..].to_vec();
    if body.len() > n {
        return Err(Error::Protocol);
    }
    while body.len() < n {
        if Instant::now() >= until {
            return Err(Error::Protocol);
        }
        let mut chunk = [0; 4096];
        let want = (n - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .map_err(|_| Error::Protocol)?;
        if n == 0 {
            return Err(Error::Protocol);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}
fn reply(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    origin: &str,
) -> Result<()> {
    let csp = format!(
        "default-src 'none'; script-src {origin}/broker.js; connect-src {origin}; style-src 'none'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
    );
    let head = format!(
        "HTTP/1.1 {status} CEC\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: {csp}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body))
        .map_err(|_| Error::Io)
}
fn authorized(request: &HttpRequest, server: &BoundServer, capability: &str) -> bool {
    let h = &request.headers;
    h.get("host").is_some_and(|v| v == &server.host)
        && h.get("origin").is_some_and(|v| v == &server.origin)
        && h.get("content-type")
            .is_some_and(|v| v == "application/json")
        && h.get("x-cec-capability").is_some_and(|v| {
            let mut mismatch = v.len() ^ capability.len();
            for (a, b) in v.as_bytes().iter().zip(capability.as_bytes()) {
                mismatch |= (a ^ b) as usize;
            }
            mismatch == 0
        })
        && !h.get("sec-fetch-site").is_some_and(|v| v != "same-origin")
}

struct Attempt {
    server: BoundServer,
    request: Request,
    challenge: [u8; 32],
    capability: Zeroizing<String>,
    receiver: <Kem as KemTrait>::PrivateKey,
    receiver_public: String,
}
impl Attempt {
    fn new(
        descriptor: &PasskeyDescriptor,
        control: &Control,
        profile: &BrowserProfile,
        registration: bool,
    ) -> Result<Self> {
        Self::new_with_input(
            &PasskeyAssertionIdentity::local(descriptor),
            control,
            profile,
            registration,
            &descriptor.prf_input(),
        )
    }
    fn new_with_input(
        descriptor: &PasskeyAssertionIdentity<'_>,
        control: &Control,
        profile: &BrowserProfile,
        registration: bool,
        prf_input: &[u8],
    ) -> Result<Self> {
        control.check()?;
        let server = BoundServer::bind()?;
        let challenge = random::<32>();
        let (receiver, public) = Kem::gen_keypair(&mut OsRng);
        let binding = profile.binding.as_ref().ok_or(Error::StaleContext)?;
        let remaining = control
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Deadline)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis();
        let expires = now
            .checked_add(remaining.as_millis())
            .ok_or(Error::StaleContext)?;
        if expires > 9_007_199_254_740_991 {
            return Err(Error::StaleContext);
        }
        let request = Request {
            phase: if registration {
                "registration"
            } else {
                "assertion"
            },
            attempt: b64(&random::<32>()),
            vault: b64(descriptor.namespace),
            slot: b64(descriptor.slot),
            operation: b64(&control.operation),
            generation: binding.generation,
            configuration: b64(&binding.configuration),
            challenge: b64(&challenge),
            expires_unix_ms: expires as u64,
            origin: server.origin.clone(),
            rp_id: RP,
            purpose: binding.purpose.as_str(),
            credential_id: if registration {
                String::new()
            } else {
                b64(descriptor.credential)
            },
            prf_input: if registration {
                String::new()
            } else {
                b64(prf_input)
            },
            user_handle: b64(descriptor.user),
        };
        Ok(Self {
            server,
            request,
            challenge,
            capability: Zeroizing::new(b64(&random::<32>())),
            receiver,
            receiver_public: b64(&public.to_bytes()),
        })
    }
    fn run<T>(
        &self,
        control: &Control,
        profile: &BrowserProfile,
        registration: bool,
        validate: impl Fn(Completion) -> Result<T>,
    ) -> Result<T> {
        let launch = Launch::start(
            profile,
            &self.server.origin,
            &self.capability,
            &self.receiver_public,
        )?;
        self.run_owned(control, profile, registration, validate, launch)
    }
    fn run_owned<T>(
        &self,
        control: &Control,
        profile: &BrowserProfile,
        registration: bool,
        validate: impl Fn(Completion) -> Result<T>,
        launch: Launch,
    ) -> Result<T> {
        let mut acknowledged = false;
        let mut cancelled_post = false;
        let mut drain_until = None;
        loop {
            if launch.exited()? {
                if !registration {
                    return Err(Error::Unavailable);
                }
                control.cancelled.store(true, Ordering::Release);
            }
            let revoked = control.check().err();
            if let Some(error) = revoked {
                if !registration {
                    return Err(error);
                }
                let until = drain_until.get_or_insert_with(|| Instant::now() + DRAIN);
                if Instant::now() >= *until {
                    return Err(error.enrollment_uncertain(EnrollmentStage::ReceiptDrain));
                }
            }
            let Some(mut stream) = self.server.next()? else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            let parsed = read_http(&mut stream);
            let Ok(request) = parsed else {
                let _ = reply(
                    &mut stream,
                    400,
                    "application/json",
                    b"{}",
                    &self.server.origin,
                );
                continue;
            };
            if request.headers.get("host") != Some(&self.server.host) {
                let _ = reply(
                    &mut stream,
                    403,
                    "application/json",
                    b"{}",
                    &self.server.origin,
                );
                continue;
            }
            if request.method == "GET" {
                let allowed_context = request
                    .headers
                    .get("sec-fetch-dest")
                    .is_none_or(|v| matches!(v.as_str(), "document" | "script"));
                if !allowed_context || control.check().is_err() {
                    let _ = reply(
                        &mut stream,
                        403,
                        "application/json",
                        b"{}",
                        &self.server.origin,
                    );
                    continue;
                }
                match request.path.as_str() {
                    "/" => {
                        let _ = reply(
                            &mut stream,
                            200,
                            "text/html; charset=utf-8",
                            INDEX.as_bytes(),
                            &self.server.origin,
                        );
                    }
                    "/broker.js" => {
                        let _ = reply(
                            &mut stream,
                            200,
                            "text/javascript; charset=utf-8",
                            SCRIPT.as_bytes(),
                            &self.server.origin,
                        );
                    }
                    _ => {
                        let _ = reply(
                            &mut stream,
                            404,
                            "application/json",
                            b"{}",
                            &self.server.origin,
                        );
                    }
                }
                continue;
            }
            if !authorized(&request, &self.server, &self.capability) {
                let _ = reply(
                    &mut stream,
                    403,
                    "application/json",
                    b"{}",
                    &self.server.origin,
                );
                continue;
            }
            match request.path.as_str() {
                "/bootstrap"
                    if !acknowledged && control.check().is_ok() && request.body == b"{}" =>
                {
                    launch.verify_owned(profile)?;
                    launch.acknowledge()?;
                    acknowledged = true;
                    let body = serde_json::to_vec(&self.request).map_err(|_| Error::Protocol)?;
                    let _ = reply(
                        &mut stream,
                        200,
                        "application/json",
                        &body,
                        &self.server.origin,
                    );
                }
                "/cancel" if acknowledged && !cancelled_post && request.body == b"{}" => {
                    control.cancelled.store(true, Ordering::Release);
                    cancelled_post = true;
                    if registration {
                        drain_until = Some(Instant::now() + DRAIN);
                    }
                    let _ = reply(
                        &mut stream,
                        200,
                        "application/json",
                        b"{}",
                        &self.server.origin,
                    );
                    if !registration {
                        return Err(Error::Cancelled);
                    }
                }
                "/complete" if acknowledged => {
                    // Recheck immediately before and after secret verification;
                    // registration alone may drain after original revocation.
                    let completion: Completion = match serde_json::from_slice(&request.body) {
                        Ok(c) => c,
                        Err(_) => {
                            let _ = reply(
                                &mut stream,
                                400,
                                "application/json",
                                b"{}",
                                &self.server.origin,
                            );
                            continue;
                        }
                    };
                    if registration != matches!(completion, Completion::Registration { .. })
                        && !matches!(completion, Completion::Failure { .. })
                    {
                        let _ = reply(
                            &mut stream,
                            409,
                            "application/json",
                            b"{}",
                            &self.server.origin,
                        );
                        continue;
                    }
                    if !registration {
                        control.check()?;
                    }
                    let result = validate(completion);
                    if result.is_ok() {
                        if !registration {
                            control.check()?;
                        }
                        // Exactly one validated completion consumes this attempt.
                        // Listener/capability/receiver die on return; duplicate and
                        // late submissions cannot reach another operation.
                        let _ = reply(
                            &mut stream,
                            200,
                            "application/json",
                            b"{}",
                            &self.server.origin,
                        );
                        return result;
                    }
                    let _ = reply(
                        &mut stream,
                        422,
                        "application/json",
                        b"{}",
                        &self.server.origin,
                    );
                    return result;
                }
                _ => {
                    let _ = reply(
                        &mut stream,
                        409,
                        "application/json",
                        b"{}",
                        &self.server.origin,
                    );
                }
            }
        }
    }
}

fn ceremony_lock(control: &Control) -> Result<std::sync::MutexGuard<'static, ()>> {
    loop {
        control.check()?;
        match CEREMONY.try_lock() {
            Ok(g) => return Ok(g),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(_) => return Err(Error::Unavailable),
        }
    }
}
pub(super) fn register(
    vault: [u8; 32],
    slot: [u8; 16],
    control: &Control,
    profile: &BrowserProfile,
) -> Result<RegistrationReceipt> {
    let _serial = ceremony_lock(control)?;
    let descriptor = PasskeyDescriptor {
        vault,
        slot,
        seed: random(),
        kdf_salt: random(),
        user: random(),
        credential: Vec::new(),
        public_key: [0; 65],
        backup_eligible: false,
        prf_enabled: false,
    };
    let attempt = Attempt::new(&descriptor, control, profile, true)?;
    // No effect has occurred before run; after launch any failure without a valid
    // receipt preserves uncertainty regardless of a browser exception name.
    let launch = Launch::start(
        profile,
        &attempt.server.origin,
        &attempt.capability,
        &attempt.receiver_public,
    )
    .map_err(|error| error.enrollment_uncertain(EnrollmentStage::BrokerLaunch))?;
    let stage = std::cell::Cell::new(EnrollmentStage::BrokerTransport);
    let result = attempt.run_owned(control, profile, true, |completion| {
        if let Completion::Registration {
            credential_id,
            client_data_json,
            attestation_object,
            user_handle,
            attachment,
            transports,
            prf_enabled,
            revoked,
        } = completion
        {
            stage.set(EnrollmentStage::ReceiptValidation);
            if revoked {
                control.cancelled.store(true, Ordering::Release);
            }
            if unb64(&user_handle, 32)? != descriptor.user
                || !valid_transports(&transports)
            {
                return Err(Error::Protocol);
            }
            let (mut receipt,_aaguid) = webauthn::registration(
                &unb64(&credential_id, MAX_CREDENTIAL_ID)?,
                &unb64(&client_data_json, 4096)?,
                &unb64(&attestation_object, 16384)?,
                &attempt.challenge,
                &attempt.server.origin,
                descriptor.clone(),
            )?;
            // Qualification emits only closed public scalar observations. This
            // is never a provider identity or device-attestation assertion, and
            // remains outside descriptor/KDF/configuration identity and normal
            // production diagnostics. No credential/user identifiers or raw
            // provider response bytes are logged.
            #[cfg(test)]
            eprintln!("S04 registration observation attachment={attachment:?} transports={transports:?} aaguid={}",hex::encode(_aaguid));
            #[cfg(not(test))]
            let _=attachment;
            receipt.prf_enabled = prf_enabled;
            Ok(RegistrationReceipt {
                descriptor: receipt,
                revoked: control.check().err(),
            })
        } else if let Completion::Failure { code } = completion {
            stage.set(EnrollmentStage::ProviderCompletion);
            Err(code.error())
        } else {
            Err(Error::Protocol)
        }
    },launch);
    result.map_err(|error| error.enrollment_uncertain(stage.get()))
}
pub(super) fn authenticate(
    descriptor: PasskeyDescriptor,
    control: &Control,
    profile: &BrowserProfile,
) -> Result<PasskeyMaterial> {
    authenticate_with(
        &PasskeyAssertionIdentity::local(&descriptor),
        control,
        profile,
        &descriptor.prf_input(),
        |secret, observation| control.material(descriptor.clone(), secret, observation),
    )
}
/// Same owned broker, raw client-data/signature checks and encrypted PRF return;
/// only the explicit PRF input and final purpose-specific material constructor vary.
pub(super) fn authenticate_with<T>(
    descriptor: &PasskeyAssertionIdentity<'_>,
    control: &Control,
    profile: &BrowserProfile,
    prf_input: &[u8],
    material: impl Fn(&[u8], AssertionObservation) -> Result<T>,
) -> Result<T> {
    let _serial = ceremony_lock(control)?;
    let attempt = Attempt::new_with_input(descriptor, control, profile, false, prf_input)?;
    attempt.run(control, profile, false, |completion| {
        if let Completion::Assertion {
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
            enc,
            ciphertext,
        } = completion
        {
            control.check()?;
            let credential = unb64(&credential_id, MAX_CREDENTIAL_ID)?;
            let client = unb64(&client_data_json, 4096)?;
            let auth = unb64(&authenticator_data, 16384)?;
            let signature = unb64(&signature, 80)?;
            let user = unb64(&user_handle, 32)?;
            let observation = webauthn::assertion_for_identity(
                descriptor,
                &credential,
                &user,
                &client,
                &auth,
                &signature,
                &attempt.challenge,
                &attempt.server.origin,
                profile.prior,
            )?;
            let mut hash = Sha256::new();
            for field in [&client, &auth, &signature, &user] {
                hash.update((field.len() as u32).to_be_bytes());
                hash.update(field);
            }
            let aad = attempt
                .request
                .aad(&b64(&credential), &b64(&hash.finalize()))?;
            let encapsulation = unb64(&enc, 65)?;
            let ciphertext = unb64(&ciphertext, 48)?;
            if encapsulation.len() != 65 || ciphertext.len() != 48 {
                return Err(Error::MalformedSecret);
            }
            let encapsulation = <Kem as KemTrait>::EncappedKey::from_bytes(&encapsulation)
                .map_err(|_| Error::MalformedSecret)?;
            let secret = Zeroizing::new(
                hpke::single_shot_open::<Aead, Kdf, Kem>(
                    &hpke::OpModeR::Base,
                    &attempt.receiver,
                    &encapsulation,
                    INFO,
                    &ciphertext,
                    &aad,
                )
                .map_err(|_| Error::MalformedSecret)?,
            );
            material(&secret, observation)
        } else if let Completion::Failure { code } = completion {
            Err(code.error())
        } else {
            Err(Error::Protocol)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_proxy_is_explicit_loopback_and_cannot_reach_local_ceremonies() {
        let profile = BrowserProfile {
            executable: PathBuf::from("/usr/bin/google-chrome"),
            directory: PathBuf::from("/private/cec-profile"),
            binding: None,
            prior: None,
            package_proxy: None,
        };
        let endpoint = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 32123);
        assert!(profile.clone().with_package_proxy(endpoint).is_err());
        assert!(
            profile
                .clone()
                .with_context(1, [1; 32], CeremonyPurpose::Open)
                .with_package_proxy(endpoint)
                .is_err()
        );
        for purpose in [CeremonyPurpose::PackageDerive, CeremonyPurpose::PackageOpen] {
            let package = profile
                .clone()
                .with_context(1, [1; 32], purpose)
                .with_package_proxy(endpoint)
                .unwrap();
            let command = Launch::command(&package, Path::new("/private/bootstrap.html")).unwrap();
            let args = command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect::<Vec<_>>();
            assert!(args.contains(&"--proxy-server=http://127.0.0.1:32123"));
            assert!(args.contains(&"--proxy-bypass-list=localhost;127.0.0.1;[::1]"));
            assert!(args.contains(&"--disable-quic"));
            assert!(
                !args
                    .iter()
                    .any(|arg| arg.contains("direct://") || arg.contains("pac-url"))
            );
            assert!(
                Launch::command(
                    &package.with_context(1, [1; 32], CeremonyPurpose::Open),
                    Path::new("/private/bootstrap.html")
                )
                .is_err()
            );
        }
        let package = profile.with_context(1, [1; 32], CeremonyPurpose::PackageOpen);
        assert!(
            package
                .clone()
                .with_package_proxy(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::UNSPECIFIED,
                    32123
                ))
                .is_err()
        );
        assert!(
            package
                .with_package_proxy(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::LOCALHOST,
                    0
                ))
                .is_err()
        );
    }
    #[test]
    fn singleton_cleanup_removes_only_exact_owned_symlink_and_preserves_profile() {
        use std::os::unix::fs::symlink;
        let directory = Path::new("/dev/shm").join(format!(
            "cec-passkey-lock-test-{}",
            hex::encode(random::<16>())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let lock = directory.join("SingletonLock");
        let sentinel = directory.join("retained-profile-data");
        fs::write(&sentinel, b"retained credential/profile sentinel").unwrap();
        let host = local_hostname().unwrap();
        let owned = singleton_target(&host, 424242);
        for foreign in [
            singleton_target(&host, 424243),
            singleton_target(std::ffi::OsStr::new("foreign-host"), 424242),
        ] {
            symlink(&foreign, &lock).unwrap();
            assert!(!remove_owned_singleton_lock(&directory, &owned).unwrap());
            assert_eq!(
                fs::read_link(&lock).unwrap().as_os_str(),
                foreign.as_os_str()
            );
            fs::remove_file(&lock).unwrap();
        }
        fs::write(&lock, b"not a symlink").unwrap();
        assert!(!remove_owned_singleton_lock(&directory, &owned).unwrap());
        assert_eq!(fs::read(&lock).unwrap(), b"not a symlink");
        fs::remove_file(&lock).unwrap();
        symlink(&owned, &lock).unwrap();
        assert!(remove_owned_singleton_lock(&directory, &owned).unwrap());
        assert!(fs::symlink_metadata(&lock).is_err());
        assert!(!remove_owned_singleton_lock(&directory, &owned).unwrap());
        assert_eq!(
            fs::read(&sentinel).unwrap(),
            b"retained credential/profile sentinel"
        );
        fs::remove_file(sentinel).unwrap();
        fs::remove_dir(directory).unwrap();
    }
    #[test]
    #[ignore = "requires explicit official Chrome cleanup-only launch; creates a new empty profile, no account or WebAuthn operation"]
    fn real_chrome_owned_cleanup_releases_only_its_lock_for_second_launch() {
        // Intentionally no account readiness, credential ceremony, or WebAuthn
        // dispatch. Retain the fresh profile for root's private inspection.
        let executable = fs::canonicalize(
            std::env::var_os("CEC_S04_CHROME").expect("exact official Chrome path required"),
        )
        .unwrap();
        let base = PathBuf::from(
            std::env::var_os("CEC_S04_CLEANUP_TEST_ROOT")
                .expect("new private cleanup-only root required"),
        );
        assert!(base.is_absolute());
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .expect("root must not already exist");
        let profile_dir = base.join("empty-profile");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&profile_dir)
            .unwrap();
        let profile = BrowserProfile::new(&executable, &profile_dir).unwrap();
        let sentinel = profile_dir.join("cec-cleanup-retained-sentinel");
        fs::write(&sentinel, b"retain this profile").unwrap();
        for _ in 0..2 {
            let server = BoundServer::bind().unwrap();
            let mut launch = Launch::start(
                &profile,
                &server.origin,
                &b64(&random::<32>()),
                &b64(&Kem::gen_keypair(&mut OsRng).1.to_bytes()),
            )
            .unwrap();
            let until = Instant::now() + Duration::from_secs(20);
            let mut observed = false;
            while Instant::now() < until {
                assert!(
                    !launch.exited().unwrap(),
                    "owned Chrome exited before neutral page"
                );
                if let Some(mut stream) = server.next().unwrap() {
                    // Chrome may close a speculative preconnection without
                    // sending HTTP. Mirror the production finite server loop;
                    // only a parsed exact-host neutral-page GET can succeed.
                    let request = match read_http(&mut stream) {
                        Ok(request) => request,
                        Err(_) => {
                            let _ = reply(&mut stream, 400, "text/plain", b"", &server.origin);
                            continue;
                        }
                    };
                    if request.headers.get("host") != Some(&server.host) {
                        let _ = reply(&mut stream, 403, "text/plain", b"", &server.origin);
                        continue;
                    }
                    if request.method == "GET" && request.path == "/" {
                        launch.verify_owned(&profile).unwrap();
                        assert_eq!(
                            fs::read_link(profile_dir.join("SingletonLock"))
                                .unwrap()
                                .as_os_str(),
                            launch.singleton_target.as_os_str()
                        );
                        launch.acknowledge().unwrap();
                        reply(&mut stream,200,"text/html; charset=utf-8",b"<!doctype html><p>CEC browser cleanup check. No credentials requested.</p>",&server.origin).unwrap();
                        observed = true;
                        break;
                    }
                    let _ = reply(&mut stream, 404, "text/plain", b"", &server.origin);
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            assert!(observed, "owned Chrome did not reach neutral local page");
            let pid = launch.child.id();
            let bootstrap = launch.directory.clone();
            launch.stop_owned().unwrap();
            assert!(group_stopped(pid).unwrap());
            assert!(fs::symlink_metadata(profile_dir.join("SingletonLock")).is_err());
            assert_eq!(fs::read(&sentinel).unwrap(), b"retain this profile");
            drop(launch);
            assert!(!bootstrap.exists());
            validate_profile(&profile).unwrap();
        }
        eprintln!(
            "S04 cleanup-only Chrome PASS: two owned neutral-page launches; own lock retired; empty profile retained; no account or WebAuthn operation"
        );
    }
    #[test]
    fn typed_provider_failures_preserve_observation_without_inventing_cause() {
        for (code, cause) in [
            ("denied_or_cancelled", EnrollmentCause::DeniedOrCancelled),
            ("deadline", EnrollmentCause::Deadline),
            ("malformed", EnrollmentCause::Protocol),
            ("unavailable", EnrollmentCause::Unavailable),
            ("unsupported", EnrollmentCause::Unsupported),
            ("unknown", EnrollmentCause::Unknown),
        ] {
            let completion: Completion =
                serde_json::from_str(&format!("{{\"kind\":\"failure\",\"code\":\"{code}\"}}"))
                    .unwrap();
            let Completion::Failure { code } = completion else {
                panic!("failure fixture");
            };
            let diagnostic = code
                .error()
                .enrollment_uncertain(EnrollmentStage::ProviderCompletion);
            assert_eq!(
                diagnostic,
                Error::EnrollmentUncertainDetails {
                    stage: EnrollmentStage::ProviderCompletion,
                    cause
                }
            );
            assert!(!diagnostic.creation_definitely_not_occurred());
        }
        assert_eq!(FailureCode::Unknown.error(), Error::ProviderUnknown);
        assert_eq!(
            Error::Cancelled.enrollment_uncertain(EnrollmentStage::ReceiptDrain),
            Error::EnrollmentUncertainDetails {
                stage: EnrollmentStage::ReceiptDrain,
                cause: EnrollmentCause::Cancelled
            }
        );
        assert_eq!(
            Error::Deadline.enrollment_uncertain(EnrollmentStage::ReceiptDrain),
            Error::EnrollmentUncertainDetails {
                stage: EnrollmentStage::ReceiptDrain,
                cause: EnrollmentCause::Deadline
            }
        );
    }
    #[test]
    fn owns_both_chrome_localhost_families_on_one_port_or_refuses() {
        let server = BoundServer::bind().unwrap();
        assert_eq!(server.listeners.len(), 2);
        let v4 = server.listeners[0].local_addr().unwrap();
        let v6 = server.listeners[1].local_addr().unwrap();
        assert_eq!(v4.ip(), std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert_eq!(v6.ip(), std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        assert_eq!(v4.port(), v6.port());
        let _v4_client = TcpStream::connect(v4).unwrap();
        let _v6_client = TcpStream::connect(v6).unwrap();
        let first = server.next().unwrap().unwrap();
        let second = server.next().unwrap().unwrap();
        assert!(first.local_addr().unwrap().is_ipv4());
        assert!(second.local_addr().unwrap().is_ipv6());
        // A foreign listener on Chrome's IPv6 alternative prevents launch even
        // on hosts whose system localhost lookup exposes only IPv4.
        let mut reservation = BoundServer::bind().unwrap().listeners;
        let occupied = reservation.pop().unwrap();
        let port = occupied.local_addr().unwrap().port();
        drop(reservation);
        assert!(BoundServer::bind_port(port).is_err());
        // The failed all-or-nothing bind must release its first IPv4 socket.
        let released = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        drop(released);
    }
    fn exchange(origin: &str, capability: &str, path: &str, body: &[u8]) -> Vec<u8> {
        let address = origin.strip_prefix("http://").unwrap();
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {address}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nX-CEC-Capability: {capability}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        socket.write_all(header.as_bytes()).unwrap();
        socket.write_all(body).unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).unwrap();
        response
    }
    #[test]
    fn native_cancel_drains_only_known_public_receipt_and_retires_listener() {
        // The owned child below only sleeps. This exercises the actual native
        // HTTP/launch-ownership/drain state machine without a credential effect
        // or any claim that a fake provider establishes passkey usability.
        let control = Control {
            operation: [1; 32],
            deadline: Instant::now() + Duration::from_secs(15),
            cancelled: Arc::new(AtomicBool::new(false)),
            binding: Some(Binding {
                generation: 1,
                configuration: [2; 32],
                purpose: CeremonyPurpose::Register,
            }),
        };
        let executable = fs::canonicalize("/usr/bin/python3").unwrap();
        let profile = BrowserProfile {
            executable: executable.clone(),
            directory: PathBuf::from("/private/cec-drain-test"),
            binding: control.binding.clone(),
            prior: None,
            package_proxy: None,
        };
        let d = PasskeyDescriptor::test_fixture([3; 32], [4; 16], 5);
        let attempt = Attempt::new(&d, &control, &profile, true).unwrap();
        let bootstrap = Launch::bootstrap(
            &attempt.server.origin,
            &attempt.capability,
            &attempt.receiver_public,
        )
        .unwrap();
        let mut command = Command::new(&executable);
        command
            .args([
                "-c",
                "import time;time.sleep(30)",
                "--user-data-dir=/private/cec-drain-test",
                "--disable-extensions",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let child = command.spawn().unwrap();
        let mut bootstrap = bootstrap;
        bootstrap.armed = false;
        let launch = Launch {
            singleton_target: singleton_target(&local_hostname().unwrap(), child.id()),
            child,
            bootstrap: bootstrap.bootstrap.clone(),
            directory: bootstrap.directory.clone(),
            profile_directory: profile.directory.clone(),
            stopped: false,
        };
        let bootstrap_path = launch.bootstrap.clone();
        let directory = launch.directory.clone();
        let origin = attempt.server.origin.clone();
        let cap = attempt.capability.to_string();
        let flag = control.cancelled.clone();
        let worker = std::thread::spawn(move || {
            attempt.run_owned(
                &control,
                &profile,
                true,
                |completion| match completion {
                    Completion::Registration { .. } => Ok(control.check().err()),
                    _ => Err(Error::Protocol),
                },
                launch,
            )
        });
        assert!(exchange(&origin, &cap, "/bootstrap", b"{}").starts_with(b"HTTP/1.1 200"));
        assert!(!bootstrap_path.exists());
        assert!(exchange(&origin, &cap, "/cancel", b"{}").starts_with(b"HTTP/1.1 200"));
        assert!(flag.load(Ordering::Acquire));
        let secret=br#"{"kind":"assertion","credential_id":"AQ","client_data_json":"AQ","authenticator_data":"AQ","signature":"AQ","user_handle":"AQ","enc":"AQ","ciphertext":"AQ"}"#;
        assert!(exchange(&origin, &cap, "/complete", secret).starts_with(b"HTTP/1.1 409"));
        let receipt=br#"{"kind":"registration","credential_id":"AQ","client_data_json":"AQ","attestation_object":"AQ","user_handle":"AQ","attachment":null,"transports":[],"prf_enabled":false,"revoked":true}"#;
        assert!(exchange(&origin, &cap, "/complete", receipt).starts_with(b"HTTP/1.1 200"));
        assert_eq!(worker.join().unwrap().unwrap(), Some(Error::Cancelled));
        assert!(!directory.exists());
        assert!(TcpStream::connect(origin.strip_prefix("http://").unwrap()).is_err());
    }
    #[test]
    fn private_bootstrap_only_nonsecret_locator_in_argv_and_no_native_env_secrets() {
        let capability = b64(&[7; 32]);
        let receiver = b64(&[4; 65]);
        let bootstrap =
            Launch::bootstrap("http://localhost:43210", &capability, &receiver).unwrap();
        assert_eq!(
            fs::metadata(&bootstrap.directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&bootstrap.bootstrap)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&bootstrap.bootstrap).unwrap().uid(), unsafe {
            libc::geteuid()
        });
        let profile = BrowserProfile {
            executable: PathBuf::from("/usr/bin/google-chrome"),
            directory: PathBuf::from("/private/cec-profile"),
            binding: None,
            prior: None,
            package_proxy: None,
        };
        let command = Launch::command(&profile, &bootstrap.bootstrap).unwrap();
        let argv = command
            .get_args()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!argv.contains(&capability));
        assert!(!argv.contains(&receiver));
        assert!(!argv.contains("remote-debugging"));
        assert!(!argv.contains("no-sandbox"));
        assert!(argv.contains("--disable-extensions"));
        let mut probe = Command::new("/usr/bin/env");
        probe.env("CEC_NATIVE_SECRET_SENTINEL", "must-not-reach-browser");
        browser_environment(&mut probe);
        let output = probe.output().unwrap();
        assert!(output.status.success());
        assert!(
            !output
                .stdout
                .windows(b"CEC_NATIVE_SECRET_SENTINEL".len())
                .any(|w| w == b"CEC_NATIVE_SECRET_SENTINEL")
        );
        let path = bootstrap.bootstrap.clone();
        let dir = bootstrap.directory.clone();
        drop(bootstrap);
        assert!(!path.exists());
        assert!(!dir.exists());
    }
    fn parse_wire(bytes: &[u8]) -> Result<HttpRequest> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.write_all(bytes).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        read_http(&mut stream)
    }
    #[test]
    fn http_bounds_refuse_large_body_duplicate_headers_and_transfer_encoding() {
        assert!(
            parse_wire(
                b"POST /complete HTTP/1.1\r\nHost: localhost:1\r\nContent-Length: 2\r\n\r\n{}"
            )
            .is_ok()
        );
        assert!(
            parse_wire(
                b"POST /complete HTTP/1.1\r\nHost: localhost:1\r\nContent-Length: 65537\r\n\r\n"
            )
            .is_err()
        );
        assert!(parse_wire(b"POST /complete HTTP/1.1\r\nHost: localhost:1\r\nhost: localhost:1\r\nContent-Length: 2\r\n\r\n{}").is_err());
        assert!(parse_wire(b"POST /complete HTTP/1.1\r\nHost: localhost:1\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}").is_err());
        assert!(
            parse_wire(
                b"POST /complete HTTP/1.1\r\nHost: localhost:1\r\nContent-Length: 2\r\n\r\n{}extra"
            )
            .is_err()
        );
    }
    #[test]
    fn rfc9180_p256_hkdf_sha256_aes128gcm_native_known_answers() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../passkey-broker/test/rfc9180-p256-base.json"
        ))
        .unwrap();
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(
            &hex::decode(v["skRm"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(
            &hex::decode(v["enc"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let info = hex::decode(v["info"].as_str().unwrap()).unwrap();
        let mut context =
            hpke::setup_receiver::<Aead, Kdf, Kem>(&hpke::OpModeR::Base, &sk, &enc, &info).unwrap();
        for e in v["encryptions"].as_array().unwrap() {
            let ct = hex::decode(e["ct"].as_str().unwrap()).unwrap();
            let aad = hex::decode(e["aad"].as_str().unwrap()).unwrap();
            assert_eq!(
                context.open(&ct, &aad).unwrap(),
                hex::decode(e["pt"].as_str().unwrap()).unwrap()
            );
        }
        let e = &v["encryptions"][0];
        let ct = hex::decode(e["ct"].as_str().unwrap()).unwrap();
        assert!(
            hpke::single_shot_open::<Aead, Kdf, Kem>(
                &hpke::OpModeR::Base,
                &sk,
                &enc,
                &info,
                &ct,
                b"wrong AAD"
            )
            .is_err()
        );
    }
    fn string(v: &serde_json::Value, key: &str) -> String {
        v[key].as_str().unwrap().to_owned()
    }
    #[test]
    fn browser_rust_hpke_return_exact_canonical_aad_and_wrong_context_refusal() {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../passkey-broker/test/interop.json")).unwrap();
        let r = &f["request"];
        let request = Request {
            phase: "assertion",
            attempt: string(r, "attempt"),
            vault: string(r, "vault"),
            slot: string(r, "slot"),
            operation: string(r, "operation"),
            generation: r["generation"].as_u64().unwrap(),
            configuration: string(r, "configuration"),
            challenge: string(r, "challenge"),
            expires_unix_ms: r["expires_unix_ms"].as_u64().unwrap(),
            origin: string(r, "origin"),
            rp_id: "localhost",
            purpose: "readback",
            credential_id: string(r, "credential_id"),
            prf_input: string(r, "prf_input"),
            user_handle: string(r, "user_handle"),
        };
        let a = &f["assertion"];
        let mut hash = Sha256::new();
        for name in [
            "client_data_json",
            "authenticator_data",
            "signature",
            "user_handle",
        ] {
            let b = unb64(a[name].as_str().unwrap(), 16384).unwrap();
            hash.update((b.len() as u32).to_be_bytes());
            hash.update(b);
        }
        let assertion_hash = b64(&hash.finalize());
        assert_eq!(assertion_hash, string(&f, "assertion_hash"));
        let aad = request
            .aad(&request.credential_id, &assertion_hash)
            .unwrap();
        assert_eq!(hex::encode(&aad), string(&f, "aad_hex"));
        let key = <Kem as KemTrait>::PrivateKey::from_bytes(
            &hex::decode(string(&f, "receiver_private_key_hex")).unwrap(),
        )
        .unwrap();
        let e = &f["envelope"];
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(
            &unb64(e["enc"].as_str().unwrap(), 65).unwrap(),
        )
        .unwrap();
        let ciphertext = unb64(e["ciphertext"].as_str().unwrap(), 48).unwrap();
        let secret = Zeroizing::new(
            hpke::single_shot_open::<Aead, Kdf, Kem>(
                &hpke::OpModeR::Base,
                &key,
                &enc,
                INFO,
                &ciphertext,
                &aad,
            )
            .unwrap(),
        );
        assert_eq!(
            hex::encode(secret.as_slice()),
            string(&f, "synthetic_prf_hex")
        );
        let mut altered = aad;
        altered[5] ^= 1;
        assert!(
            hpke::single_shot_open::<Aead, Kdf, Kem>(
                &hpke::OpModeR::Base,
                &key,
                &enc,
                INFO,
                &ciphertext,
                &altered
            )
            .is_err()
        );
        let wrong_key = Kem::gen_keypair(&mut OsRng).0;
        assert!(
            hpke::single_shot_open::<Aead, Kdf, Kem>(
                &hpke::OpModeR::Base,
                &wrong_key,
                &enc,
                INFO,
                &ciphertext,
                &altered
            )
            .is_err()
        );
    }
    #[test]
    fn completion_union_rejects_secrets_unknown_fields_duplicate_and_missing_revoked() {
        let valid=br#"{"kind":"registration","credential_id":"AQ","client_data_json":"AQ","attestation_object":"AQ","user_handle":"AQ","attachment":null,"transports":[],"prf_enabled":false,"revoked":true}"#;
        assert!(matches!(
            serde_json::from_slice::<Completion>(valid),
            Ok(Completion::Registration {
                revoked: true,
                prf_enabled: false,
                ..
            })
        ));
        let s = std::str::from_utf8(valid).unwrap();
        let observed = s
            .replace("\"attachment\":null", "\"attachment\":\"platform\"")
            .replace("\"transports\":[]", "\"transports\":[\"internal\"]");
        assert!(
            matches!(serde_json::from_str::<Completion>(&observed),Ok(Completion::Registration {attachment:Some(Attachment::Platform),transports,..}) if transports==[Transport::Internal])
        );
        assert!(
            serde_json::from_str::<Completion>(&s.replace("\"attachment\":null,", "")).is_err()
        );
        assert!(
            serde_json::from_str::<Completion>(&s.replace(
                "\"attachment\":null",
                "\"attachment\":\"unbounded provider text\""
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<Completion>(&s.replace(
                "\"transports\":[]",
                "\"transports\":[\"unbounded provider text\"]"
            ))
            .is_err()
        );
        assert!(!valid_transports(&[
            Transport::Internal,
            Transport::Internal
        ]));
        assert!(serde_json::from_str::<Completion>(&s.replace(",\"revoked\":true", "")).is_err());
        assert!(
            serde_json::from_str::<Completion>(
                &s.replace("\"revoked\":true", "\"revoked\":true,\"revoked\":false")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Completion>(
                &s.replace("\"revoked\":true", "\"revoked\":true,\"secret\":\"AQ\"")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Completion>(
                "{\"kind\":\"failure\",\"code\":\"invented_provider_cause\"}"
            )
            .is_err()
        );
        assert!(serde_json::from_str::<Completion>(r#"{"kind":"assertion","credential_id":"AQ","client_data_json":"AQ","authenticator_data":"AQ","signature":"AQ","user_handle":"AQ"}"#).is_err());
    }
    #[test]
    fn exact_origin_host_capability_and_content_type_are_all_required() {
        let server = BoundServer::bind().unwrap();
        let capability = b64(&[7; 32]);
        let mut request = HttpRequest {
            method: "POST".into(),
            path: "/complete".into(),
            body: vec![],
            headers: BTreeMap::from([
                ("host".into(), server.host.clone()),
                ("origin".into(), server.origin.clone()),
                ("content-type".into(), "application/json".into()),
                ("x-cec-capability".into(), capability.clone()),
            ]),
        };
        assert!(authorized(&request, &server, &capability));
        for (key, wrong) in [
            ("host", "127.0.0.1:1"),
            ("origin", "http://localhost:1"),
            ("content-type", "text/plain"),
            ("x-cec-capability", "wrong"),
        ] {
            let old = request.headers.insert(key.into(), wrong.into()).unwrap();
            assert!(!authorized(&request, &server, &capability));
            request.headers.insert(key.into(), old);
        }
        request.headers.remove("origin");
        assert!(!authorized(&request, &server, &capability));
    }
}
