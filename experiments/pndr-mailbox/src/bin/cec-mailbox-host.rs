//! Owner-local opaque service. Provisioning and recovery clients remain separate.
//! SIGTERM/SIGINT are retained-fixture teardown, never discharge of storage duties.
use pndr_mailbox::{Control, Error, Metrics, Node, Result, admission, metric};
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
    time::Duration,
};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

struct FileClock(PathBuf);
impl admission::Clock for FileClock {
    fn seconds(&self) -> Result<u64> {
        pndr_mailbox::private_root(self.0.parent().ok_or(Error::Denied)?)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&self.0)
            .map_err(|_| Error::Denied)?;
        let meta = file.metadata().map_err(|_| Error::Denied)?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
            || meta.len() != 8
        {
            return Err(Error::Denied);
        }
        let mut bytes = [0; 8];
        file.read_exact(&mut bytes).map_err(|_| Error::Invalid)?;
        let mut extra = [0; 1];
        if file.read(&mut extra).map_err(|_| Error::Invalid)? != 0 {
            return Err(Error::Invalid);
        }
        let value = u64::from_be_bytes(bytes);
        if value == 0 {
            return Err(Error::Invalid);
        }
        Ok(value)
    }
}

/// Fixed typed control response. Untrusted socket bytes are never echoed.
#[derive(Debug, PartialEq, Eq)]
struct Status {
    funded: bool,
    draining: bool,
    retained_obligations: bool,
    admission_free_bytes: u64,
    metrics: [u64; 6],
}
impl Status {
    fn read(control: &Control, metrics: &Metrics) -> Result<Self> {
        let state = control.status()?;
        let values = metrics.snapshot();
        Ok(Self {
            funded: state.funded,
            draining: state.draining,
            retained_obligations: state.retained_obligations,
            admission_free_bytes: state.admission_free_bytes,
            metrics: [
                metric::ACTIVE,
                metric::WORKER_PEAK,
                metric::BODY_LIVE,
                metric::BODY_PEAK,
                metric::REFUSED_SLOTS,
                metric::COMPLETED,
            ]
            .map(|i| values[i]),
        })
    }
    fn encode(&self) -> [u8; 72] {
        let mut raw = [0; 72];
        raw[..8].copy_from_slice(b"CECMBOX1");
        raw[8] = u8::from(self.funded);
        raw[9] = u8::from(self.draining);
        raw[10] = u8::from(self.retained_obligations);
        for (i, value) in self.metrics.iter().enumerate() {
            raw[16 + i * 8..24 + i * 8].copy_from_slice(&value.to_be_bytes());
        }
        raw[64..72].copy_from_slice(&self.admission_free_bytes.to_be_bytes());
        raw
    }
    fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != 72
            || &raw[..8] != b"CECMBOX1"
            || raw[8..11].iter().any(|v| *v > 1)
            || raw[11..16] != [0; 5]
            || raw[9] == 1 && raw[8] == 0
        {
            return Err(Error::Invalid);
        }
        let metrics = std::array::from_fn(|i| {
            u64::from_be_bytes(raw[16 + i * 8..24 + i * 8].try_into().unwrap())
        });
        if metrics[0] > 2 || metrics[1] > 2 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            funded: raw[8] != 0,
            draining: raw[9] != 0,
            retained_obligations: raw[10] != 0,
            admission_free_bytes: u64::from_be_bytes(raw[64..72].try_into().unwrap()),
            metrics,
        })
    }
    fn json(&self) -> String {
        format!(
            concat!(
                "{{\"schema\":\"cec-mailbox-host-status-v1\",\"state\":\"{}\",",
                "\"funded\":{},\"retained_obligations\":{},\"admission_free_bytes\":{},\"disable_complete\":false,",
                "\"active_workers\":{},\"worker_peak\":{},\"body_live_bytes\":{},",
                "\"body_peak_bytes\":{},\"refused_slots\":{},\"completed_workers\":{}}}\n"
            ),
            if self.draining { "DRAINING" } else { "RUNNING" },
            self.funded,
            self.retained_obligations,
            self.admission_free_bytes,
            self.metrics[0],
            self.metrics[1],
            self.metrics[2],
            self.metrics[3],
            self.metrics[4],
            self.metrics[5]
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve {
        root: PathBuf,
        control: PathBuf,
        clock: Option<PathBuf>,
        admission_free_bytes: u64,
    },
    Query {
        control: PathBuf,
        disable: bool,
    },
}
fn parse(args: Vec<std::ffi::OsString>) -> Result<Command> {
    let action = args
        .first()
        .and_then(|s| s.to_str())
        .ok_or(Error::Invalid)?;
    if !matches!(action, "serve" | "status" | "disable") {
        return Err(Error::Invalid);
    }
    let mut root = None;
    let mut control = None;
    let mut clock = None;
    let mut admission_free_bytes = None;
    let mut at = 1;
    while at < args.len() {
        let key = args[at].to_str().ok_or(Error::Invalid)?;
        if key == "--admission-free-bytes" && action == "serve" {
            let value = args
                .get(at + 1)
                .and_then(|v| v.to_str())
                .ok_or(Error::Invalid)?;
            if value.is_empty()
                || value.len() > 20
                || !value.bytes().all(|b| b.is_ascii_digit())
                || admission_free_bytes.is_some()
            {
                return Err(Error::Invalid);
            }
            admission_free_bytes = Some(value.parse::<u64>().map_err(|_| Error::Invalid)?);
            at += 2;
            continue;
        }
        let path = PathBuf::from(args.get(at + 1).ok_or(Error::Invalid)?);
        if !path.is_absolute()
            || path.components().any(|p| {
                !matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        {
            return Err(Error::Denied);
        }
        let slot = match key {
            "--root" if action == "serve" => &mut root,
            "--control" => &mut control,
            "--clock-file" if action == "serve" => &mut clock,
            _ => return Err(Error::Invalid),
        };
        if slot.replace(path).is_some() {
            return Err(Error::Invalid);
        }
        at += 2;
    }
    let control = control.ok_or(Error::Invalid)?;
    if control.as_os_str().len() > 100 {
        return Err(Error::Denied);
    }
    Ok(if action == "serve" {
        let root = root.ok_or(Error::Invalid)?;
        if control == root.join("m.sock") {
            return Err(Error::Denied);
        }
        Command::Serve {
            root,
            control,
            clock,
            admission_free_bytes: admission_free_bytes.unwrap_or(0),
        }
    } else {
        Command::Query {
            control,
            disable: action == "disable",
        }
    })
}
fn peer_allowed(stream: &UnixStream) -> bool {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        ) == 0
            && size as usize == std::mem::size_of::<libc::ucred>()
            && credentials.uid == libc::geteuid()
    }
}
fn socket_metadata(path: &Path) -> Result<fs::Metadata> {
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let meta = fs::symlink_metadata(path).map_err(|_| Error::StorageUnavailable)?;
    if !meta.file_type().is_socket()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(Error::Denied);
    }
    Ok(meta)
}
struct OwnedSocket {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}
fn bind(path: &Path) -> Result<(UnixListener, OwnedSocket)> {
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(Error::Denied);
    }
    let listener = UnixListener::bind(path).map_err(|_| Error::StorageUnavailable)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    let meta = socket_metadata(path)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    Ok((
        listener,
        OwnedSocket {
            path: path.to_owned(),
            device: meta.dev(),
            inode: meta.ino(),
        },
    ))
}
fn handle_control(stream: &mut UnixStream, control: &Control, metrics: &Metrics) -> Result<()> {
    if !peer_allowed(stream) {
        return Err(Error::Denied);
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .map_err(|_| Error::StorageUnavailable)?;
    let mut command = [0; 8];
    stream
        .read_exact(&mut command)
        .map_err(|_| Error::Invalid)?;
    let mut trailing = [0; 1];
    if stream.read(&mut trailing).map_err(|_| Error::Invalid)? != 0 {
        return Err(Error::Invalid);
    }
    match &command {
        b"STATUS1\n" => (),
        b"DISABLE\n" => control.close_admission()?,
        _ => return Err(Error::Invalid),
    }
    stream
        .write_all(&Status::read(control, metrics)?.encode())
        .map_err(|_| Error::StorageUnavailable)
}
fn serve(
    root: PathBuf,
    path: PathBuf,
    clock: Option<PathBuf>,
    admission_free_bytes: u64,
) -> Result<()> {
    let (listener, _owned) = bind(&path)?;
    let metrics = Arc::new(Metrics::default());
    let clock: Arc<dyn admission::Clock> = if let Some(path) = clock {
        // Laboratory clock is explicitly selected, never inferred from a root.
        let clock = FileClock(path);
        admission::Clock::seconds(&clock)?;
        Arc::new(clock)
    } else {
        Arc::new(admission::HostClock)
    };
    let node = Node::open_with_clock_and_admission_floor(
        &root,
        metrics.clone(),
        clock,
        admission_free_bytes,
    )?;
    let control = node.control();
    let stopped = Arc::new(AtomicBool::new(false));
    let control_stop = stopped.clone();
    let worker = std::thread::spawn(move || {
        while !STOP.load(Ordering::SeqCst) && !control_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if handle_control(&mut stream, &control, &metrics).is_err() {
                        let _ = stream.write_all(b"REFUSED\n");
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
                Err(_) => {
                    control_stop.store(true, Ordering::SeqCst);
                    return Err(Error::StorageUnavailable);
                }
            }
        }
        control_stop.store(true, Ordering::SeqCst);
        Ok(())
    });
    let result = node.serve(stopped.clone());
    stopped.store(true, Ordering::SeqCst);
    let control_result = worker.join().map_err(|_| Error::StorageUnavailable)?;
    result.and(control_result)
}
fn query(path: PathBuf, disable: bool) -> Result<()> {
    socket_metadata(&path)?;
    let mut stream = UnixStream::connect(&path).map_err(|_| Error::StorageUnavailable)?;
    if !peer_allowed(&stream) {
        return Err(Error::Denied);
    }
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .write_all(if disable { b"DISABLE\n" } else { b"STATUS1\n" })
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| Error::StorageUnavailable)?;
    let mut raw = Vec::new();
    stream
        .take(73)
        .read_to_end(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    let status = Status::parse(&raw)?;
    if disable && !status.draining {
        return Err(Error::Invalid);
    }
    std::io::stdout()
        .write_all(status.json().as_bytes())
        .map_err(|_| Error::StorageUnavailable)
}
fn run() -> Result<()> {
    unsafe {
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return Err(Error::Denied);
        }
        libc::signal(libc::SIGTERM, stop as usize);
        libc::signal(libc::SIGINT, stop as usize);
    }
    match parse(std::env::args_os().skip(1).collect())? {
        Command::Serve {
            root,
            control,
            clock,
            admission_free_bytes,
        } => serve(root, control, clock, admission_free_bytes),
        Command::Query { control, disable } => query(control, disable),
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("CEC_MAILBOX_HOST_REFUSED")));
    if run().is_err() {
        eprintln!("CEC_MAILBOX_HOST_REFUSED");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pndr_mailbox::{
        catalog, protocol,
        store::{Limits, Store},
    };
    struct Temporary(PathBuf);
    impl Temporary {
        fn new() -> Self {
            let mut random = [0; 8];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!(
                "cec-mailbox-host-test-{:016x}",
                u64::from_be_bytes(random)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct FixedClock;
    impl admission::Clock for FixedClock {
        fn seconds(&self) -> Result<u64> {
            Ok(100)
        }
    }
    fn operation(
        store: &Store,
        op: u8,
        permission: &admission::Permission,
        request: [u8; 32],
        body: &[u8],
    ) -> Result<Vec<u8>> {
        store.handle10(
            &admission::Header10 {
                op,
                permission: permission.clone(),
                request,
                length: body.len(),
            },
            body,
        )
    }
    #[test]
    fn role_cli_rejects_ambiguous_or_cross_listener_authority() {
        for args in [
            vec![
                "serve",
                "--root",
                "/private",
                "--control",
                "/private/m.sock",
            ],
            vec![
                "status",
                "--control",
                "/private/c.sock",
                "--clock-file",
                "/private/time",
            ],
            vec![
                "status",
                "--control",
                "/private/c.sock",
                "--control",
                "/other/c.sock",
            ],
            vec!["status", "--control", "/private/../other/c.sock"],
            vec!["serve", "--root", "/private"],
            vec!["status", "--control"],
            vec!["status", "--control", "relative"],
            vec![
                "serve",
                "--root",
                "/private",
                "--control",
                "/private/c.sock",
                "--admission-free-bytes",
                "-1",
            ],
            vec![
                "serve",
                "--root",
                "/private",
                "--control",
                "/private/c.sock",
                "--admission-free-bytes",
                "18446744073709551616",
            ],
        ] {
            assert!(parse(args.into_iter().map(Into::into).collect()).is_err());
        }
        assert!(
            parse(vec![
                "status".into(),
                "--control".into(),
                format!("/{}", "x".repeat(101)).into()
            ])
            .is_err()
        );
    }
    #[test]
    fn owner_peer_check_uses_real_socket_credentials() {
        let (left, right) = UnixStream::pair().unwrap();
        assert!(peer_allowed(&left) && peer_allowed(&right));
    }
    #[test]
    fn clock_refuses_symlinks_aliases_bad_modes_and_nonexact_bytes() {
        use admission::Clock;
        let directory = Temporary::new();
        let path = directory.0.join("clock");
        fs::write(&path, 100u64.to_be_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(FileClock(path.clone()).seconds().unwrap(), 100);
        let alias = directory.0.join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(FileClock(alias.clone()).seconds().is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert!(FileClock(path.clone()).seconds().is_err());
        fs::remove_file(&alias).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(FileClock(path.clone()).seconds().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        for bytes in [vec![0; 8], vec![1; 7], vec![1; 9]] {
            fs::write(&path, bytes).unwrap();
            assert!(FileClock(path.clone()).seconds().is_err());
        }
    }
    #[test]
    fn typed_response_refuses_unknown_bytes_and_projects_only_closed_fields() {
        let status = Status {
            funded: true,
            draining: true,
            retained_obligations: true,
            admission_free_bytes: 1234,
            metrics: [1, 2, 32, 64, 3, 4],
        };
        assert_eq!(Status::parse(&status.encode()).unwrap(), status);
        for index in [0, 8, 9, 10, 11] {
            let mut bytes = status.encode();
            bytes[index] = 255;
            assert!(Status::parse(&bytes).is_err());
        }
        let mut bytes = status.encode().to_vec();
        bytes.push(0);
        assert!(Status::parse(&bytes).is_err());
        assert!(
            Status::parse(b"{\"schema\":\"cec-mailbox-host-status-v1\",\"private\":\"canary\"}\n")
                .is_err()
        );
        assert!(!status.json().contains("canary"));
    }
    #[test]
    fn control_disable_retains_pinned_receipts_catalog_and_reopened_drain() {
        let directory = Temporary::new();
        let root = directory.0.join("service");
        let metrics = Arc::new(Metrics::default());
        let namespace = [2; 32];
        let grants = [1, 2]
            .into_iter()
            .enumerate()
            .map(|(i, right)| protocol::Grant {
                capacity: protocol::Capacity::S28LocalV1,
                namespace,
                id: [3 + i as u8; 32],
                right,
                max_object: protocol::Capacity::S28LocalV1.max_object() as u32,
                max_bytes: pndr_mailbox::pndr_s28_capacity::S28Local::NAMESPACE_BYTES,
                max_objects: pndr_mailbox::pndr_s28_capacity::S28Local::NAMESPACE_OBJECTS,
                generation: 1,
            })
            .collect();
        let policy = admission::Policy::s28_local([6; 32], [7; 32], 100).unwrap();
        let permissions = [1, 2, 3]
            .into_iter()
            .map(|right| admission::PermissionFields {
                namespace,
                grant: [match right {
                    1 => 3,
                    2 => 5,
                    _ => 13,
                }; 32],
                account: policy.account,
                policy: policy.id,
                stage: [3; 32],
                set_request: [if right == 3 { 50 } else { 0 }; 32],
                generation: 1,
                right,
            })
            .collect();
        let (setup, _, _) = Store::provision_journal(
            &root,
            [1; 32],
            namespace,
            Limits {
                objects: pndr_mailbox::pndr_s28_capacity::S28Local::NAMESPACE_OBJECTS,
                bytes: pndr_mailbox::pndr_s28_capacity::S28Local::NAMESPACE_BYTES,
            },
            grants,
            policy.clone(),
            permissions,
            catalog::DiscoverFields::new(namespace, [8; 32], [9; 32], 1, 2).unwrap(),
            catalog::reserved_metadata(&policy).unwrap(),
            pndr_mailbox::journal::LaneFields {
                lane: [16; 32],
                config: protocol::Capacity::S28LocalV1.config_binding(
                    namespace,
                    policy.account,
                    policy.id,
                    [16; 32],
                ),
                writer_generation: 1,
                writer_session: [20; 32],
                writer_grant: [17; 32],
                read_grant: [18; 32],
                recovery_grant: [19; 32],
            },
            metrics.clone(),
        )
        .unwrap();
        // Derive the exact catalog enrollment from the generated current config.
        let raw = fs::read(root.join("config")).unwrap();
        let mut outer = pndr_mailbox::laboratory::Cursor::new(&raw);
        outer.tag(b"PNDRJ12F\x01").unwrap();
        let mut base = pndr_mailbox::laboratory::Cursor::new(
            outer.blob(pndr_mailbox::journal::MAX_CONFIG12).unwrap(),
        );
        base.tag(b"PNDRS11N\x01").unwrap();
        base.blob(pndr_mailbox::journal::MAX_CONFIG12).unwrap();
        base.blob(pndr_mailbox::journal::MAX_CONFIG12).unwrap();
        let mut cat = pndr_mailbox::laboratory::Cursor::new(
            base.blob(pndr_mailbox::journal::MAX_CONFIG12).unwrap(),
        );
        cat.tag(b"PNDRS11F\x01").unwrap();
        let catalog_id = cat.array().unwrap();
        let max_events = u64::from_be_bytes(cat.array().unwrap());
        cat.array::<8>().unwrap();
        let discover =
            catalog::Discover::parse(cat.take(243).unwrap(), &setup.legacy.pin, &metrics).unwrap();
        let read = setup
            .legacy
            .capabilities
            .iter()
            .find(|cap| cap.grant().right == 2)
            .unwrap()
            .clone();
        let enrollment = catalog::Enrollment::new(
            setup.legacy.pin.clone(),
            namespace,
            catalog_id,
            protocol::hash(&raw, &metrics),
            max_events,
            policy.account,
            policy.id,
            policy.generation,
            discover,
            read,
            &metrics,
        )
        .unwrap();
        let clock = Arc::new(FixedClock);
        let store = Store::open_with_clock(&root, metrics.clone(), clock.clone()).unwrap();
        let payload = b"opaque-pinned-fixture";
        let reserve = admission::reserve_body(
            [10; 32],
            payload.len() as u32,
            protocol::hash(payload, &metrics),
            140,
        );
        let ticket = operation(&store, 1, &setup.permissions[0], [10; 32], &reserve).unwrap();
        drop(store);
        let capped = Store::open_with_clock_and_admission_floor(
            &root,
            metrics.clone(),
            clock.clone(),
            u64::MAX,
        )
        .unwrap();
        let fresh = admission::reserve_body(
            [11; 32],
            payload.len() as u32,
            protocol::hash(payload, &metrics),
            140,
        );
        assert!(matches!(
            operation(&capped, 1, &setup.permissions[0], [11; 32], &fresh),
            Err(Error::Busy)
        ));
        // A disk-floor refusal is admission only: exact prior tickets retain
        // their funded completion path and remain materializable/readable.
        assert_eq!(
            operation(&capped, 1, &setup.permissions[0], [10; 32], &reserve).unwrap(),
            ticket
        );
        let mut upload = ticket;
        upload.extend(payload);
        let raw_receipt = operation(&capped, 2, &setup.permissions[0], [10; 32], &upload).unwrap();
        let read = setup
            .legacy
            .capabilities
            .iter()
            .find(|cap| cap.grant().right == 2)
            .unwrap();
        assert_eq!(capped.get(read, [10; 32]).unwrap().1, payload);
        drop(capped);
        // The unchanged default-zero host floor retains ordinary admission.
        let store = Store::open_with_clock(&root, metrics.clone(), clock.clone()).unwrap();
        let receipt = protocol::Receipt::verify(
            &raw_receipt,
            &setup.legacy.pin,
            &namespace,
            &[10; 32],
            &metrics,
        )
        .unwrap();
        let protect = admission::protect_body(
            100 + policy.drain + 10,
            &[admission::Association::from_receipt(&receipt)],
        )
        .unwrap();
        let protection = operation(&store, 3, &setup.permissions[1], [50; 32], &protect).unwrap();
        let head_request = catalog::Header11 {
            op: 1,
            capability: enrollment.discover().clone(),
            query: [12; 32],
            length: 0,
        };
        let head = store.handle11(&head_request, &[]).unwrap();
        catalog::Head::verify(&head, &enrollment, &[12; 32], &metrics).unwrap();
        drop(store);

        let node = Node::open_with_clock(&root, metrics.clone(), clock.clone()).unwrap();
        let control = node.control();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(b"DISABLE\n").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        handle_control(&mut server, &control, &metrics).unwrap();
        drop(server);
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).unwrap();
        let status = Status::parse(&raw).unwrap();
        assert!(status.draining && status.retained_obligations);
        assert!(status.json().contains("\"disable_complete\":false"));
        control.close_admission().unwrap();
        node.serve(Arc::new(AtomicBool::new(true))).unwrap();
        drop(control);

        let reopened = Store::open_with_clock(&root, metrics.clone(), clock).unwrap();
        let state = reopened.service_status().unwrap();
        assert!(state.draining && state.retained_obligations);
        let fresh = admission::reserve_body(
            [11; 32],
            payload.len() as u32,
            protocol::hash(payload, &metrics),
            140,
        );
        assert!(matches!(
            operation(&reopened, 1, &setup.permissions[0], [11; 32], &fresh),
            Err(Error::Busy)
        ));
        assert_eq!(
            operation(&reopened, 2, &setup.permissions[0], [10; 32], &upload).unwrap(),
            raw_receipt
        );
        assert_eq!(
            operation(&reopened, 3, &setup.permissions[1], [50; 32], &protect).unwrap(),
            protection
        );
        let read = setup
            .legacy
            .capabilities
            .iter()
            .find(|cap| cap.grant().right == 2)
            .unwrap();
        let (saved, bytes) = reopened.get(read, [10; 32]).unwrap();
        assert_eq!(saved.bytes(), raw_receipt);
        assert_eq!(bytes, payload);
        assert_eq!(reopened.handle11(&head_request, &[]).unwrap(), head);
        assert!(matches!(reopened.close_completed(), Err(Error::Busy)));
    }
}
