//! Explicit nonfinancial qualification of the actual PrivateTorV1 connector.
//!
//! The private controller pins the retained Tor onion and this executable. The
//! synthetic route below authorizes only a fixed harmless probe on ports 81..86;
//! it is not CEC enrollment, provider authentication, or wallet qualification.
//! No application bytes are retried by this process.

use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig, PrivateTransportError,
    SocksReply,
};
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Component, Path},
    time::{Duration, Instant},
};

const SCHEMA: &str = "cec-pndr-s23-tor-connect-probe-plan-v1";
const ROLE: &str = "nonfinancial-probe";
const OPERATION: &str = "probe";
const OPERATION_PATH: &str = "/pndr/s23-probe";
const REQUEST: &[u8] = b"S23_PROBE\n";
const RESPONSE: &[u8] = b"S23_OK\n";
const PLAN_LIMIT: u64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    socks_socket: String,
    onion: String,
    port: u16,
    handshake_timeout_ms: u64,
    application_timeout_ms: u64,
}

#[derive(Clone, Copy)]
enum Failure {
    Configuration,
    Refused(SocksReply),
    Transport(PrivateTransportError),
    Application,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Configuration => "S23_TOR_CONNECT_PROBE_CONFIGURATION",
            Self::Refused(_) => "S23_TOR_CONNECT_PROBE_REFUSED_BEFORE_APPLICATION",
            Self::Transport(_) => "S23_TOR_CONNECT_PROBE_TRANSPORT",
            Self::Application => "S23_TOR_CONNECT_PROBE_APPLICATION",
        }
    }

    fn exit(self) -> i32 {
        match self {
            Self::Refused(_) => 20,
            Self::Configuration => 21,
            Self::Transport(_) => 22,
            Self::Application => 23,
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;

fn exact_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .collect::<std::path::PathBuf>()
            .as_os_str()
            == path.as_os_str()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        && !path.as_os_str().as_encoded_bytes().contains(&0)
}

fn load(path: &Path) -> Result<Plan> {
    if !exact_absolute(path) {
        return Err(Failure::Configuration);
    }
    let mut at = std::path::PathBuf::new();
    for part in path.components() {
        at.push(part);
        if fs::symlink_metadata(&at)
            .map_err(|_| Failure::Configuration)?
            .file_type()
            .is_symlink()
        {
            return Err(Failure::Configuration);
        }
    }
    // Linux O_NOFOLLOW | O_NONBLOCK prevents link traversal and FIFO blocking.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(|_| Failure::Configuration)?;
    let before = file.metadata().map_err(|_| Failure::Configuration)?;
    let parent = fs::symlink_metadata(path.parent().ok_or(Failure::Configuration)?)
        .map_err(|_| Failure::Configuration)?;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no arguments or memory preconditions.
    let uid = unsafe { geteuid() };
    if !before.is_file()
        || before.uid() != uid
        || !matches!(before.mode() & 0o7777, 0o400 | 0o600)
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > PLAN_LIMIT
        || !parent.is_dir()
        || parent.uid() != uid
        || parent.mode() & 0o7777 != 0o700
    {
        return Err(Failure::Configuration);
    }
    let mut raw = Vec::new();
    Read::by_ref(&mut file)
        .take(PLAN_LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Failure::Configuration)?;
    let after = file.metadata().map_err(|_| Failure::Configuration)?;
    let named = fs::symlink_metadata(path).map_err(|_| Failure::Configuration)?;
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    if raw.len() as u64 != before.len()
        || identity(&before) != identity(&after)
        || identity(&before) != identity(&named)
    {
        return Err(Failure::Configuration);
    }
    serde_json::from_slice(&raw).map_err(|_| Failure::Configuration)
}

impl Plan {
    fn endpoint(&self) -> Result<PrivateEndpoint> {
        if self.schema != SCHEMA
            || !(81..=86).contains(&self.port)
            || self.handshake_timeout_ms != 90_000
            || self.application_timeout_ms != 15_000
            || self.socks_socket.len() > 100
            || !exact_absolute(Path::new(&self.socks_socket))
        {
            return Err(Failure::Configuration);
        }
        // Synthetic, closed fixture identity only. Independent original route
        // and service-key authentication remains the wallet's responsibility.
        let context = [0x53; 32];
        let mut service = [0x23; 32];
        service[31] = self.port as u8;
        let route = AuthenticatedRoute::new(
            context,
            service,
            ROLE,
            &self.onion,
            self.port,
            vec![
                AllowedOperation::new(OPERATION, OPERATION_PATH)
                    .map_err(|_| Failure::Configuration)?,
            ],
        )
        .map_err(|_| Failure::Configuration)?;
        PrivateEndpoint::checked(route, &context, &service, ROLE, OPERATION, OPERATION_PATH)
            .map_err(|_| Failure::Configuration)
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Failure::Application)
}

fn application(mut stream: UnixStream, deadline: Instant) -> Result<()> {
    let mut pending = REQUEST;
    while !pending.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| Failure::Application)?;
        match stream.write(pending) {
            Ok(0) => return Err(Failure::Application),
            Ok(count) => pending = &pending[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Failure::Application),
        }
    }
    let mut response = [0; 8];
    let mut received = 0;
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Failure::Application)?;
        match stream.read(&mut response[received..]) {
            Ok(0) if &response[..received] == RESPONSE => return Ok(()),
            Ok(0) => return Err(Failure::Application),
            Ok(count) => {
                received += count;
                if received > RESPONSE.len() {
                    return Err(Failure::Application);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Failure::Application),
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 2 {
        return Err(Failure::Configuration);
    }
    let plan = load(Path::new(&args[1]))?;
    let endpoint = plan.endpoint()?;
    let config = PrivateTorConfig::new(
        &plan.socks_socket,
        Duration::from_millis(plan.handshake_timeout_ms),
    )
    .map_err(|_| Failure::Configuration)?;
    let stream = config.connect(&endpoint).map_err(|error| match error {
        PrivateTransportError::DestinationRefused(reply) => Failure::Refused(reply),
        error => Failure::Transport(error),
    })?;
    application(
        stream,
        Instant::now() + Duration::from_millis(plan.application_timeout_ms),
    )
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_TOR_CONNECT_PROBE_PANIC")));
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => println!("S23_TOR_CONNECT_PROBE_PASS"),
        Ok(Err(error)) => {
            eprintln!("{}", error.label());
            if let Failure::Transport(class) = error {
                // Display is the connector's closed, endpoint-free label set.
                eprintln!("S23_TOR_CONNECT_PROBE_TRANSPORT_CLASS {class}");
            }
            if let Failure::Refused(reply) = error {
                eprintln!("S23_TOR_CONNECT_PROBE_SOCKS_REPLY {}", reply.code());
            }
            std::process::exit(error.exit());
        }
        Err(_) => std::process::exit(24),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_typed_refusal_preserves_exit_and_numeric_status() {
        let error = PrivateTransportError::DestinationRefused(SocksReply::HostUnreachable);
        let failure = match error {
            PrivateTransportError::DestinationRefused(reply) => Failure::Refused(reply),
            error => Failure::Transport(error),
        };
        assert_eq!(failure.exit(), 20);
        assert_eq!(
            failure.label(),
            "S23_TOR_CONNECT_PROBE_REFUSED_BEFORE_APPLICATION"
        );
        assert_eq!(error.socks_reply().map(SocksReply::code), Some(4));
    }

    #[test]
    fn probe_plan_has_closed_ports_and_budgets() {
        let mut plan = Plan {
            schema: SCHEMA.into(),
            socks_socket: "/fixture/client/socks".into(),
            onion: format!("{}d.onion", "a".repeat(55)),
            port: 81,
            handshake_timeout_ms: 90_000,
            application_timeout_ms: 15_000,
        };
        for port in 81..=86 {
            plan.port = port;
            assert!(plan.endpoint().is_ok());
        }
        for port in [0, 80, 87] {
            plan.port = port;
            assert!(plan.endpoint().is_err());
        }
        plan.port = 81;
        plan.handshake_timeout_ms += 1;
        assert!(plan.endpoint().is_err());
        plan.handshake_timeout_ms = 90_000;
        plan.application_timeout_ms += 1;
        assert!(plan.endpoint().is_err());
    }

    #[test]
    fn probe_plan_rejects_unknown_and_duplicate_fields() {
        let raw = serde_json::json!({
            "schema": SCHEMA, "socks_socket": "/fixture/client/socks",
            "onion": format!("{}d.onion", "a".repeat(55)), "port": 81,
            "handshake_timeout_ms": 90000, "application_timeout_ms": 15000,
        })
        .to_string();
        assert!(serde_json::from_str::<Plan>(&raw).is_ok());
        for addition in [r#", "unexpected": true}"#, r#", "schema": "duplicate"}"#] {
            let altered = format!("{}{addition}", raw.strip_suffix('}').unwrap());
            assert!(serde_json::from_str::<Plan>(&altered).is_err());
        }
        for path in [
            "relative",
            "/fixture/./plan",
            "/fixture//plan",
            "/fixture/../plan",
        ] {
            assert!(!exact_absolute(Path::new(path)));
        }
    }

    #[test]
    fn probe_application_requires_exact_response_and_eof() {
        for (response, accepted) in [
            (b"S23_OK\n".as_slice(), true),
            (b"S23_OK\nx".as_slice(), false),
            (b"S23_OK".as_slice(), false),
            (b"".as_slice(), false),
        ] {
            let (client, mut peer) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                let mut request = [0; 10];
                peer.read_exact(&mut request).unwrap();
                assert_eq!(request, REQUEST);
                peer.write_all(response).unwrap();
            });
            let result = application(client, Instant::now() + Duration::from_secs(1));
            worker.join().unwrap();
            assert_eq!(result.is_ok(), accepted);
        }
    }
}
