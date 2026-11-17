//! Exact S18 local coordination at the real Reserve-before-Publish boundary.
//! The controller receives public DATA; release never substitutes for any
//! current readiness, proof, signing-history or carried-candidate check.
use crate::{Node, error};
use cec_api::{Code, Result};
use cec_core::{
    Id, cj,
    pndr_swaps_s18_binding::{self, Route},
    wire::Phase,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_FRAME: usize = 128 * 1024;
// Prospective coordination ceiling for the complete held Reserve -> DPoS action
// -> handover path. The controller separately bounds withheld-ACK observation
// to 120 seconds; that observation is only one part of this existing operation.
const MAX_HOLD: Duration = Duration::from_secs(600);
const SOCKET: &str = "hook.sock";
const REQUEST_SCHEMA: &str = "cec-swaps-s18-held-fund-v1";
const RELEASE_SCHEMA: &str = "cec-swaps-s18-release-held-fund-v1";

#[derive(Clone, Copy)]
struct Held {
    digest: Id,
    // None means an original exchange is in progress. Failed originals remain
    // closed on every retry; a different candidate cannot consume a new hold.
    result: Option<Result<()>>,
}
static HELD: Mutex<Option<Held>> = Mutex::new(None);

fn once(
    state: &Mutex<Option<Held>>,
    digest: Id,
    exchange: impl FnOnce() -> Result<()>,
) -> Result<()> {
    {
        let mut state = state.lock().map_err(|_| Code::SafetyHalt)?;
        if let Some(held) = *state {
            return if held.digest == digest {
                held.result.unwrap_or(Err(Code::Busy))
            } else {
                Err(Code::RecoveryGuarded)
            };
        }
        *state = Some(Held {
            digest,
            result: None,
        });
    }
    let result = exchange();
    state
        .lock()
        .map_err(|_| Code::SafetyHalt)?
        .as_mut()
        .ok_or(Code::SafetyHalt)?
        .result = Some(result);
    result
}

fn monotonic_ns() -> Result<u64> {
    let value = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Known(
        rustix::time::ClockId::Monotonic,
    ))
    .map_err(|_| Code::Unavailable)?;
    u64::try_from(value.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|n| {
            u64::try_from(value.tv_nsec)
                .ok()
                .and_then(|ns| n.checked_add(ns))
        })
        .ok_or(Code::Unavailable)
}
fn hold_budget(parent_deadline: u64, now: u64) -> Result<Duration> {
    let budget = Duration::from_nanos(parent_deadline.checked_sub(now).ok_or(Code::Unavailable)?)
        .min(MAX_HOLD);
    if budget.is_zero() {
        return Err(Code::Unavailable);
    }
    Ok(budget)
}
fn exact_hex(text: &str) -> Result<Id> {
    let bytes: Id = hex::decode(text)
        .map_err(|_| Code::InvalidAuthorization)?
        .try_into()
        .map_err(|_| Code::InvalidAuthorization)?;
    if bytes == [0; 32] || hex::encode(bytes) != text {
        return Err(Code::InvalidAuthorization);
    }
    Ok(bytes)
}
fn selected_database_geometry(route: Route, database: &Path) -> Result<()> {
    if pndr_swaps_s18_binding::for_root(Path::new(route.root)) != Some(route) {
        return Err(Code::WrongProfile);
    }
    let base = Path::new(route.root).join("native/validators");
    let relative = database
        .strip_prefix(&base)
        .map_err(|_| Code::WrongProfile)?;
    let parts = relative.components().collect::<Vec<_>>();
    let [Component::Normal(operator), Component::Normal(data)] = parts.as_slice() else {
        return Err(Code::InvalidAuthorization);
    };
    if operator.is_empty()
        || *data != "cec-data"
        || database.as_os_str() != base.join(operator).join(data).as_os_str()
    {
        return Err(Code::InvalidAuthorization);
    }
    Ok(())
}
fn selected_database(route: Route, database: &Path) -> Result<()> {
    selected_database_geometry(route, database)?;
    if fs::canonicalize(database)
        .map_err(|_| Code::InvalidAuthorization)?
        .as_os_str()
        != database.as_os_str()
    {
        return Err(Code::InvalidAuthorization);
    }
    Ok(())
}
fn private_socket(path: &Path, owner: u32) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Code::InvalidAuthorization)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != owner
        || metadata.permissions().mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Code::InvalidAuthorization);
    }
    Ok(metadata)
}
fn same_inode(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.uid() == b.uid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Code::Unavailable)
}
fn write_frame(stream: &mut UnixStream, bytes: &[u8], deadline: Instant) -> Result<()> {
    if bytes.len() > MAX_FRAME {
        return Err(Code::Malformed);
    }
    let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
    frame.extend(bytes);
    let mut written = 0;
    while written < frame.len() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| Code::Unavailable)?;
        let n = stream
            .write(&frame[written..])
            .map_err(|_| Code::Unavailable)?;
        if n == 0 {
            return Err(Code::Unavailable);
        }
        written += n;
    }
    Ok(())
}
fn read_exact(stream: &mut UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<()> {
    let mut read = 0;
    while read < bytes.len() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Code::Unavailable)?;
        let n = stream
            .read(&mut bytes[read..])
            .map_err(|_| Code::Unavailable)?;
        if n == 0 {
            return Err(Code::Unavailable);
        }
        read += n;
    }
    Ok(())
}
fn read_frame(stream: &mut UnixStream, deadline: Instant) -> Result<Vec<u8>> {
    let mut length = [0; 4];
    read_exact(stream, &mut length, deadline)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(Code::Malformed);
    }
    let mut body = vec![0; length];
    read_exact(stream, &mut body, deadline)?;
    Ok(body)
}
fn exchange(stream: &mut UnixStream, request: &[u8], nonce: Id, deadline: Instant) -> Result<()> {
    if rustix::net::sockopt::socket_peercred(&*stream)
        .map_err(|_| Code::InvalidAuthorization)?
        .uid
        != rustix::process::geteuid()
    {
        return Err(Code::InvalidAuthorization);
    }
    write_frame(stream, request, deadline)?;
    let bytes = read_frame(stream, deadline)?;
    let digest: Id = Sha256::digest(request).into();
    let canonical = cj::encode(&json!({"schema":RELEASE_SCHEMA,
        "nonce_hex":hex::encode(nonce),"request_sha256_hex":hex::encode(digest)}))
    .map_err(error::core)?;
    // Exact expected bytes also reject extra fields, duplicates and trailing
    // data without introducing a second permissive response parser.
    if bytes != canonical {
        return Err(Code::InvalidAuthorization);
    }
    remaining(deadline)?;
    Ok(())
}
fn selected_socket_path(route: Route, socket: &Path) -> Result<()> {
    let root = Path::new(route.root);
    if pndr_swaps_s18_binding::for_root(root) != Some(route)
        || socket.as_os_str() != root.join(SOCKET).as_os_str()
    {
        return Err(Code::InvalidAuthorization);
    }
    Ok(())
}
fn connect_and_exchange(
    route: Route,
    socket: &Path,
    request: &[u8],
    nonce: Id,
    deadline: Instant,
) -> Result<()> {
    selected_socket_path(route, socket)?;
    let root = Path::new(route.root);
    let owner = rustix::process::geteuid().as_raw();
    let root_meta = fs::symlink_metadata(root).map_err(|_| Code::InvalidAuthorization)?;
    if !root_meta.is_dir()
        || root_meta.uid() != owner
        || root_meta.permissions().mode() & 0o7777 != 0o700
        || fs::canonicalize(root).map_err(|_| Code::InvalidAuthorization)? != root
    {
        return Err(Code::InvalidAuthorization);
    }
    let directory = rustix::fs::open(
        root,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| Code::InvalidAuthorization)?;
    let pinned = fs::File::from(directory);
    if !same_inode(
        &root_meta,
        &pinned.metadata().map_err(|_| Code::InvalidAuthorization)?,
    ) {
        return Err(Code::InvalidAuthorization);
    }
    let before = private_socket(socket, owner)?;
    // Descriptor-relative connection keeps the authenticated pathname while
    // avoiding sockaddr_un's short fixed-size path field.
    let path = format!("/proc/self/fd/{}/{SOCKET}", pinned.as_raw_fd());
    remaining(deadline)?;
    let fd = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::NONBLOCK | rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| Code::Unavailable)?;
    let address =
        rustix::net::SocketAddrUnix::new(path.as_str()).map_err(|_| Code::InvalidAuthorization)?;
    // A full local listener backlog refuses immediately; it cannot turn the
    // bounded hold into an uninterruptible blocking connect.
    rustix::net::connect(&fd, &address).map_err(|_| Code::Unavailable)?;
    let mut stream = UnixStream::from(fd);
    stream
        .set_nonblocking(false)
        .map_err(|_| Code::Unavailable)?;
    if !same_inode(&before, &private_socket(socket, owner)?) {
        return Err(Code::InvalidAuthorization);
    }
    exchange(&mut stream, request, nonce, deadline)?;
    if !same_inode(&before, &private_socket(socket, owner)?)
        || !same_inode(
            &root_meta,
            &fs::symlink_metadata(root).map_err(|_| Code::InvalidAuthorization)?,
        )
    {
        return Err(Code::InvalidAuthorization);
    }
    Ok(())
}

pub(crate) async fn before_publish(
    node: Arc<Node>,
    payment: Arc<Vec<u8>>,
    reserve: Vec<u8>,
) -> Result<()> {
    if !node.descriptor.swaps_s18_local() {
        return Ok(());
    }
    let candidate = cec_nam::operation::Candidate::decode(&payment).map_err(|_| Code::Malformed)?;
    let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
        return Ok(());
    };
    if cec_nam::swap::Statement::decode(statement)
        .map_err(|_| Code::Malformed)?
        .branch
        != cec_nam::swap::Branch::Funding
    {
        return Ok(());
    }
    let socket = std::env::var_os("CEC_SWAPS_S18_HOLD_SOCKET");
    if socket.is_none() {
        // Removing optional configuration cannot bypass an already held or
        // failed original inside this process.
        return if HELD.lock().map_err(|_| Code::SafetyHalt)?.is_some() {
            Err(Code::RecoveryGuarded)
        } else {
            Ok(())
        };
    }
    let permit = node
        .descriptor
        .local_pndr_authorization()
        .ok_or(Code::InvalidAuthorization)?;
    let route = pndr_swaps_s18_binding::route_for_binding(&permit.manifest()["pndr_binding"])
        .map_err(|_| Code::InvalidAuthorization)?;
    selected_database(route, &node.database)?;
    let nonce_text =
        std::env::var("CEC_SWAPS_S18_HOLD_NONCE").map_err(|_| Code::InvalidAuthorization)?;
    let nonce = exact_hex(&nonce_text)?;
    let parent_deadline: u64 = std::env::var("CEC_SWAPS_S18_HOLD_DEADLINE_NS")
        .map_err(|_| Code::InvalidAuthorization)?
        .parse()
        .map_err(|_| Code::InvalidAuthorization)?;
    let budget = hold_budget(parent_deadline, monotonic_ns()?)?;
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or(Code::Unavailable)?;
    let tx = node.payment_id(&payment)?;
    let certificate = node.decode_certificate(&reserve)?;
    if certificate.phase() != Phase::Reserve || certificate.tx_id() != tx {
        return Err(Code::InvalidCertificate);
    }
    let source = certificate
        .authority_tag()
        .ok_or(Code::InvalidCertificate)?;
    let request = cj::encode(&json!({"schema":REQUEST_SCHEMA,"nonce_hex":nonce_text,
        "genesis_hex":hex::encode(node.genesis.ledger().genesis_hash()),
        "native_genesis_hex":hex::encode(node.genesis.engine_sha256()),
        "context":{"network_hex":hex::encode(node.context.network),
            "config_hex":hex::encode(node.context.config),"profile_hex":hex::encode(node.context.profile)},
        "transaction_hex":hex::encode(tx),"candidate_b64":cec_api::encode(&payment),
        "reserve_b64":cec_api::encode(&reserve),"source_authority":source,"node_pid":std::process::id()}))
        .map_err(error::core)?;
    let digest: Id = Sha256::digest(&request).into();
    let socket = PathBuf::from(socket.ok_or(Code::InvalidAuthorization)?);
    let original_node = node.clone();
    tokio::task::spawn_blocking(move || {
        once(&HELD, digest, || {
            original_node.require_operational_clock()?;
            original_node
                .writer
                .learn_reservation(&payment, &reserve)
                .map_err(error::store)?;
            connect_and_exchange(route, &socket, &request, nonce, deadline)
        })
    })
    .await
    .map_err(|_| Code::Unavailable)??;
    node.require_network_admission()?;
    node.require_operational_clock()?;
    node.require_ready()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_core::{
        certificate::{Certificate, Roster, Vote},
        wire::Context,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::net::UnixListener;

    #[test]
    fn s18_hold_routes_bind_database_without_crossing_roots_or_aliases() {
        for route in pndr_swaps_s18_binding::ROUTES {
            let selected = Path::new(route.root).join("native/validators/v000/cec-data");
            selected_database_geometry(route, &selected).unwrap();
            selected_socket_path(route, &Path::new(route.root).join(SOCKET)).unwrap();
            for other in pndr_swaps_s18_binding::ROUTES
                .into_iter()
                .filter(|other| *other != route)
            {
                assert!(selected_database_geometry(other, &selected).is_err());
                assert!(selected_socket_path(other, &Path::new(route.root).join(SOCKET)).is_err());
            }
            for socket in [
                PathBuf::from(format!("{}/./{SOCKET}", route.root)),
                PathBuf::from(format!("{}/{SOCKET}/", route.root)),
                Path::new(route.root).join("another.sock"),
            ] {
                assert!(selected_socket_path(route, &socket).is_err());
            }
            for path in [
                PathBuf::from(format!("{}/native/validators/v000/./cec-data", route.root)),
                PathBuf::from(format!("{}/native/validators/v000/cec-data/", route.root)),
                Path::new(route.root).join("native/validators/v000/../v000/cec-data"),
                Path::new(route.root).join("native/validators/v000/another"),
                Path::new(route.root).join("native/validators/cec-data"),
            ] {
                assert!(selected_database_geometry(route, &path).is_err());
            }
        }
    }

    #[test]
    fn connected_release_binds_real_reserve_and_failed_original_stays_closed() {
        assert_eq!(
            hold_budget(601_000_000_000, 0),
            Ok(Duration::from_secs(600))
        );
        assert_eq!(
            hold_budget(43_000_000_000, 1_000_000_000),
            Ok(Duration::from_secs(42))
        );
        assert_eq!(hold_budget(1, 1), Err(Code::Unavailable));
        assert_eq!(hold_budget(1, 2), Err(Code::Unavailable));
        // Genuine Ed25519 Reserve bytes; the separate store composition test
        // owns Swap proof validity. This component owns only the connected IO.
        let keys = [1, 2, 3, 4].map(|i| SigningKey::from_bytes(&[i; 32]));
        let context = Context {
            network: [3; 32],
            config: [4; 32],
            profile: [5; 32],
        };
        let roster =
            Roster::from_keys(&keys.each_ref().map(|k| k.verifying_key().to_bytes())).unwrap();
        let tx = [9; 32];
        let votes = keys[..3]
            .iter()
            .enumerate()
            .map(|(i, k)| Vote {
                phase: Phase::Reserve,
                tx,
                signer: i as u32,
                signature: k.sign(&context.statement(Phase::Reserve, tx)).to_bytes(),
            })
            .collect::<Vec<_>>();
        let reserve = Certificate::collect(&context, &roster, Phase::Reserve, tx, &votes).unwrap();
        reserve.verify(&context, &roster).unwrap();
        let request = cj::encode(&json!({"schema":REQUEST_SCHEMA,"reserve_b64":cec_api::encode(&reserve.encode().unwrap())})).unwrap();
        let nonce = [7; 32];
        for valid in [true, false] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let retained = request.clone();
            let worker = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(3);
                let observed = read_frame(&mut server, deadline).unwrap();
                assert_eq!(observed, retained);
                let mut digest: Id = Sha256::digest(&observed).into();
                if !valid {
                    digest[0] ^= 1;
                }
                let reply = cj::encode(
                    &json!({"schema":RELEASE_SCHEMA,"nonce_hex":hex::encode(nonce),
                    "request_sha256_hex":hex::encode(digest)}),
                )
                .unwrap();
                write_frame(&mut server, &reply, deadline).unwrap();
            });
            let state = Mutex::new(None);
            let digest: Id = Sha256::digest(&request).into();
            let result = once(&state, digest, || {
                exchange(
                    &mut client,
                    &request,
                    nonce,
                    Instant::now() + Duration::from_secs(3),
                )
            });
            worker.join().unwrap();
            assert_eq!(result.is_ok(), valid);
            assert_eq!(
                once(&state, digest, || panic!("original cannot reconnect")),
                result
            );
            assert_eq!(
                once(&state, [88; 32], || panic!("replacement cannot reconnect")),
                Err(Code::RecoveryGuarded)
            );
        }
        // Socket metadata rejects ordinary files without contacting them.
        let root = std::env::temp_dir().join(format!("cec-s18-hold-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let socket = root.join("hook.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(private_socket(&socket, rustix::process::geteuid().as_raw()).is_ok());
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(private_socket(&socket, rustix::process::geteuid().as_raw()).is_err());
        drop(listener);
        fs::remove_file(&socket).unwrap();
        fs::write(&socket, b"not a socket").unwrap();
        assert!(private_socket(&socket, rustix::process::geteuid().as_raw()).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
