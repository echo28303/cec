//! Linux IPC codec for the enrolled app protocol. The host owns grant decisions.

use crate::runtime_ipc::{
    IpcError, authenticate, connect_before, read_frame_before, write_frame_guarded_before,
};
use cec_core::local_socket::PinnedSocketPath;
use cec_crypto::pndr_contacts::OBJECT_CAP;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Metadata, Permissions},
    io::{self, Write},
    net::Shutdown,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const VERSION: u8 = 1;
const CONTROL_CAP: usize = 1024;
// The receiver is a JSON byte array, with at most four bytes per input byte.
const COMMAND_CAP: usize = 4 * OBJECT_CAP + CONTROL_CAP;
const EXCHANGE_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Ready,
    DraftStatus {
        request_id: [u8; 32],
    },
    CreateDraft {
        request_id: [u8; 32],
        receiver: Vec<u8>,
        asset: [u8; 32],
        #[serde(with = "crate::pndr_api::atomic_note")]
        atoms: u64,
    },
}

impl Request {
    fn validate(&self) -> io::Result<()> {
        match self {
            Self::Ready => Ok(()),
            Self::DraftStatus { request_id } if *request_id != [0; 32] => Ok(()),
            Self::CreateDraft {
                request_id,
                receiver,
                atoms,
                ..
            } if *request_id != [0; 32] && *atoms != 0 && receiver.len() <= OBJECT_CAP => Ok(()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Ready,
    DraftAccepted { id: [u8; 32], revision: [u8; 32] },
    DraftUnknown,
    Denied,
    DraftOccupied,
    RequestConflict,
    ReceiverUpdateRequired,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame<T> {
    version: u8,
    payload: T,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    key: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Offer {
    Challenge { nonce: [u8; 32], binding: [u8; 32] },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    request: Request,
    signature: String,
}

fn encode(value: &impl Serialize) -> io::Result<Vec<u8>> {
    serde_json::to_vec(&Frame {
        version: VERSION,
        payload: value,
    })
    .map_err(|_| io::ErrorKind::InvalidData.into())
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> io::Result<T> {
    let frame: Frame<T> = serde_json::from_slice(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    if frame.version != VERSION || encode(&frame.payload)? != bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(frame.payload)
}

/// Stable digest of the exact versioned request. The fresh challenge affects
/// the signature, while retries preserve this digest for original lookup.
pub fn request_digest(request: &Request) -> io::Result<[u8; 32]> {
    request.validate()?;
    Ok(digest(b"CEC_LOCAL_APP_REQUEST_V1\0", &[&encode(request)?]))
}

/// Display fingerprint for the exact 32-byte enrolled application public key.
pub fn fingerprint(key: [u8; 32]) -> [u8; 32] {
    digest(b"CEC_LOCAL_APP_KEY_V1\0", &[&key])
}

fn digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

fn signed_digest(
    key: &[u8; 32],
    nonce: &[u8; 32],
    binding: &[u8; 32],
    request: &[u8; 32],
) -> [u8; 32] {
    digest(
        b"CEC_LOCAL_APP_SIGNED_COMMAND\0",
        &[&[VERSION], key, nonce, binding, request],
    )
}

fn verifying_key(bytes: &[u8; 32]) -> io::Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| io::ErrorKind::PermissionDenied)?;
    if key.is_weak() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(key)
}

fn io_error(error: IpcError) -> io::Error {
    match error {
        IpcError::InvalidPath | IpcError::Permissions | IpcError::Peer => {
            io::ErrorKind::PermissionDenied
        }
        IpcError::InvalidFrame => io::ErrorKind::InvalidData,
        _ => io::ErrorKind::ConnectionAborted,
    }
    .into()
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no memory effects.
    unsafe { libc::geteuid() }
}

#[derive(PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

impl From<&Metadata> for FileIdentity {
    fn from(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

struct FreshDirectory {
    path: PathBuf,
    identity: FileIdentity,
}

impl FreshDirectory {
    fn for_endpoint(endpoint: &Path) -> io::Result<Self> {
        let bytes = endpoint.as_os_str().as_bytes();
        if !endpoint.is_absolute()
            || bytes.contains(&0)
            || bytes[1..]
                .split(|byte| *byte == b'/')
                .any(|part| part.is_empty() || part == b"." || part == b"..")
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path = endpoint.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let base = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        if fs::canonicalize(base)?.as_os_str() != base.as_os_str() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::DirBuilder::new().mode(0o700).create(path)?;
        let created = Self {
            path: path.into(),
            identity: FileIdentity::from(&fs::symlink_metadata(path)?),
        };
        created.check_current()?;
        Ok(created)
    }

    fn matches(&self, metadata: &Metadata) -> bool {
        metadata.is_dir()
            && metadata.uid() == uid()
            && FileIdentity::from(metadata) == self.identity
    }

    fn check_current(&self) -> io::Result<()> {
        let metadata = fs::symlink_metadata(&self.path)?;
        if !self.matches(&metadata) || metadata.mode() & 0o7777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

impl Drop for FreshDirectory {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|metadata| self.matches(&metadata)) {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

struct SocketPath {
    address: PinnedSocketPath,
    identity: FileIdentity,
}

impl SocketPath {
    fn new(address: PinnedSocketPath) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(address.kernel_path())?;
        if !metadata.file_type().is_socket() || metadata.uid() != uid() || metadata.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            address,
            identity: FileIdentity::from(&metadata),
        })
    }

    fn matches(&self, metadata: &Metadata) -> bool {
        metadata.file_type().is_socket()
            && metadata.uid() == uid()
            && FileIdentity::from(metadata) == self.identity
    }

    fn check_current(&self) -> io::Result<()> {
        self.address.check_current()?;
        let metadata = fs::symlink_metadata(self.address.kernel_path())?;
        if !self.matches(&metadata) || metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn remove_owned(&self) {
        let kernel = self.address.kernel_path();
        if fs::symlink_metadata(kernel).is_ok_and(|metadata| self.matches(&metadata)) {
            let _ = fs::remove_file(kernel);
        }
    }
}

pub(super) struct LocalAppEndpoint {
    listener: UnixListener,
    socket: Arc<SocketPath>,
    accepted: Arc<AtomicBool>,
    _directory: FreshDirectory,
}

impl LocalAppEndpoint {
    pub(super) fn bind(endpoint: &Path) -> io::Result<Self> {
        let directory = FreshDirectory::for_endpoint(endpoint)?;
        let address = PinnedSocketPath::new(endpoint)?;
        directory.check_current()?;
        let listener = UnixListener::bind(address.kernel_path())?;
        let owned = Self {
            listener,
            socket: Arc::new(SocketPath::new(address)?),
            accepted: Arc::new(AtomicBool::new(false)),
            _directory: directory,
        };
        fs::set_permissions(
            owned.socket.address.kernel_path(),
            Permissions::from_mode(0o600),
        )?;
        owned.listener.set_nonblocking(true)?;
        owned.check_current()?;
        Ok(owned)
    }

    pub(super) fn check_current(&self) -> io::Result<()> {
        self.socket.check_current()
    }

    pub(super) fn accept(&self) -> io::Result<Option<Incoming>> {
        self.check_current()?;
        if self.accepted.swap(true, Ordering::AcqRel) {
            return Ok(None);
        }
        let permit = AcceptPermit(Arc::clone(&self.accepted));
        let (stream, _) = match self.listener.accept() {
            Ok(accepted) => accepted,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error),
        };
        let deadline = Instant::now() + EXCHANGE_WAIT;
        authenticate(&stream).map_err(io_error)?;
        self.check_current()?;
        Ok(Some(Incoming(Exchange {
            stream,
            socket: Arc::clone(&self.socket),
            deadline,
            _permit: Some(permit),
        })))
    }
}

impl Drop for LocalAppEndpoint {
    fn drop(&mut self) {
        self.socket.remove_owned();
    }
}

struct AcceptPermit(Arc<AtomicBool>);

impl Drop for AcceptPermit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Exchange {
    stream: UnixStream,
    socket: Arc<SocketPath>,
    deadline: Instant,
    _permit: Option<AcceptPermit>,
}

impl Exchange {
    fn send(&mut self, value: &impl Serialize) -> io::Result<()> {
        let bytes = encode(value)?;
        write_frame_guarded_before(
            &mut self.stream,
            &bytes,
            &mut || {
                self.socket
                    .check_current()
                    .map_err(|_| IpcError::Permissions)
            },
            Some(self.deadline),
        )
        .map_err(io_error)
    }

    fn send_once(&mut self, value: &impl Serialize) -> io::Result<()> {
        let body = encode(value)?;
        if body.is_empty() || body.len() > CONTROL_CAP {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut frame = [0; 4 + CONTROL_CAP];
        let size = 4 + body.len();
        frame[..4].copy_from_slice(&(body.len() as u32).to_be_bytes());
        frame[4..size].copy_from_slice(&body);

        self.stream.set_nonblocking(true)?;
        self.check_current()?;
        if self.stream.write(&frame[..size])? != size {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.stream.set_nonblocking(false)
    }

    fn check_current(&self) -> io::Result<()> {
        self.socket.check_current()?;
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    fn read<T: DeserializeOwned + Serialize>(&mut self, cap: usize, eof: bool) -> io::Result<T> {
        let bytes =
            read_frame_before(&mut self.stream, cap, eof, self.deadline).map_err(io_error)?;
        decode(&bytes)
    }
}

pub(super) struct Incoming(Exchange);

impl Incoming {
    pub(super) fn interrupt_handle(&self) -> io::Result<UnixStream> {
        self.0.stream.try_clone()
    }

    pub(super) fn hello(mut self) -> io::Result<Connection> {
        let hello: Hello = self.0.read(CONTROL_CAP, false)?;
        let key = verifying_key(&hello.key)?;
        Ok(Connection {
            exchange: self.0,
            key,
        })
    }
}

pub(super) struct Connection {
    exchange: Exchange,
    key: VerifyingKey,
}

impl Connection {
    pub(super) fn key(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub(super) fn challenge(mut self, host_binding: [u8; 32]) -> io::Result<Challenged> {
        let mut entropy = [[0; 32]; 2];
        OsRng
            .try_fill_bytes(entropy.as_flattened_mut())
            .map_err(|_| io::ErrorKind::Other)?;
        let [nonce, blinder] = entropy;
        // Keep the blinder private so an app cannot test guessed host bindings.
        let binding = digest(
            b"CEC_LOCAL_APP_BINDING_V1\0",
            &[&self.key(), &nonce, &blinder, &host_binding],
        );
        self.exchange
            .send_once(&Offer::Challenge { nonce, binding })?;
        Ok(Challenged {
            connection: self,
            nonce,
            binding,
        })
    }

    pub(super) fn check_current(&self) -> io::Result<()> {
        self.exchange.check_current()
    }

    /// Publish once under the host's authorization lease without waiting on
    /// a peer. A short write closes the exchange without a complete reply.
    pub(super) fn reply(mut self, reply: &Reply) -> io::Result<()> {
        self.exchange.send_once(reply)?;
        self.exchange.stream.shutdown(Shutdown::Write)
    }
}

pub(super) struct Challenged {
    connection: Connection,
    nonce: [u8; 32],
    binding: [u8; 32],
}

impl Challenged {
    pub(super) fn authenticate(mut self) -> io::Result<(Connection, Request, [u8; 32])> {
        let command: Command = self.connection.exchange.read(COMMAND_CAP, true)?;
        let request_hash = request_digest(&command.request)?;
        let mut signature = [0; 64];
        hex::decode_to_slice(&command.signature, &mut signature)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if hex::encode(signature) != command.signature {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.connection
            .key
            .verify_strict(
                &signed_digest(
                    &self.connection.key(),
                    &self.nonce,
                    &self.binding,
                    &request_hash,
                ),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        self.connection.check_current()?;
        Ok((self.connection, command.request, request_hash))
    }
}

/// An app connected to the selected private socket that has sent its public key.
pub struct ClientHandshake {
    exchange: Exchange,
    key: [u8; 32],
}

impl ClientHandshake {
    pub fn connect(endpoint: &Path, key: [u8; 32]) -> io::Result<Self> {
        verifying_key(&key)?;
        let deadline = Instant::now() + EXCHANGE_WAIT;
        let address = PinnedSocketPath::new(endpoint)?;
        let socket = Arc::new(SocketPath::new(address)?);
        socket.check_current()?;
        let (stream, connected) = connect_before(endpoint, Some(deadline)).map_err(io_error)?;
        let connected = SocketPath::new(connected)?;
        if socket.identity != connected.identity {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        socket.check_current()?;
        authenticate(&stream).map_err(io_error)?;
        let mut exchange = Exchange {
            stream,
            socket,
            deadline,
            _permit: None,
        };
        exchange.send(&Hello { key })?;
        Ok(Self { exchange, key })
    }

    pub fn challenge(mut self) -> io::Result<ClientAuthorization> {
        let Offer::Challenge { nonce, binding } = self.exchange.read(CONTROL_CAP, false)?;
        Ok(ClientAuthorization {
            exchange: self.exchange,
            key: self.key,
            nonce,
            binding,
        })
    }
}

/// An app holding a challenge for one signed request on this connection.
pub struct ClientAuthorization {
    exchange: Exchange,
    key: [u8; 32],
    nonce: [u8; 32],
    binding: [u8; 32],
}

impl ClientAuthorization {
    pub fn send(mut self, key: &SigningKey, request: &Request) -> io::Result<ClientResponse> {
        if self.key != key.verifying_key().to_bytes() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let request_hash = request_digest(request)?;
        let signature = key.sign(&signed_digest(
            &self.key,
            &self.nonce,
            &self.binding,
            &request_hash,
        ));
        self.exchange.send(&Command {
            request: request.clone(),
            signature: hex::encode(signature.to_bytes()),
        })?;
        self.exchange.stream.shutdown(Shutdown::Write)?;
        Ok(ClientResponse(self.exchange))
    }
}

/// A sent request with one bounded reply available on the same connection.
pub struct ClientResponse(Exchange);

impl ClientResponse {
    pub fn reply(mut self) -> io::Result<Reply> {
        self.0.read(CONTROL_CAP, true)
    }
}

pub fn round_trip(endpoint: &Path, key: &SigningKey, request: &Request) -> io::Result<Reply> {
    ClientHandshake::connect(endpoint, key.verifying_key().to_bytes())?
        .challenge()?
        .send(key, request)?
        .reply()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn wire_decodes_only_the_exact_versioned_request() {
        let canonical = encode(&Request::Ready).unwrap();
        assert!(matches!(decode(&canonical), Ok(Request::Ready)));
        let refused = [
            br#" {"version":1,"payload":{"type":"ready"}}"#.as_slice(),
            br#"{"version":2,"payload":{"type":"ready"}}"#,
            br#"{"version":1,"extra":0,"payload":{"type":"ready"}}"#,
            br#"{"version":1,"payload":{"type":"ready","extra":0}}"#,
            br#"{"version":1,"payload":{"type":"ready","type":"ready"}}"#,
            br#"{"version":1,"payload":{"type":"submit"}}"#,
            br#"{"payload":{"type":"ready"},"version":1}"#,
        ];
        for bytes in refused {
            assert!(decode::<Request>(bytes).is_err());
        }
    }

    #[test]
    fn wire_digest_binds_amount_and_rejects_over_bound_receiver() {
        let request = |receiver, atoms| Request::CreateDraft {
            request_id: [3; 32],
            receiver,
            asset: [255; 32],
            atoms,
        };
        let first = request(vec![255; OBJECT_CAP], 41);
        assert!(encode(&first).unwrap().len() < COMMAND_CAP);
        assert_ne!(
            request_digest(&first).unwrap(),
            request_digest(&request(vec![255; OBJECT_CAP], 42)).unwrap()
        );
        assert!(request_digest(&request(vec![255; OBJECT_CAP + 1], 41)).is_err());
        assert!(request_digest(&request(vec![255; OBJECT_CAP], 0)).is_err());
        let largest = request(vec![], u64::MAX);
        let canonical = String::from_utf8(encode(&largest).unwrap()).unwrap();
        assert!(decode::<Request>(canonical.as_bytes()).is_ok());
        for invalid in [
            r#""atoms":18446744073709551615"#,
            r#""atoms":"18446744073709551616""#,
            r#""atoms":"01""#,
        ] {
            let alternate = canonical.replace(r#""atoms":"18446744073709551615""#, invalid);
            assert_ne!(canonical, alternate);
            assert!(decode::<Request>(alternate.as_bytes()).is_err());
        }
    }

    #[test]
    fn wire_challenge_signature_binds_key_request_nonce_and_context() {
        let owner = SigningKey::from_bytes(&[41; 32]);
        let outsider = SigningKey::from_bytes(&[42; 32]);
        let verifier = owner.verifying_key();
        let key = verifier.to_bytes();
        let nonce = [5; 32];
        let context = [6; 32];
        let request = request_digest(&Request::Ready).unwrap();
        let message = signed_digest(&key, &nonce, &context, &request);
        let proof = owner.sign(&message);
        assert!(verifier.verify_strict(&message, &proof).is_ok());
        assert!(
            verifier
                .verify_strict(&message, &outsider.sign(&message))
                .is_err()
        );
        for other in [
            signed_digest(
                &outsider.verifying_key().to_bytes(),
                &nonce,
                &context,
                &request,
            ),
            signed_digest(&key, &[7; 32], &context, &request),
            signed_digest(&key, &nonce, &[7; 32], &request),
            signed_digest(
                &key,
                &nonce,
                &context,
                &request_digest(&Request::DraftStatus {
                    request_id: [3; 32],
                })
                .unwrap(),
            ),
        ] {
            assert!(verifier.verify_strict(&other, &proof).is_err());
        }
        assert!(verifying_key(&[0; 32]).is_err());
    }

    struct FixtureDirectory(PathBuf);

    impl FixtureDirectory {
        fn new() -> Self {
            let mut random = [0; 16];
            OsRng.fill_bytes(&mut random);
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let path = base.join(format!("cec-allowed-app-{}", hex::encode(random)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn wire_unix_exchange_checks_fresh_private_socket_and_cleans_up() {
        let root = FixtureDirectory::new();
        let private = root.0.join("endpoint");
        let path = private.join("apps.sock");
        let endpoint = LocalAppEndpoint::bind(&path).unwrap();
        assert!(LocalAppEndpoint::bind(&path).is_err());
        assert_eq!(
            fs::symlink_metadata(&private).unwrap().mode() & 0o7777,
            0o700
        );
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);

        let key = SigningKey::from_bytes(&[41; 32]);
        let expected_key = key.verifying_key().to_bytes();
        let caller = path.clone();
        let client = thread::spawn(move || round_trip(&caller, &key, &Request::Ready));
        let deadline = Instant::now() + EXCHANGE_WAIT;
        let accepted = loop {
            if let Some(incoming) = endpoint.accept().unwrap() {
                break incoming.hello().unwrap();
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        };
        let waiting = UnixStream::connect(&path).unwrap();
        assert!(endpoint.accept().unwrap().is_none());
        assert_eq!(accepted.key(), expected_key);
        let (authenticated, request, observed_digest) =
            accepted.challenge([7; 32]).unwrap().authenticate().unwrap();
        assert!(matches!(request, Request::Ready));
        assert_eq!(observed_digest, request_digest(&Request::Ready).unwrap());
        authenticated.reply(&Reply::Ready).unwrap();
        assert_eq!(client.join().unwrap().unwrap(), Reply::Ready);
        assert!(endpoint.accept().unwrap().is_some());
        drop(waiting);
        drop(endpoint);
        assert!(!private.exists());
    }

    #[test]
    fn wire_socket_replacement_denies_and_cleanup_preserves_substitute() {
        let root = FixtureDirectory::new();
        let private = root.0.join("endpoint");
        let path = private.join("apps.sock");
        let endpoint = LocalAppEndpoint::bind(&path).unwrap();
        let key = SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes();
        fs::set_permissions(&private, Permissions::from_mode(0o750)).unwrap();
        assert!(endpoint.accept().is_err());
        assert!(ClientHandshake::connect(&path, key).is_err());
        fs::set_permissions(&private, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o660)).unwrap();
        assert!(endpoint.accept().is_err());
        assert!(ClientHandshake::connect(&path, key).is_err());
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        endpoint.check_current().unwrap();
        let moved = root.0.join("moved");
        fs::rename(&private, &moved).unwrap();
        fs::DirBuilder::new().mode(0o700).create(&private).unwrap();
        let substitute = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        assert!(endpoint.check_current().is_err());
        assert!(endpoint.accept().is_err());
        drop(endpoint);
        assert!(path.exists());
        assert!(!moved.join("apps.sock").exists());
        drop(substitute);
    }
}
