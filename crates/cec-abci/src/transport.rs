//! Bounded socket transport around the pinned upstream ABCI application trait.
//!
//! Upstream's `ServerBuilder::read_buf_size` limits each read, not the total
//! protobuf frame, and its dispatcher assumes a present request variant. This
//! transport validates both before invoking that dispatcher. It serves only the
//! loopback engine boundary and is unrelated to CEC peer/payment transport.

use prost::Message;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tendermint_abci::Application;
use tendermint_proto::v0_38::abci::{Request, Response, request, response};

pub const MAX_ABCI_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_ABCI_CONNECTIONS: usize = 8;

#[cfg(test)]
#[path = "transport_dispatch_tests.rs"]
mod genuine_dispatch_tests;

#[cfg(test)]
#[path = "transport_fifo_tests.rs"]
mod fifo_tests;

#[cfg(test)]
#[path = "transport_history_tests.rs"]
mod history_tests;

#[derive(Clone, Copy, Debug)]
pub struct TransportLimits {
    pub max_frame_bytes: usize,
    pub max_connections: usize,
    pub partial_frame_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for TransportLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: MAX_ABCI_FRAME_BYTES,
            max_connections: MAX_ABCI_CONNECTIONS,
            partial_frame_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
        }
    }
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn read_request(mut input: impl Read, maximum: usize) -> io::Result<Option<Request>> {
    let mut length = 0_u64;
    for index in 0..10 {
        let mut byte = [0_u8];
        match input.read_exact(&mut byte) {
            Err(error) if index == 0 && error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(None);
            }
            result => result?,
        }
        if index == 9 && byte[0] > 1 {
            return Err(invalid("overflowing ABCI length"));
        }
        length |= u64::from(byte[0] & 0x7f) << (index * 7);
        if byte[0] & 0x80 == 0 {
            if index > 0 && byte[0] == 0 {
                return Err(invalid("nonminimal ABCI length"));
            }
            let length = usize::try_from(length).map_err(|_| invalid("oversized ABCI length"))?;
            if length > maximum {
                return Err(invalid("ABCI frame exceeds limit"));
            }
            let mut body = vec![0_u8; length];
            input.read_exact(&mut body)?;
            let request =
                Request::decode(body.as_slice()).map_err(|_| invalid("invalid ABCI protobuf"))?;
            if request.value.is_none() {
                return Err(invalid("absent or unsupported ABCI request variant"));
            }
            return Ok(Some(request));
        }
    }
    Err(invalid("unterminated ABCI length"))
}

struct DeadlineReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "ABCI partial-frame deadline")
            })?;
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

fn read_socket_request(
    stream: &mut TcpStream,
    limits: TransportLimits,
) -> io::Result<Option<Request>> {
    // A quiet native query/mempool connection is healthy. Start the absolute
    // deadline only once a frame's first byte has actually arrived.
    stream.set_read_timeout(None)?;
    let mut first = [0_u8];
    match stream.read_exact(&mut first) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    let deadline = Instant::now()
        .checked_add(limits.partial_frame_timeout)
        .ok_or_else(|| invalid("invalid ABCI partial-frame duration"))?;
    let body = DeadlineReader { stream, deadline };
    read_request(first.as_slice().chain(body), limits.max_frame_bytes)
}

fn handle_client<App: Application>(
    stream: TcpStream,
    app: App,
    limits: TransportLimits,
) -> io::Result<()> {
    handle_client_controlled(stream, app, limits, &AtomicBool::new(false))
}

fn handle_client_controlled<App: Application>(
    mut stream: TcpStream,
    app: App,
    limits: TransportLimits,
    stop: &AtomicBool,
) -> io::Result<()> {
    stream.set_write_timeout(Some(limits.write_timeout))?;
    // One task per already-admitted connection, and one request at a time.
    // Together with the existing connection limit this bounds owned workers;
    // there is no separate unbounded job queue or thread per offered request.
    let executor = cec_ledger::history_work::Executor::new(1)?;
    while let Some(request) = read_socket_request(&mut stream, limits)? {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let response = if matches!(
            &request.value,
            Some(
                request::Value::CheckTx(_)
                    | request::Value::PrepareProposal(_)
                    | request::Value::ProcessProposal(_)
                    | request::Value::FinalizeBlock(_)
            )
        ) {
            let worker_app = app.clone();
            let mut pending = executor.start(move || dispatch(&worker_app, request))?;
            loop {
                if stop.load(Ordering::Acquire) {
                    // A true return proves cancellation preceded canonical
                    // effects. Otherwise Drop joins the same original work;
                    // a disappeared reply never releases inputs or authority.
                    pending.cancel();
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "ABCI pending callback stopped",
                    ));
                }
                match pending.poll() {
                    cec_ledger::history_work::Poll::Pending => {
                        pending.wait_for_progress(Duration::from_millis(20))
                    }
                    cec_ledger::history_work::Poll::Ready(result) => break result?,
                    cec_ledger::history_work::Poll::CancelledBeforeEffects => {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "ABCI pending callback cancelled before effects",
                        ));
                    }
                    cec_ledger::history_work::Poll::Failed => {
                        return Err(invalid("ABCI pending callback failed"));
                    }
                }
            }
        } else {
            dispatch(&app, request)?
        };
        if stop.load(Ordering::Acquire) {
            break;
        }
        let bytes = response.encode_length_delimited_to_vec();
        if bytes.len() > limits.max_frame_bytes {
            return Err(invalid("ABCI response exceeds limit"));
        }
        stream.write_all(&bytes)?;
        stream.flush()?;
    }
    Ok(())
}

fn dispatch<App: Application>(app: &App, request: Request) -> io::Result<Response> {
    use request::Value as Request;
    use response::Value as ResponseValue;
    let value = match request
        .value
        .ok_or_else(|| invalid("missing ABCI request"))?
    {
        Request::Echo(value) => ResponseValue::Echo(app.echo(value)),
        Request::Flush(_) => ResponseValue::Flush(app.flush()),
        Request::Info(value) => ResponseValue::Info(app.info(value)),
        Request::InitChain(value) => ResponseValue::InitChain(app.init_chain(value)),
        Request::Query(value) => ResponseValue::Query(app.query(value)),
        Request::CheckTx(value) => ResponseValue::CheckTx(app.check_tx(value)),
        Request::Commit(_) => ResponseValue::Commit(app.commit()),
        Request::ListSnapshots(_) => ResponseValue::ListSnapshots(app.list_snapshots()),
        Request::OfferSnapshot(value) => ResponseValue::OfferSnapshot(app.offer_snapshot(value)),
        Request::LoadSnapshotChunk(value) => {
            ResponseValue::LoadSnapshotChunk(app.load_snapshot_chunk(value))
        }
        Request::ApplySnapshotChunk(value) => {
            ResponseValue::ApplySnapshotChunk(app.apply_snapshot_chunk(value))
        }
        Request::PrepareProposal(value) => {
            ResponseValue::PrepareProposal(app.prepare_proposal(value))
        }
        Request::ProcessProposal(value) => {
            ResponseValue::ProcessProposal(app.process_proposal(value))
        }
        Request::ExtendVote(value) => ResponseValue::ExtendVote(app.extend_vote(value)),
        Request::VerifyVoteExtension(value) => {
            ResponseValue::VerifyVoteExtension(app.verify_vote_extension(value))
        }
        Request::FinalizeBlock(value) => ResponseValue::FinalizeBlock(app.finalize_block(value)),
    };
    Ok(Response { value: Some(value) })
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Owns the listener and every accepted client worker. Call only after the
/// native engine/guard has stopped: application callbacks remain available until then.
pub struct Server {
    stop: Arc<AtomicBool>,
    listener: Option<thread::JoinHandle<io::Result<()>>>,
}
impl Server {
    /// Stop admission, wake idle sockets, and join actual callbacks before returning.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }
    fn stop_and_join(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        match self.listener.take() {
            Some(listener) => listener
                .join()
                .map_err(|_| invalid("ABCI listener panicked"))?,
            None => Ok(()),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        // Error paths retain the same actual ownership contract as explicit stop.
        let _ = self.stop_and_join();
    }
}

pub fn start_loopback_with_limits<App: Application>(
    address: SocketAddr,
    app: App,
    limits: TransportLimits,
) -> io::Result<Server> {
    if !address.ip().is_loopback()
        || limits.max_frame_bytes == 0
        || limits.max_connections == 0
        || limits.partial_frame_timeout.is_zero()
        || limits.write_timeout.is_zero()
    {
        return Err(invalid("ABCI loopback/limits refused"));
    }
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let owner = thread::Builder::new()
        .name("cec-abci-listener".into())
        .spawn(move || {
            let mut clients: Vec<(TcpStream, thread::JoinHandle<()>)> = Vec::new();
            let mut failure = None;
            while !stopping.load(Ordering::Acquire) {
                let mut i = 0;
                while i < clients.len() {
                    if clients[i].1.is_finished() {
                        let (_, worker) = clients.swap_remove(i);
                        if worker.join().is_err() {
                            failure = Some(invalid("ABCI client panicked"));
                        }
                    } else {
                        i += 1;
                    }
                }
                match listener.accept() {
                    Ok((stream, _)) if clients.len() < limits.max_connections => {
                        let socket = match stream.try_clone() {
                            Ok(s) => s,
                            Err(e) => {
                                failure = Some(e);
                                break;
                            }
                        };
                        let app = app.clone();
                        let stop = stopping.clone();
                        match thread::Builder::new()
                            .name("cec-abci".into())
                            .spawn(move || {
                                let _ = handle_client_controlled(stream, app, limits, &stop);
                            }) {
                            Ok(worker) => clients.push((socket, worker)),
                            Err(e) => {
                                failure = Some(e);
                                break;
                            }
                        }
                    }
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => {
                        failure = Some(e);
                        break;
                    }
                }
            }
            stopping.store(true, Ordering::Release);
            drop(listener);
            for (socket, _) in &clients {
                let _ = socket.shutdown(Shutdown::Both);
            }
            for (_, worker) in clients {
                if worker.join().is_err() {
                    failure = Some(invalid("ABCI client panicked"));
                }
            }
            match failure {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })?;
    Ok(Server {
        stop,
        listener: Some(owner),
    })
}

pub fn serve_loopback<App: Application>(address: SocketAddr, app: App) -> io::Result<()> {
    serve_loopback_with_limits(address, app, TransportLimits::default())
}

pub fn serve_loopback_with_limits<App: Application>(
    address: SocketAddr,
    app: App,
    limits: TransportLimits,
) -> io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(invalid("ABCI must bind loopback"));
    }
    if limits.max_frame_bytes == 0
        || limits.max_connections == 0
        || limits.partial_frame_timeout.is_zero()
        || limits.write_timeout.is_zero()
    {
        return Err(invalid("ABCI limits must be positive"));
    }
    let listener = TcpListener::bind(address)?;
    let connections = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let stream = incoming?;
        if connections
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limits.max_connections).then_some(count + 1)
            })
            .is_err()
        {
            continue;
        }
        let guard = ConnectionGuard(Arc::clone(&connections));
        let app = app.clone();
        thread::Builder::new()
            .name("cec-abci".to_owned())
            .spawn(move || {
                let _guard = guard;
                // Hostile/closed connections receive no successful ABCI reply.
                // Raw request bytes are never included in logs.
                let _ = handle_client(stream, app, limits);
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tendermint_proto::v0_38::abci::{RequestInfo, request};

    #[test]
    fn exact_native_frame_round_trip() {
        let message = Request {
            value: Some(request::Value::Info(RequestInfo::default())),
        };
        assert_eq!(
            read_request(
                Cursor::new(message.encode_length_delimited_to_vec()),
                MAX_ABCI_FRAME_BYTES
            )
            .unwrap(),
            Some(message)
        );
        assert_eq!(
            read_request(Cursor::new(Vec::<u8>::new()), MAX_ABCI_FRAME_BYTES).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_lengths_before_payload_allocation() {
        for bytes in [
            vec![0xff; 10],
            vec![0x80, 0],
            vec![0x81],
            vec![0xff, 0xff, 0x7f],
        ] {
            assert!(read_request(Cursor::new(bytes), MAX_ABCI_FRAME_BYTES).is_err());
        }
    }

    #[test]
    fn rejects_empty_unknown_and_truncated_request() {
        for bytes in [vec![0], vec![2, 0xf8, 0x07], vec![10, 1]] {
            assert!(read_request(Cursor::new(bytes), MAX_ABCI_FRAME_BYTES).is_err());
        }
    }

    #[test]
    fn healthy_idle_socket_does_not_consume_partial_frame_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let limits = TransportLimits {
            partial_frame_timeout: Duration::from_millis(100),
            ..TransportLimits::default()
        };
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_socket_request(&mut stream, limits)
        });
        let mut client = TcpStream::connect(address).unwrap();
        thread::sleep(Duration::from_millis(250));
        let request = Request {
            value: Some(request::Value::Info(RequestInfo::default())),
        };
        client
            .write_all(&request.encode_length_delimited_to_vec())
            .unwrap();
        assert_eq!(server.join().unwrap().unwrap(), Some(request));
    }

    #[test]
    fn partial_socket_frame_deadline_expires_without_complete_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let limits = TransportLimits {
            partial_frame_timeout: Duration::from_millis(100),
            ..TransportLimits::default()
        };
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_socket_request(&mut stream, limits)
        });
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(&[0x80]).unwrap();
        let error = server.join().unwrap().unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
    }
    #[test]
    fn shutdown_joins_active_callback_closes_idle_clients_and_suppresses_late_reply() {
        use std::sync::{Barrier, atomic::AtomicBool};
        use tendermint_proto::v0_38::abci::{RequestEcho, ResponseEcho};
        #[derive(Clone)]
        struct BlockingEcho {
            entered: Arc<Barrier>,
            release: Arc<Barrier>,
            completed: Arc<AtomicBool>,
        }
        impl Application for BlockingEcho {
            fn echo(&self, request: RequestEcho) -> ResponseEcho {
                self.entered.wait();
                self.release.wait();
                self.completed.store(true, Ordering::Release);
                ResponseEcho {
                    message: request.message,
                }
            }
        }
        let reserve = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserve.local_addr().unwrap();
        drop(reserve);
        let app = BlockingEcho {
            entered: Arc::new(Barrier::new(2)),
            release: Arc::new(Barrier::new(2)),
            completed: Arc::new(AtomicBool::new(false)),
        };
        let server =
            start_loopback_with_limits(address, app.clone(), TransportLimits::default()).unwrap();
        let mut active = TcpStream::connect(address).unwrap();
        active
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let _idle = TcpStream::connect(address).unwrap();
        active
            .write_all(
                &Request {
                    value: Some(request::Value::Echo(RequestEcho {
                        message: "original".into(),
                    })),
                }
                .encode_length_delimited_to_vec(),
            )
            .unwrap();
        app.entered.wait();
        let stop = server.stop.clone();
        let joined = Arc::new(AtomicBool::new(false));
        let done = joined.clone();
        let shutdown = thread::spawn(move || {
            server.shutdown().unwrap();
            done.store(true, Ordering::Release);
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !stop.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(!joined.load(Ordering::Acquire));
        assert!(!app.completed.load(Ordering::Acquire));
        app.release.wait();
        shutdown.join().unwrap();
        assert!(app.completed.load(Ordering::Acquire));
        let mut response = Vec::new();
        active.read_to_end(&mut response).unwrap();
        assert!(response.is_empty(), "late worker reply emitted after stop");
        assert!(
            TcpListener::bind(address).is_ok(),
            "listener still owned after join"
        );
    }
}
