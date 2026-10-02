//! Ordinary TCP regressions for the actual sequential connection handler.
//! No engine, cryptographic fixture, or production application substitute.
use super::*;
use std::{
    net::Shutdown,
    sync::{Condvar, Mutex, mpsc},
};
use tendermint_proto::v0_38::abci::{RequestEcho, ResponseEcho, ResponseFlush};

const DEADLINE: Duration = Duration::from_secs(5);
// Canonical native protobufs, including the outer unsigned-varint length.
const FIRST: &[u8] = b"\x09\x0a\x07\x0a\x05first";
const SECOND: &[u8] = b"\x0a\x0a\x08\x0a\x06second";
const THIRD: &[u8] = b"\x09\x0a\x07\x0a\x05third";
const AFTER: &[u8] = b"\x09\x0a\x07\x0a\x05after";
const OTHER: &[u8] = b"\x09\x0a\x07\x0a\x05other";
const FLUSH: &[u8] = b"\x02\x12\x00";

#[derive(Default)]
struct State {
    trace: Vec<String>,
    release_first: bool,
}
struct Shared {
    state: Mutex<State>,
    released: Condvar,
    entered: mpsc::Sender<()>,
}
#[derive(Clone)]
struct OrderedApplication(Arc<Shared>);
impl OrderedApplication {
    fn new() -> (Self, mpsc::Receiver<()>) {
        let (entered, receiver) = mpsc::channel();
        (
            Self(Arc::new(Shared {
                state: Mutex::default(),
                released: Condvar::new(),
                entered,
            })),
            receiver,
        )
    }
    fn release(&self) {
        self.0.state.lock().unwrap().release_first = true;
        self.0.released.notify_all();
    }
    fn trace(&self) -> Vec<String> {
        self.0.state.lock().unwrap().trace.clone()
    }
}
impl Application for OrderedApplication {
    fn echo(&self, request: RequestEcho) -> ResponseEcho {
        let mut state = self.0.state.lock().unwrap();
        state.trace.push(format!("begin:{}", request.message));
        if request.message == "first" {
            self.0.entered.send(()).unwrap();
            let deadline = Instant::now() + DEADLINE;
            while !state.release_first {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .expect("first callback release deadline");
                let (next, timeout) = self.0.released.wait_timeout(state, remaining).unwrap();
                state = next;
                assert!(
                    !timeout.timed_out() || state.release_first,
                    "first callback release deadline"
                );
            }
        }
        state.trace.push(format!("end:{}", request.message));
        ResponseEcho {
            message: request.message,
        }
    }
    fn flush(&self) -> ResponseFlush {
        self.0.state.lock().unwrap().trace.push("flush".into());
        ResponseFlush {}
    }
}

struct Connection {
    client: Option<TcpStream>,
    server_shutdown: TcpStream,
    done: mpsc::Receiver<io::Result<()>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Connection {
    fn new(app: OrderedApplication) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_read_timeout(Some(DEADLINE)).unwrap();
        client.set_write_timeout(Some(DEADLINE)).unwrap();
        let (server, _) = listener.accept().unwrap();
        let server_shutdown = server.try_clone().unwrap();
        let (sender, done) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = handle_client(
                server,
                app,
                TransportLimits {
                    partial_frame_timeout: DEADLINE,
                    write_timeout: DEADLINE,
                    ..TransportLimits::default()
                },
            );
            let _ = sender.send(result);
        });
        Self {
            client: Some(client),
            server_shutdown,
            done,
            worker: Some(worker),
        }
    }
    fn send(&mut self, frames: &[&[u8]]) {
        // A single write pipelines already complete requests. The transport
        // must preserve callback and response order, including repeated types.
        self.client
            .as_mut()
            .expect("open client")
            .write_all(&frames.concat())
            .unwrap();
    }
    fn response(&mut self) -> response::Value {
        let mut length = 0_u64;
        for index in 0..10 {
            let mut byte = [0];
            self.client
                .as_mut()
                .expect("open client")
                .read_exact(&mut byte)
                .unwrap();
            assert!(index != 9 || byte[0] <= 1, "bounded response varint");
            length |= u64::from(byte[0] & 0x7f) << (7 * index);
            if byte[0] & 0x80 == 0 {
                assert!(index == 0 || byte[0] != 0, "canonical response varint");
                assert!(
                    length <= MAX_ABCI_FRAME_BYTES as u64,
                    "bounded response frame"
                );
                let mut body = vec![0; length as usize];
                self.client
                    .as_mut()
                    .expect("open client")
                    .read_exact(&mut body)
                    .unwrap();
                let response = Response::decode(body.as_slice()).unwrap();
                assert_eq!(
                    response.encode_to_vec(),
                    body,
                    "canonical response protobuf"
                );
                return response.value.expect("response variant");
            }
        }
        panic!("unterminated response varint");
    }
    fn echo(&mut self, expected: &str) {
        match self.response() {
            response::Value::Echo(value) => assert_eq!(value.message, expected),
            _ => panic!("expected echo response in FIFO position"),
        }
    }
    fn flush(&mut self) {
        assert!(
            matches!(self.response(), response::Value::Flush(_)),
            "expected Flush boundary"
        );
    }
    fn finish(&mut self) {
        self.client
            .take()
            .expect("open client")
            .shutdown(Shutdown::Both)
            .unwrap();
        self.done
            .recv_timeout(DEADLINE)
            .expect("connection handler completion")
            .unwrap();
        self.worker.take().unwrap().join().unwrap();
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        // Ensure an assertion failure cannot leave an idle owned handler behind.
        // Blocked test callbacks have their own finite condition-variable deadline.
        if let Some(client) = self.client.take() {
            let _ = client.shutdown(Shutdown::Both);
        }
        let _ = self.server_shutdown.shutdown(Shutdown::Both);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn socket_fifo_repeated_requests_and_flush_boundary() {
    for (name, frame) in [
        ("first", FIRST),
        ("second", SECOND),
        ("third", THIRD),
        ("after", AFTER),
        ("other", OTHER),
    ] {
        let expected = Request {
            value: Some(request::Value::Echo(RequestEcho {
                message: name.into(),
            })),
        };
        assert_eq!(expected.encode_length_delimited_to_vec(), frame);
    }
    assert_eq!(
        Request {
            value: Some(request::Value::Flush(Default::default()))
        }
        .encode_length_delimited_to_vec(),
        FLUSH
    );
    let (app, entered) = OrderedApplication::new();
    let mut connection = Connection::new(app.clone());
    connection.send(&[FIRST, SECOND, THIRD, FLUSH, AFTER, FLUSH]);
    entered
        .recv_timeout(DEADLINE)
        .expect("first callback entered");
    assert_eq!(app.trace(), ["begin:first"]);
    app.release();
    connection.echo("first");
    connection.echo("second");
    connection.echo("third");
    connection.flush();
    connection.echo("after");
    connection.flush();
    assert_eq!(
        app.trace(),
        [
            "begin:first",
            "end:first",
            "begin:second",
            "end:second",
            "begin:third",
            "end:third",
            "flush",
            "begin:after",
            "end:after",
            "flush"
        ]
    );
    connection.finish();
}

#[test]
fn independent_socket_progresses_while_another_callback_is_pending() {
    let (app, entered) = OrderedApplication::new();
    let mut blocked = Connection::new(app.clone());
    blocked.send(&[FIRST, FLUSH]);
    entered
        .recv_timeout(DEADLINE)
        .expect("blocked connection entered callback");
    let mut independent = Connection::new(app.clone());
    independent.send(&[OTHER, FLUSH]);
    independent.echo("other");
    independent.flush();
    assert_eq!(
        app.trace(),
        ["begin:first", "begin:other", "end:other", "flush"]
    );
    independent.finish();
    app.release();
    blocked.echo("first");
    blocked.flush();
    blocked.finish();
    assert_eq!(
        app.trace(),
        [
            "begin:first",
            "begin:other",
            "end:other",
            "flush",
            "end:first",
            "flush"
        ]
    );
}

#[test]
fn closed_socket_completes_already_dispatched_callback_and_reaps_handler() {
    let (app, entered) = OrderedApplication::new();
    let mut connection = Connection::new(app.clone());
    connection.send(&[FIRST]);
    entered
        .recv_timeout(DEADLINE)
        .expect("callback pending before client close");
    // Close without an ABCI Flush or waiting for the pending response.
    drop(connection.client.take().expect("open client"));
    assert_eq!(app.trace(), ["begin:first"]);
    app.release();
    // A peer close can race with the response write: either clean EOF or a
    // socket error is valid. The already-dispatched callback must finish once.
    let _ = connection
        .done
        .recv_timeout(DEADLINE)
        .expect("closed handler completion");
    connection.worker.take().unwrap().join().unwrap();
    assert_eq!(app.trace(), ["begin:first", "end:first"]);
    let mut empty = Connection::new(app.clone());
    empty.finish();
    assert_eq!(app.trace(), ["begin:first", "end:first"]);
}
