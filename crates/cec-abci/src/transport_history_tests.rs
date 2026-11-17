//! Exercises the actual socket dispatcher, rather than a stand-alone driver.
use super::*;
use std::sync::{Mutex, mpsc};
use tendermint_proto::v0_38::abci::{RequestCheckTx, ResponseCheckTx, ResponseFlush};

const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Clone)]
struct CheckedApplication {
    trace: Arc<Mutex<Vec<&'static str>>>,
    entered: mpsc::SyncSender<()>,
    cancel: bool,
}
impl Application for CheckedApplication {
    fn check_tx(&self, _: RequestCheckTx) -> ResponseCheckTx {
        self.trace.lock().unwrap().push("begin");
        self.entered.send(()).unwrap();
        if self.cancel {
            let deadline = Instant::now() + DEADLINE;
            loop {
                assert!(
                    Instant::now() < deadline,
                    "transport must cancel its worker"
                );
                if cec_ledger::history_work::checkpoint().is_err() {
                    break;
                }
            }
            assert!(cec_ledger::history_work::before_effect().is_err());
            self.trace.lock().unwrap().push("cancelled");
            return ResponseCheckTx::default();
        }
        for _ in 0..3 {
            cec_ledger::history_work::checkpoint().unwrap();
            self.trace.lock().unwrap().push("chunk");
        }
        cec_ledger::history_work::before_effect().unwrap();
        self.trace.lock().unwrap().push("effect");
        ResponseCheckTx {
            code: 73,
            ..Default::default()
        }
    }
    fn flush(&self) -> ResponseFlush {
        self.trace.lock().unwrap().push("flush");
        ResponseFlush {}
    }
}

fn response(stream: &mut TcpStream) -> response::Value {
    let mut length = 0usize;
    for index in 0..4 {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        length |= usize::from(byte[0] & 0x7f) << (index * 7);
        if byte[0] & 0x80 == 0 {
            assert!(length <= MAX_ABCI_FRAME_BYTES);
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            return Response::decode(body.as_slice()).unwrap().value.unwrap();
        }
    }
    panic!("bounded response length");
}

fn connection(
    cancel: bool,
) -> (
    TcpStream,
    CheckedApplication,
    mpsc::Receiver<()>,
    Arc<AtomicBool>,
    mpsc::Receiver<io::Result<()>>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.set_read_timeout(Some(DEADLINE)).unwrap();
    client.set_write_timeout(Some(DEADLINE)).unwrap();
    let (server, _) = listener.accept().unwrap();
    let (entered, observed) = mpsc::sync_channel(1);
    let app = CheckedApplication {
        trace: Arc::default(),
        entered,
        cancel,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let controlled = stop.clone();
    let worker_app = app.clone();
    let (finished, done) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        let result =
            handle_client_controlled(server, worker_app, TransportLimits::default(), &controlled);
        let _ = finished.send(result);
    });
    (client, app, observed, stop, done, worker)
}

#[test]
fn pending_history_socket_progresses_and_preserves_fifo_reply() {
    let (mut client, app, entered, _stop, done, worker) = connection(false);
    let mut frames = Request {
        value: Some(request::Value::CheckTx(RequestCheckTx::default())),
    }
    .encode_length_delimited_to_vec();
    frames.extend(
        Request {
            value: Some(request::Value::Flush(Default::default())),
        }
        .encode_length_delimited_to_vec(),
    );
    client.write_all(&frames).unwrap();
    entered.recv_timeout(DEADLINE).unwrap();
    assert!(matches!(response(&mut client), response::Value::CheckTx(value) if value.code == 73));
    assert!(matches!(response(&mut client), response::Value::Flush(_)));
    assert_eq!(
        *app.trace.lock().unwrap(),
        ["begin", "chunk", "chunk", "chunk", "effect", "flush"]
    );
    client.shutdown(Shutdown::Both).unwrap();
    done.recv_timeout(DEADLINE).unwrap().unwrap();
    worker.join().unwrap();
}

#[test]
fn pending_history_socket_stop_cancels_before_effect_and_joins() {
    let (mut client, app, entered, stop, done, worker) = connection(true);
    client
        .write_all(
            &Request {
                value: Some(request::Value::CheckTx(RequestCheckTx::default())),
            }
            .encode_length_delimited_to_vec(),
        )
        .unwrap();
    entered.recv_timeout(DEADLINE).unwrap();
    stop.store(true, Ordering::Release);
    let error = done.recv_timeout(DEADLINE).unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    worker.join().unwrap();
    assert_eq!(*app.trace.lock().unwrap(), ["begin", "cancelled"]);
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert!(reply.is_empty(), "cancelled callback fabricated a reply");
}
