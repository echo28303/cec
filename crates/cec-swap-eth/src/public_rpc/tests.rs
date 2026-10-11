use super::*;
use serde_json::json;
use std::{
    net::TcpListener,
    thread::{self, JoinHandle},
    time::SystemTime,
};

fn read_request(stream: &mut impl Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut byte = [0];
    loop {
        let n = stream.read(&mut byte).unwrap();
        if n == 0 {
            return out;
        }
        out.push(byte[0]);
        if out.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let headers = std::str::from_utf8(&out).unwrap();
    let length: usize = headers
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .unwrap()
        .parse()
        .unwrap();
    let start = out.len();
    out.resize(start + length, 0);
    let mut read = 0;
    while read < length {
        let n = match stream.read(&mut out[start + read..]) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                0
            }
            Err(e) => panic!("fixture read error: {}", e.kind()),
        };
        if n == 0 {
            out.truncate(start + read);
            return out;
        }
        read += n;
    }
    out
}
fn request_body(request: &[u8]) -> &[u8] {
    let start = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    &request[start..]
}
fn response(value: Value) -> Vec<u8> {
    let body = json!({"jsonrpc":"2.0","id":1,"result":value}).to_string();
    frame(body.as_bytes())
}
fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}
fn fixture(response: Vec<u8>) -> (HttpTransport, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let request = read_request(&mut stream);
        let _ = stream.write_all(&response);
        request
    });
    let endpoint = Endpoint::validate(&format!("http://{address}/rpc"), address, None).unwrap();
    (
        HttpTransport::fixture(endpoint, rustls::RootCertStore::empty()),
        task,
    )
}
fn read_response(bytes: Vec<u8>, method: RpcMethod) -> Result<Value, RpcError> {
    let (rpc, task) = fixture(bytes);
    let result = rpc.read(method, json!([]));
    task.join().unwrap();
    result
}
static TEMP_ID: AtomicU64 = AtomicU64::new(0);
fn auth_file() -> std::path::PathBuf {
    use std::os::unix::fs::OpenOptionsExt;
    let path = std::env::temp_dir().join(format!(
        "cec-eth-transport-{}-{}",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(b"disposable-fixture-bearer").unwrap();
    path
}

#[test]
fn l06_http_tls_auth_endpoint_and_shipped_gate() {
    let address: SocketAddr = "127.0.0.1:1".parse().unwrap();
    for url in [
        "http://localhost:1/",
        "http://example.invalid:1/",
        "ftp://127.0.0.1:1/",
        "http://user:secret@127.0.0.1:1/",
        "http://127.0.0.1:1/?key=secret",
        "http://127.0.0.1:1/#secret",
        "http://127.0.0.2:1/",
        "http://127.0.0.1:2/",
        "http://2130706433:1/",
        "http://127.1:1/",
        "http://0x7f000001:1/",
        "http://@127.0.0.1:1/",
    ] {
        assert!(Endpoint::validate(url, address, None).is_err());
    }
    assert!(matches!(
        Endpoint::validate("https://example.invalid:1/", address, None),
        Err(RpcError::Authentication)
    ));
    let endpoint = Endpoint::validate("http://127.0.0.1:1/", address, None).unwrap();
    assert!(matches!(
        HttpTransport::new(endpoint, rustls::RootCertStore::empty()),
        Err(RpcError::PublicExecutionDisabled)
    ));
    assert_eq!(
        read_response(response(json!("0xaa36a7")), RpcMethod::ChainId),
        Ok(json!("0xaa36a7"))
    );
    let path = auth_file();
    assert!(Endpoint::validate("https://example.invalid:1/", address, Some(&path)).is_ok());
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Endpoint::validate("https://example.invalid:1/", address, Some(&path)),
        Err(RpcError::Authentication)
    ));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = path.with_extension("symlink");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        Endpoint::validate("https://example.invalid:1/", address, Some(&link)),
        Err(RpcError::Authentication)
    ));
    std::fs::remove_file(link).unwrap();
    std::fs::remove_file(path).unwrap();
    for method in [
        "personal_unlockAccount",
        "eth_sign",
        "eth_signTransaction",
        "eth_sendTransaction",
        "debug_traceTransaction",
        "admin_peers",
        "engine_newPayloadV3",
    ] {
        assert_eq!(RpcMethod::from_name(method), Err(RpcError::MethodForbidden));
    }
}

fn tls_fixture(
    trust: bool,
    good_name: bool,
    bearer: bool,
) -> (
    HttpTransport,
    JoinHandle<Option<Vec<u8>>>,
    Option<std::path::PathBuf>,
) {
    let names: Vec<String> = if good_name {
        vec!["127.0.0.1".into()]
    } else {
        vec!["localhost".into()]
    };
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let cert_der = cert.cert.der().clone();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                cert.key_pair.serialize_der(),
            )),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(Arc::new(config)).unwrap(),
            socket,
        );
        while stream.conn.is_handshaking() {
            if stream.conn.complete_io(&mut stream.sock).is_err() {
                return None;
            }
        }
        let request = read_request(&mut stream);
        if !request_body(&request).is_empty() {
            let _ = stream.write_all(&response(json!("0xaa36a7")));
            let _ = stream.flush();
        }
        Some(request)
    });
    let mut roots = rustls::RootCertStore::empty();
    if trust {
        roots.add(cert_der).unwrap();
    }
    let path = bearer.then(auth_file);
    let endpoint =
        Endpoint::validate(&format!("https://{address}/rpc"), address, path.as_deref()).unwrap();
    (HttpTransport::fixture(endpoint, roots), task, path)
}

#[test]
fn l06_tls_certificate_hostname_auth_and_guard() {
    for (trust, name) in [(false, true), (true, false), (true, true)] {
        let (rpc, task, path) = tls_fixture(trust, name, true);
        let result = rpc.read(RpcMethod::ChainId, json!([]));
        let request = task.join().unwrap();
        if trust && name {
            assert_eq!(result, Ok(json!("0xaa36a7")));
            let request = request.unwrap();
            assert!(
                std::str::from_utf8(&request)
                    .unwrap()
                    .contains("Authorization: Bearer disposable-fixture-bearer\r\n")
            );
        } else {
            assert_eq!(result, Err(RpcError::Tls));
            assert!(request.is_none());
        }
        std::fs::remove_file(path.unwrap()).unwrap();
    }
    let (rpc, task, _) = tls_fixture(true, true, false);
    assert_eq!(
        rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!(["0x0102"]),
            &mut || false
        ),
        Err(RpcError::GuardRejected)
    );
    assert!(request_body(&task.join().unwrap().unwrap()).is_empty());
}

#[test]
fn l06_json_keys_ids_versions_null_quantity_and_depth() {
    let cases: Vec<(&str, RpcError)> = vec![
        (
            r#"{"jsonrpc":"2.0","id":1,"id":1,"result":"0x1"}"#,
            RpcError::DuplicateKey,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":{"a":1,"a":2}}"#,
            RpcError::DuplicateKey,
        ),
        (
            r#"{"jsonrpc":"2.0","id":2,"result":"0x1"}"#,
            RpcError::Envelope,
        ),
        (
            r#"{"jsonrpc":"2.0","id":"1","result":"0x1"}"#,
            RpcError::Envelope,
        ),
        (
            r#"{"jsonrpc":"1.0","id":1,"result":"0x1"}"#,
            RpcError::Envelope,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":"0x1","error":null}"#,
            RpcError::Envelope,
        ),
        (r#"{"jsonrpc":"2.0","id":1}"#, RpcError::Envelope),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            RpcError::UnexpectedNull,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":"0x01"}"#,
            RpcError::Quantity,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":"0xA"}"#,
            RpcError::Quantity,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":"0x"}"#,
            RpcError::Quantity,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"result":"0x100000000000000000000000000000000"}"#,
            RpcError::Overflow,
        ),
    ];
    for (body, expected) in cases {
        assert_eq!(
            read_response(frame(body.as_bytes()), RpcMethod::ChainId),
            Err(expected)
        );
    }
    assert_eq!(
        read_response(
            frame(br#"{"jsonrpc":"2.0","id":1,"result":null}"#),
            RpcMethod::GetTransactionReceipt
        ),
        Ok(Value::Null)
    );
    let mut depth = Value::Bool(false);
    for _ in 0..65 {
        depth = json!([depth]);
    }
    let body = json!({"jsonrpc":"2.0","id":1,"result":depth}).to_string();
    assert_eq!(
        read_response(frame(body.as_bytes()), RpcMethod::Syncing),
        Err(RpcError::DepthLimit)
    );
    assert_eq!(
        canonical_quantity(&json!("0xffffffffffffffffffffffffffffffff")),
        Ok(u128::MAX)
    );
    assert_eq!(canonical_quantity(&json!("0x0")), Ok(0));
}

#[test]
fn l06_http_redirect_compression_truncation_and_response_caps() {
    for (bytes, expected) in [
        (
            b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
            RpcError::Redirect,
        ),
        (
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec(),
            RpcError::Authentication,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n".to_vec(),
            RpcError::Compression,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}".to_vec(),
            RpcError::Malformed,
        ),
        (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                RESPONSE_CAP + 1
            )
            .into_bytes(),
            RpcError::ResponseLimit,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n0".to_vec(),
            RpcError::Malformed,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0".to_vec(),
            RpcError::Malformed,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_vec(),
            RpcError::Envelope,
        ),
        (
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                RESPONSE_CAP + 1
            )
            .into_bytes(),
            RpcError::ResponseLimit,
        ),
        (
            format!(
                "HTTP/1.1 200 OK\r\nX-Large: {}\r\n\r\n",
                "x".repeat(HEADER_CAP)
            )
            .into_bytes(),
            RpcError::HeaderLimit,
        ),
    ] {
        assert_eq!(read_response(bytes, RpcMethod::ChainId), Err(expected));
    }
    let body = json!({"jsonrpc":"2.0","id":1,"result":"0x1"}).to_string();
    let bytes = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\nX-Trailer: yes\r\n\r\n",
        body.len(),
        body
    );
    assert_eq!(
        read_response(bytes.into_bytes(), RpcMethod::ChainId),
        Ok(json!("0x1"))
    );
    let large = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
        "x".repeat(RESPONSE_CAP + 1)
    );
    assert_eq!(
        read_response(large.into_bytes(), RpcMethod::ChainId),
        Err(RpcError::ResponseLimit)
    );
}

#[test]
fn l06_request_and_count_caps() {
    // Request bound must fail before a socket is even opened.
    let endpoint =
        Endpoint::validate("http://127.0.0.1:1/", "127.0.0.1:1".parse().unwrap(), None).unwrap();
    let rpc = HttpTransport::fixture(endpoint, rustls::RootCertStore::empty());
    assert_eq!(
        rpc.read(RpcMethod::Call, json!(["x".repeat(REQUEST_CAP)])),
        Err(RpcError::RequestLimit)
    );
    for (method, result) in [
        (RpcMethod::GetLogs, json!(vec![json!({}); LOG_CAP + 1])),
        (
            RpcMethod::GetTransactionReceipt,
            json!({"logs":vec![json!({});LOG_CAP+1]}),
        ),
        (
            RpcMethod::GetBlockByHash,
            json!({"transactions":vec![json!("0x00");TRANSACTION_CAP+1]}),
        ),
    ] {
        assert_eq!(
            read_response(response(result), method),
            Err(RpcError::CountLimit)
        );
    }
    let pool: serde_json::Map<String, Value> = (0..POOL_CAP + 1)
        .map(|n| (n.to_string(), json!({"nonce":format!("0x{n:x}")})))
        .collect();
    assert_eq!(
        read_response(
            response(json!({"pending":pool,"queued":{}})),
            RpcMethod::TxpoolContentFrom
        ),
        Err(RpcError::CountLimit)
    );
}

#[test]
fn l06_exact_limit_boundaries() {
    let empty = json!({"jsonrpc":"2.0","id":1,"method":"eth_call","params":[""]})
        .to_string()
        .len();
    let (rpc, task) = fixture(response(json!("0x")));
    assert_eq!(
        rpc.read(RpcMethod::Call, json!(["x".repeat(REQUEST_CAP - empty)])),
        Ok(json!("0x"))
    );
    assert_eq!(request_body(&task.join().unwrap()).len(), REQUEST_CAP);
    let body = json!({"jsonrpc":"2.0","id":1,"result":"0x1"}).to_string();
    let prefix = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Fill: ",
        body.len()
    );
    let bytes = format!(
        "{}{}\r\n\r\n{}",
        prefix,
        "x".repeat(HEADER_CAP - prefix.len() - 4),
        body
    )
    .into_bytes();
    assert_eq!(read_response(bytes, RpcMethod::ChainId), Ok(json!("0x1")));
    let prefix = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        RESPONSE_CAP
    );
    let bytes = format!(
        "{}{}{}",
        prefix,
        body,
        " ".repeat(RESPONSE_CAP - body.len())
    )
    .into_bytes();
    assert_eq!(read_response(bytes, RpcMethod::ChainId), Ok(json!("0x1")));
    for (method, result) in [
        (RpcMethod::GetLogs, json!(vec![json!({}); LOG_CAP])),
        (
            RpcMethod::GetBlockByHash,
            json!({"transactions":vec![json!("0x00");TRANSACTION_CAP]}),
        ),
    ] {
        assert!(
            json::response(
                &json!({"jsonrpc":"2.0","id":1,"result":result})
                    .to_string()
                    .into_bytes(),
                1,
                method
            )
            .is_ok()
        );
    }
    let pool: serde_json::Map<String, Value> = (0..POOL_CAP)
        .map(|n| (n.to_string(), json!({"nonce":format!("0x{n:x}")})))
        .collect();
    assert!(
        json::response(
            &json!({"jsonrpc":"2.0","id":1,"result":{"pending":pool,"queued":{}}})
                .to_string()
                .into_bytes(),
            1,
            RpcMethod::TxpoolContentFrom
        )
        .is_ok()
    );
    let mut depth = Value::Bool(false);
    for _ in 0..63 {
        depth = json!([depth]);
    }
    assert!(
        json::response(
            &json!({"jsonrpc":"2.0","id":1,"result":depth})
                .to_string()
                .into_bytes(),
            1,
            RpcMethod::Syncing
        )
        .is_ok()
    );
}

#[test]
fn l07_tls_partial_record_obeys_absolute_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(&[22, 3, 3, 0, 100]).unwrap();
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(10));
            if stream.write_all(&[0]).is_err() {
                break;
            }
        }
    });
    let rpc = HttpTransport::fixture(
        Endpoint::validate(&format!("https://{address}/"), address, None).unwrap(),
        rustls::RootCertStore::empty(),
    );
    let now = Instant::now();
    assert_eq!(
        rpc.request(
            RpcMethod::ChainId,
            json!([]),
            now + Duration::from_millis(35),
            &mut || true
        ),
        Err(RpcError::Timeout)
    );
    assert!(now.elapsed() < Duration::from_millis(200));
    task.join().unwrap();
}

#[test]
fn l07_default_connect_tls_and_request_timeouts() {
    // A connected TCP peer withholding TLS negotiation exercises the actual
    // 3-second connect/TLS budget, with the larger 30-second job still open.
    for tls in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (finished, release) = std::sync::mpsc::channel();
        let task = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            if !tls {
                let request = read_request(&mut stream);
                assert!(!request_body(&request).is_empty());
            }
            release.recv_timeout(Duration::from_secs(15)).unwrap();
        });
        let scheme = if tls { "https" } else { "http" };
        let rpc = HttpTransport::fixture(
            Endpoint::validate(&format!("{scheme}://{address}/"), address, None).unwrap(),
            rustls::RootCertStore::empty(),
        );
        let started = Instant::now();
        assert_eq!(
            rpc.read(RpcMethod::ChainId, json!([])),
            Err(RpcError::Timeout)
        );
        let elapsed = started.elapsed();
        if tls {
            assert!(elapsed >= Duration::from_millis(2500) && elapsed < Duration::from_secs(5));
        } else {
            assert!(elapsed >= Duration::from_millis(9500) && elapsed < Duration::from_secs(12));
        }
        finished.send(()).unwrap();
        task.join().unwrap();
    }
}

#[test]
fn l07_default_tcp_connect_timeout_on_full_loopback_queue() {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    struct FixtureChild(Child);
    impl Drop for FixtureChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    // Linux listen(0) admits one completed connection. Retaining that connection
    // without accept fills the queue, so the next loopback SYN cannot complete.
    // The child owns both sockets and is killed/reaped even if an assertion fails.
    let script = "import socket,sys\ns=socket.socket()\ns.bind(('127.0.0.1',0))\ns.listen(0)\nc=socket.create_connection(s.getsockname(),timeout=1)\nprint('127.0.0.1:'+str(s.getsockname()[1]),flush=True)\nsys.stdin.buffer.read(1)\nc.close()\ns.close()\n";
    let mut child = FixtureChild(
        Command::new("python3")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let address: SocketAddr = line.trim().parse().unwrap();
    assert!(address.ip().is_loopback());
    let rpc = HttpTransport::fixture(
        Endpoint::validate(&format!("http://{address}/"), address, None).unwrap(),
        rustls::RootCertStore::empty(),
    );
    let start = Instant::now();
    assert_eq!(
        rpc.read(RpcMethod::ChainId, json!([])),
        Err(RpcError::Timeout)
    );
    assert!(
        start.elapsed() >= Duration::from_millis(2500) && start.elapsed() < Duration::from_secs(5)
    );
    child.0.stdin.take().unwrap().write_all(b"x").unwrap();
    assert!(child.0.wait().unwrap().success());
}

#[test]
fn l07_shared_job_deadline_is_not_renewed_by_next_read() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (finished, release) = std::sync::mpsc::channel();
    let task = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let _ = read_request(&mut first);
        first.write_all(&response(json!("0x1"))).unwrap();
        drop(first);
        let (mut second, _) = listener.accept().unwrap();
        let request = read_request(&mut second);
        assert_eq!(
            serde_json::from_slice::<Value>(request_body(&request)).unwrap()["id"],
            2
        );
        release.recv_timeout(Duration::from_secs(2)).unwrap();
    });
    let rpc = HttpTransport::fixture(
        Endpoint::validate(&format!("http://{address}/"), address, None).unwrap(),
        rustls::RootCertStore::empty(),
    );
    let start = Instant::now();
    let job = start + Duration::from_millis(80);
    assert_eq!(
        rpc.request(RpcMethod::ChainId, json!([]), job, &mut || true),
        Ok(json!("0x1"))
    );
    thread::sleep(Duration::from_millis(20));
    assert_eq!(
        rpc.request(RpcMethod::ChainId, json!([]), job, &mut || true),
        Err(RpcError::Timeout)
    );
    assert!(start.elapsed() < Duration::from_millis(250));
    // An expired job refuses a third connection even though a fresh request
    // would ordinarily have a new ten-second request budget.
    assert_eq!(
        rpc.request(RpcMethod::ChainId, json!([]), job, &mut || true),
        Err(RpcError::Timeout)
    );
    finished.send(()).unwrap();
    task.join().unwrap();
}

#[test]
fn l07_disconnect_before_body_requires_reconciliation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let task = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            headers.push(byte[0]);
        }
        drop(stream);
        sender.send(()).unwrap();
        headers
    });
    let rpc = HttpTransport::fixture(
        Endpoint::validate(&format!("http://{address}/"), address, None).unwrap(),
        rustls::RootCertStore::empty(),
    );
    assert_eq!(
        rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!(["0x0102"]),
            &mut || {
                receiver.recv().unwrap();
                true
            }
        ),
        Err(RpcError::SubmissionUnknown)
    );
    assert!(request_body(&task.join().unwrap()).is_empty());
}

#[test]
fn l07_rate_limits_deadlines_retry_schedule_and_reconnect() {
    for code in [429, 503] {
        let before = Instant::now();
        let error = read_response(
            format!("HTTP/1.1 {code} Busy\r\nRetry-After: 20\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
            RpcMethod::ChainId,
        )
        .unwrap_err();
        let RpcError::RateLimited { retry_at } = error else {
            panic!("rate limit class");
        };
        assert!(retry_at >= before + Duration::from_secs(20));
        assert!(
            matches!(read_retry(&error,1,before,before+Duration::from_secs(30),0,0),RetryDecision::WakeAt(t) if t >= retry_at)
        );
        assert_eq!(
            read_retry(&error, 1, before, before + Duration::from_secs(10), 0, 0),
            RetryDecision::Stop
        );
        assert_eq!(
            read_retry(&error, 2, before, before + Duration::from_secs(30), 0, 0),
            RetryDecision::Stop
        );
        assert_eq!(
            read_response(
                format!(
                    "HTTP/1.1 {code} Busy\r\nRetry-After: invalid\r\nContent-Length: 0\r\n\r\n"
                )
                .into_bytes(),
                RpcMethod::ChainId
            ),
            Err(RpcError::HttpStatus(code))
        );
        assert_eq!(read_response(format!("HTTP/1.1 {code} Busy\r\nRetry-After: 18446744073709551615\r\nContent-Length: 0\r\n\r\n").into_bytes(),RpcMethod::ChainId),Err(RpcError::RateLimitedBeyondDeadline));
    }
    let now = Instant::now();
    for (i, secs) in [5, 10, 20, 30, 60].into_iter().enumerate() {
        assert_eq!(
            read_retry(
                &RpcError::HttpStatus(429),
                1,
                now,
                now + Duration::from_secs(90),
                0,
                i
            ),
            RetryDecision::WakeAt(now + Duration::from_secs(secs))
        );
    }
    assert_eq!(
        read_retry(&RpcError::Disconnected, 1, now, now + JOB_TIMEOUT, 250, 0),
        RetryDecision::WakeAt(now + Duration::from_millis(1250))
    );
    assert_eq!(
        read_retry(&RpcError::Authentication, 1, now, now + JOB_TIMEOUT, 0, 0),
        RetryDecision::Stop
    );
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let date = httpdate::fmt_http_date(wall + Duration::from_secs(20));
    assert_eq!(
        wire::retry_after(&date, now, wall),
        Some(now + Duration::from_secs(20))
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = read_request(&mut s);
        thread::sleep(Duration::from_millis(100));
    });
    let rpc = HttpTransport::fixture(
        Endpoint::validate(&format!("http://{address}/"), address, None).unwrap(),
        rustls::RootCertStore::empty(),
    );
    let before = Instant::now();
    assert_eq!(
        rpc.request(
            RpcMethod::ChainId,
            json!([]),
            before + Duration::from_millis(30),
            &mut || true
        ),
        Err(RpcError::Timeout)
    );
    assert!(before.elapsed() < Duration::from_millis(150));
    task.join().unwrap();
    // Reconnect uses a fresh connection and identifier; no stale socket state.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        for id in [1, 2] {
            let (mut s, _) = listener.accept().unwrap();
            let request = read_request(&mut s);
            assert_eq!(
                serde_json::from_slice::<Value>(request_body(&request)).unwrap()["id"],
                id
            );
            let body = json!({"jsonrpc":"2.0","id":id,"result":"0x1"}).to_string();
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    let rpc = HttpTransport::fixture(
        Endpoint::validate(&format!("http://{address}/"), address, None).unwrap(),
        rustls::RootCertStore::empty(),
    );
    assert_eq!(rpc.read(RpcMethod::ChainId, json!([])), Ok(json!("0x1")));
    assert_eq!(rpc.read(RpcMethod::ChainId, json!([])), Ok(json!("0x1")));
    task.join().unwrap();
}

#[test]
fn l07_guard_disconnect_lost_ack_and_exact_hash() {
    let (rpc, task) = fixture(response(json!("ignored")));
    assert_eq!(
        rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!(["0x0102"]),
            &mut || false
        ),
        Err(RpcError::GuardRejected)
    );
    assert!(request_body(&task.join().unwrap()).is_empty());
    let (rpc, task) = fixture(Vec::new());
    assert_eq!(
        rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!(["0x0102"]),
            &mut || true
        ),
        Err(RpcError::SubmissionUnknown)
    );
    assert!(!request_body(&task.join().unwrap()).is_empty());
    let expected = format!("0x{}", hex::encode(crate::code_hash(&[1, 2])));
    let (rpc, task) = fixture(response(json!(expected)));
    assert_eq!(
        rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!(["0x0102"]),
            &mut || true
        ),
        Ok(json!(expected))
    );
    task.join().unwrap();
    let (rpc, task) = fixture(response(json!(format!("0x{}", hex::encode([0; 32])))));
    assert_eq!(
        rpc.request_guarded(
            RpcMethod::SendRawTransaction,
            json!(["0x0102"]),
            &mut || true
        ),
        Err(RpcError::SubmissionHashMismatch)
    );
    task.join().unwrap();
    assert_eq!(
        read_retry(
            &RpcError::SubmissionUnknown,
            1,
            Instant::now(),
            Instant::now() + JOB_TIMEOUT,
            0,
            0
        ),
        RetryDecision::Stop
    );
}

#[test]
fn l06_proxy_inheritance_is_ignored() {
    if std::env::var_os("CEC_RPC_PROXY_CHILD").is_some() {
        assert_eq!(
            read_response(response(json!("0x1")), RpcMethod::ChainId),
            Ok(json!("0x1"))
        );
        let (rpc, task, path) = tls_fixture(true, true, true);
        assert_eq!(
            rpc.read(RpcMethod::ChainId, json!([])),
            Ok(json!("0xaa36a7"))
        );
        assert!(task.join().unwrap().is_some());
        std::fs::remove_file(path.unwrap()).unwrap();
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "public_rpc::tests::l06_proxy_inheritance_is_ignored",
            "--nocapture",
        ])
        .env("CEC_RPC_PROXY_CHILD", "1")
        .env("HTTP_PROXY", "http://192.0.2.1:1")
        .env("HTTPS_PROXY", "http://192.0.2.1:1")
        .env("ALL_PROXY", "http://192.0.2.1:1")
        .env("http_proxy", "http://192.0.2.1:1")
        .env("https_proxy", "http://192.0.2.1:1")
        .env("all_proxy", "http://192.0.2.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .status()
        .unwrap();
    assert!(status.success());
}
