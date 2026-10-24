fn page() -> checkpoints::Page {
    checkpoints::Page::get(checkpoints::Checkpoint {
        height: 7,
        block: Bytes::from_static(b" \n{\"result\":{}}\n"),
        commit: Bytes::from_static(b"{\"result\": {}} "),
        replay: checkpoints::Replay {
            state_hash: [1; 32],
            root: [2; 32],
            tree_size: 3,
            engine_block_hash: [4; 32],
        },
    })
}
fn handler(request: Request) -> ServerResponse {
    match Operation::from_request(&request) {
        Some(operation) => {
            let result = operation.validate().and_then(|()| match operation {
                Operation::Get { height: 7 } => Ok(page()),
                _ => Err(Code::NotFound),
            });
            ServerResponse::Checkpoints { operation, result }
        }
        None => ServerResponse::Json(Response::success(serde_json::json!({"current_json":true}))),
    }
}
#[tokio::test]
async fn checkpoint_operations_ignore_accept_and_always_return_binary() {
    // Both admitted listener profiles use the sole checkpoint response format.
    for guarded_local in [false, true] {
        let server = if guarded_local {
            serve_guarded_local(
                "127.0.0.1:0".parse().unwrap(),
                1024,
                2,
                |request, _| async move { handler(request) },
            )
            .await
        } else {
            serve(
                "127.0.0.1:0".parse().unwrap(),
                1024,
                2,
                |request, _| async move { handler(request) },
            )
            .await
        }
        .unwrap();
        for accept in [
            None,
            Some("application/json"),
            Some("*/*"),
            Some("application/vnd.cec.checkpoints.v1+octet-stream;q=0"),
            Some("invalid; q=broken"),
        ] {
            for (height, want) in [
                (7, None),
                (8, Some(Code::NotFound)),
                (0, Some(Code::Malformed)),
            ] {
                let stream = TcpStream::connect(server.address).await.unwrap();
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream))
                        .await
                        .unwrap();
                let _connection = AbortConnection(tokio::spawn(connection));
                let mut request = hyper::Request::post("/v0")
                    .header("host", "local")
                    .header("connection", "close");
                if let Some(value) = accept {
                    request = request.header("accept", value);
                }
                let request = request
                    .body(Full::new(Bytes::from(
                        serde_json::to_vec(&Request::GetCheckpoint { height }).unwrap(),
                    )))
                    .unwrap();
                let response = sender.send_request(request).await.unwrap();
                checkpoints::validate_response_headers(response.headers()).unwrap();
                let body = Limited::new(response.into_body(), 1024)
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes();
                let decoded =
                    checkpoints::decode_response(body, Operation::Get { height }).unwrap();
                match want {
                    Some(code) => {
                        assert_eq!(decoded.result, Err(code));
                        assert_eq!(decoded.body_bytes, 32);
                    }
                    None => assert_eq!(decoded.result.unwrap(), page()),
                }
            }
        }
        let current = post_checkpoints(
            server.address,
            &Request::GetCheckpoint { height: 7 },
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(current.result.unwrap(), page());
        let json = post(
            server.address,
            &Request::GetNetwork,
            1024,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .into_result()
        .unwrap();
        assert_eq!(json["current_json"], true);
        server.shutdown().await;
    }
}

#[tokio::test]
async fn checkpoint_bad_media_frames_and_redirect_never_retry() {
    for (headers, body, status) in [
        ("", b"{}".as_slice(), "200 OK"),
        (
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
            b"{}",
            "200 OK",
        ),
        (
            "Content-Type: application/json; strange=parameter\r\n",
            b"{}",
            "200 OK",
        ),
        (
            "Content-Type: application/json\r\nContent-Encoding: gzip\r\n",
            b"{}",
            "200 OK",
        ),
        (
            "Content-Type: application/vnd.cec.checkpoints.v1+octet-stream\r\n",
            b"{\"ok\":false,\"code\":\"BUSY\",\"data\":null}",
            "200 OK",
        ),
        ("Content-Type: application/json\r\n", b"not-json", "200 OK"),
        ("Location: http://127.0.0.1:1/v0\r\n", b"", "302 Found"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut next = [0; 1024];
            while !raw.ends_with(br#"{"operation":"get_checkpoint","height":7}"#) {
                let n = stream.read(&mut next).await.unwrap();
                assert!(n > 0 && raw.len() + n <= 4096);
                raw.extend_from_slice(&next[..n]);
            }
            assert!(String::from_utf8_lossy(&raw).contains(checkpoints::MEDIA_TYPE));
            let header = format!(
                "HTTP/1.1 {status}\r\n{headers}Connection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            let _ = stream.write_all(body).await;
        };
        let request = post_checkpoints(
            address,
            &Request::GetCheckpoint { height: 7 },
            1024,
            Duration::from_secs(2),
        );
        let (result, ()) = tokio::join!(request, peer);
        assert!(result.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
#[tokio::test]
async fn checkpoint_actual_unix_listener_uses_current_format_and_caps() {
    let fixture = PrivateFixture::new();
    let path = fixture.root.join("api");
    let server = serve_unix(&path, 1024, 1, |request, _| async move { handler(request) })
        .await
        .unwrap();
    let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let _connection = AbortConnection(tokio::spawn(connection));
    let body = serde_json::to_vec(&Request::GetCheckpoint { height: 7 }).unwrap();
    let request = hyper::Request::post("/v0")
        .header("host", "local")
        .header("accept", checkpoints::MEDIA_TYPE)
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(
        checkpoints::validate_response_headers(response.headers()),
        Ok(())
    );
    let body = Limited::new(response.into_body(), 1024)
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        checkpoints::decode(body, Operation::Get { height: 7 })
            .unwrap()
            .unwrap(),
        page()
    );
    server.shutdown().await;
    assert!(!path.exists());
}
#[tokio::test]
async fn checkpoint_private_same_route_media_and_original_deadline() {
    for malformed in [false, true] {
        let fixture = PrivateFixture::with_operation("native-api", "get_checkpoint", "/v0");
        let config = fixture.config.clone();
        let endpoint = fixture.endpoint.clone();
        let client = tokio::task::spawn_blocking(move || {
            post_checkpoints_blocking_private_until(
                &config,
                &endpoint,
                &Request::GetCheckpoint { height: 7 },
                1024,
                Duration::from_secs(2),
                Instant::now() + Duration::from_secs(5),
            )
        });
        let mut stream = component_socks(&fixture.listener).await;
        let mut raw = Vec::new();
        let mut next = [0; 512];
        while !raw.ends_with(br#"{"operation":"get_checkpoint","height":7}"#) {
            let n = stream.read(&mut next).await.unwrap();
            assert!(n > 0 && raw.len() + n <= 4096);
            raw.extend_from_slice(&next[..n]);
        }
        assert!(raw.starts_with(b"POST /v0 HTTP/1.1\r\n"));
        assert!(String::from_utf8_lossy(&raw).contains(checkpoints::MEDIA_TYPE));
        let mut body = checkpoints::encode(Operation::Get { height: 7 }, Ok(page())).unwrap();
        if malformed {
            body[0] ^= 1;
        }
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            checkpoints::MEDIA_TYPE,
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        drop(stream);
        let result = client.await.unwrap();
        if malformed {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().result.unwrap(), page());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), fixture.listener.accept())
                .await
                .is_err()
        );
        let config = fixture.config.clone();
        let endpoint = fixture.endpoint.clone();
        let expired = tokio::task::spawn_blocking(move || {
            post_checkpoints_blocking_private_until(
                &config,
                &endpoint,
                &Request::GetCheckpoint { height: 7 },
                1024,
                Duration::from_secs(2),
                Instant::now(),
            )
        })
        .await
        .unwrap();
        assert!(matches!(expired, Err(Code::Unavailable)));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), fixture.listener.accept())
                .await
                .is_err()
        );
    }
}
