fn page() -> checkpoints::Page {
    checkpoints::Page::get(checkpoints::Checkpoint {
        height: 7,
        block: Bytes::from_static(b" \n{\"result\":{}}\n"),
        commit: Bytes::from_static(b"{\"result\": {}} "),
        replay: Some(checkpoints::Replay {
            state_hash: [1; 32],
            root: [2; 32],
            tree_size: 3,
            engine_block_hash: [4; 32],
        }),
    })
}
fn handler(request: Request, representation: Representation) -> NegotiatedResponse {
    let operation = Operation::from_request(&request).unwrap();
    match representation {
        Representation::Binary => NegotiatedResponse::Checkpoints {
            operation,
            result: Ok(page()),
        },
        Representation::Json => {
            NegotiatedResponse::Json(Response::success(page().into_json(operation).unwrap()))
        }
    }
}
#[tokio::test]
async fn checkpoint_mixed_versions_share_one_tcp_response() {
    let server = serve_negotiated(
        "127.0.0.1:0".parse().unwrap(),
        1024,
        2,
        |request, _, representation| async move { handler(request, representation) },
    )
    .await
    .unwrap();
    let request = Request::GetCheckpoint { height: 7 };
    let binary = post_checkpoints(
        server.address,
        &request,
        1024,
        Duration::from_secs(2),
        false,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(binary.representation, Representation::Binary);
    assert_eq!(binary.result.unwrap(), page());
    let legacy = post(server.address, &request, 1024, Duration::from_secs(2))
        .await
        .unwrap()
        .into_result()
        .unwrap();
    assert_eq!(
        legacy,
        page().into_json(Operation::Get { height: 7 }).unwrap()
    );
    server.shutdown().await;
    let old = serve("127.0.0.1:0".parse().unwrap(), 1024, 1, |_, _| async {
        Response::success(page().into_json(Operation::Get { height: 7 }).unwrap())
    })
    .await
    .unwrap();
    let legacy = post_checkpoints(old.address, &request, 1024, Duration::from_secs(2), false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(legacy.representation, Representation::Json);
    assert_eq!(legacy.result.unwrap(), page());
    assert!(
        post_checkpoints(old.address, &request, 1024, Duration::from_secs(2), true)
            .await
            .unwrap()
            .is_err()
    );
    old.shutdown().await;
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
            assert!(String::from_utf8_lossy(&raw).contains(checkpoints::ACCEPT));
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
            false,
        );
        let (result, ()) = tokio::join!(request, peer);
        assert!(!matches!(result, Ok(Ok(_))));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}
#[tokio::test]
async fn checkpoint_actual_unix_listener_uses_same_negotiation_and_caps() {
    let fixture = PrivateFixture::new();
    let path = fixture.root.join("api");
    let server = serve_unix_negotiated(&path, 1024, 1, |request, _, representation| async move {
        handler(request, representation)
    })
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
        .header("accept", checkpoints::ACCEPT)
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(
        checkpoints::response_representation(response.headers()),
        Ok(Representation::Binary)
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
                false,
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
        assert!(String::from_utf8_lossy(&raw).contains(checkpoints::ACCEPT));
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
        let result = client.await.unwrap().unwrap();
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
                false,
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
