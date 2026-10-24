use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct ScanOnly;
impl NativeCecLeg for ScanOnly {
    fn observe_native(
        &mut self,
        _: &Agreement,
    ) -> cec_swap_core::Result<(LegState, Cursor, u64, u64)> {
        unreachable!()
    }
    fn validate_native_artifacts(
        &mut self,
        _: &Agreement,
        _: &[u8],
        _: &[u8],
    ) -> cec_swap_core::Result<()> {
        unreachable!()
    }
    fn validate_native_lock(&mut self, _: &Agreement, _: &[u8]) -> cec_swap_core::Result<()> {
        unreachable!()
    }
    fn prepare_native(
        &mut self,
        _: &Agreement,
        _: Action,
        _: Hash,
        _: &SignerRef,
        _: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        unreachable!()
    }
    fn validate_native_effect(
        &mut self,
        _: &Agreement,
        _: &PreparedEffect,
    ) -> cec_swap_core::Result<()> {
        unreachable!()
    }
    fn submit_native(
        &mut self,
        _: &PreparedEffect,
        _: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<adapter::Receipt> {
        unreachable!()
    }
}
#[test]
fn disclosure_scan_preserves_commit_cadence_on_later_error() {
    for later_error in [true, false] {
        let identity = Identity {
            chain: LOCAL_CHAIN,
            escrow: [2; 20],
            escrow_code_hash: [3; 32],
            local_fixture: true,
            genesis: [4; 32],
        };
        let terms = Terms {
            funder: [6; 20],
            recipient: [5; 20],
            refund_recipient: [6; 20],
            amount: 1,
            hashlock: hash_secret(&[7; 32]).unwrap(),
            refund_at: 200,
            nonce: [8; 32],
            offer: [9; 32],
        };
        let prefix = calldata(
            "claim(bytes32,bytes32)",
            &[terms.id(LOCAL_CHAIN, identity.escrow)],
        );
        let input = [prefix, vec![7; 32]].concat();
        let tx = json!({"to":hx(&identity.escrow), "input":hx(&input)});
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for step in 0..if later_error { 3 } else { 4 } {
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut socket = loop {
                    match listener.accept() {
                        Ok((s, _)) => break s,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("bounded scan fixture accept: {e}"),
                    }
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    socket.read_exact(&mut b).unwrap();
                    header.push(b[0]);
                    assert!(header.len() < 4096);
                }
                let header = String::from_utf8(header).unwrap();
                let length = header
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                let result = match step {
                    0 => {
                        assert_eq!(request["method"], "eth_chainId");
                        json!("0x7a69")
                    }
                    1 => {
                        assert_eq!(request["params"], json!(["0x0", true]));
                        json!({"transactions":[tx.clone()]})
                    }
                    2 => {
                        assert_eq!(request["params"], json!(["0x1", true]));
                        if later_error {
                            json!({"transactions":null})
                        } else {
                            json!({"transactions":[]})
                        }
                    }
                    _ => {
                        assert_eq!(request["params"], json!(["pending", true]));
                        json!({"transactions":null})
                    }
                };
                if step > 0 {
                    assert_eq!(request["method"], "eth_getBlockByNumber");
                }
                let response =
                    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":result})).unwrap();
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                )
                .unwrap();
                socket.write_all(&response).unwrap();
            }
        });
        let rpc = LocalRpc::new(address).unwrap();
        let signer = SignerRef {
            provider: "scan-only".into(),
            key_reference: "PUBLIC_FIXTURE".into(),
            scheme: SignerScheme::EvmTransaction,
        };
        let recovery = Recovery {
            agreement: [9; 32],
            funding: None,
            funding_proven: false,
            nonces: NonceBook::default(),
            scan_start: 0,
            disclosure: None,
            prepared: BTreeMap::new(),
            identity: identity.clone(),
            terms: terms.clone(),
            signer: signer.clone(),
            signer_address: [6; 20],
            signer_nonce_origin: 0,
        };
        let initial = serde_json::to_vec(&recovery).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/efficiency-phase2/cec-swap-eth-cadence")
            .join(format!(
                "{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal =
            EncryptedJournal::create(&root.join("journal"), &root.join("keyring"), &initial)
                .unwrap();
        let before = journal.sequence();
        let mut pair = PairAdapter {
            native: ScanOnly,
            rpc,
            identity,
            terms,
            signer,
            signer_address: [6; 20],
            emergency_reserve: 0,
            finality_policy: FinalityPolicy {
                maximum_head_age: 60,
                maximum_ancestry: 8192,
                synthetic_local: true,
            },
            journal,
            recovery,
            signer_key: None,
            durable_payload: Zeroizing::new(initial),
            #[cfg(feature = "local-fault-tests")]
            fail_next: None,
        };
        assert_eq!(
            pair.funding_guard(Action::FundExternal, [1; 32], None, false),
            Err(cec_swap_core::Error::State)
        );
        assert_eq!(
            pair.funding_guard(Action::FundExternal, [1; 32], None, true),
            if cfg!(feature = "local-fault-tests") {
                Ok(())
            } else {
                Err(cec_swap_core::Error::State)
            }
        );
        assert_eq!(
            pair.disclosure_guard(Action::ClaimExternal, [1; 32], None),
            Err(cec_swap_core::Error::State)
        );
        let result = pair.scan(&Header {
            number: 1,
            hash: [1; 32],
            parent: [0; 32],
            timestamp: 100,
        });
        server.join().unwrap();
        if later_error {
            assert!(matches!(result, Err(cec_swap_core::Error::Observation)));
        } else {
            result.unwrap();
        }
        assert!(pair.recovery.disclosure.is_some());
        let retained = true || !later_error;
        assert_eq!(pair.journal.sequence(), before + u64::from(retained));
        drop(pair);
        let (journal, bytes) =
            EncryptedJournal::open(&root.join("journal"), &root.join("keyring")).unwrap();
        assert_eq!(journal.sequence(), before + u64::from(retained));
        let recovered: Recovery = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(recovered.disclosure.is_some(), retained);
        if let Some(disclosure) = recovered.disclosure {
            assert_eq!(disclosure.transaction, input);
            assert_eq!(disclosure.secret.as_bytes(), &[7; 32]);
        }
    }
}
