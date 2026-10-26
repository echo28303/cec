//! Genuine signed v3 native component fixtures. Fresh validators are RAM-only;
//! the original direct Joint wallet is retained across scan and restart.
//! No validator/node/API network is launched and no mock proof grants authority.
use super::*;
use crate::runtime_ipc::{NativeBranch, NativeSwapContext, SwapNativeCommand, SwapNativeResponse};
use cec_core::{
    block_context::{BlockContext, ConsensusTime},
    certificate::{Certificate, Receipt, Vote},
    recovery_v2::Report,
    swap::Control,
    wire::Phase,
};
use cec_crypto::swap::SwapBranch;
use cec_swap_core::{
    Secret,
    terms::{Agreement, DeadlinePolicy, ExternalNetwork, FeePolicy, Role, SignedAgreement},
};
use ed25519_dalek::{Signer, SigningKey};

fn timestamp(seconds: u64, nanos: u32, height: u64) -> BlockContext {
    BlockContext {
        engine_hash: None,
        height,
        time: Some(ConsensusTime {
            seconds: seconds as i64,
            nanos,
        }),
    }
}
fn signing_key(bytes: &[u8], signer: usize) -> SigningKey {
    let seed: [u8; 32] = bytes[32 * signer..32 * (signer + 1)]
        .try_into()
        .expect("SWAP_SIGNER_BOUND");
    SigningKey::from_bytes(&seed)
}
fn reports(f: &Fixture, ledger: &cec_ledger::Ledger, seal: Id) -> Vec<Report> {
    let r = ledger.swap_record(&seal).expect("SWAP_REPORT_SEAL");
    (0..ledger.descriptor().roster().quorum())
        .map(|i| {
            let mut report = Report {
                context: ledger.context(),
                seal_id: seal,
                seal_height: r.first_height,
                scope: r.scope.to_vec(),
                signer: i as u32,
                candidates: vec![],
                signature: [0; 64],
            };
            report.signature = signing_key(&f.signers.as_ref().expect("SWAP_SIGNERS").cec, i)
                .sign(&must(report.statement(), "SWAP_REPORT_STATEMENT"))
                .to_bytes();
            report
        })
        .collect()
}
fn ordinary_entry(f: &Fixture, ledger: &cec_ledger::Ledger, bytes: &[u8]) -> Vec<u8> {
    let tx = cec_crypto::transaction_id(bytes);
    let certificate = |phase| {
        let votes = (0..ledger.descriptor().roster().quorum())
            .map(|i| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: signing_key(&f.signers.as_ref().expect("SWAP_SIGNERS").cec, i)
                    .sign(&ledger.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        must(
            Certificate::collect(
                &ledger.context(),
                ledger.descriptor().roster(),
                phase,
                tx,
                &votes,
            ),
            "SWAP_ORDINARY_CERTIFICATE",
        )
    };
    let receipt = must(
        Receipt::encode(
            bytes,
            &certificate(Phase::Reserve),
            &certificate(Phase::Publish),
        ),
        "SWAP_ORDINARY_RECEIPT",
    );
    let mut out = Vec::new();
    must(
        cec_core::wire::put_bytes(&mut out, &receipt),
        "SWAP_ORDINARY_ENTRY",
    );
    out
}
fn agreement(f: &Fixture) -> (SignedAgreement, Secret, Secret) {
    agreement_for_claim(f, &f.address)
}
fn agreement_for_claim(f: &Fixture, claim_address: &str) -> (SignedAgreement, Secret, Secret) {
    agreement_for_claim_with_shift(f, claim_address, 0)
}
fn agreement_for_claim_with_shift(
    f: &Fixture,
    claim_address: &str,
    shift_seconds: u64,
) -> (SignedAgreement, Secret, Secret) {
    agreement_for_claim_with_amount(f, claim_address, shift_seconds, 101)
}
fn agreement_for_claim_with_amount(
    f: &Fixture,
    claim_address: &str,
    shift_seconds: u64,
    gross: u64,
) -> (SignedAgreement, Secret, Secret) {
    agreement_for_claim_with_amount_at(f, claim_address, shift_seconds, gross, None)
}
fn agreement_for_claim_with_amount_at(
    f: &Fixture,
    claim_address: &str,
    shift_seconds: u64,
    gross: u64,
    authenticated_epoch: Option<u64>,
) -> (SignedAgreement, Secret, Secret) {
    let a = f.genesis.ledger();
    let now = authenticated_epoch.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("SWAP_COMMON_TIME")
            .as_secs()
            .checked_add(shift_seconds)
            .expect("SWAP_COMPONENT_TIME_SHIFT")
    });
    let fresh = || {
        let mut seed = Zeroizing::new([0; 32]);
        must(OsRng.try_fill_bytes(&mut seed[..]), "SWAP_PARTY_ENTROPY");
        SigningKey::from_bytes(&seed)
    };
    let cec = fresh();
    let external = fresh();
    let salt = must(Secret::generate(), "SWAP_SALT_ENTROPY");
    let secret = must(Secret::generate(), "SWAP_SECRET_ENTROPY");
    let destination = must(
        crate::address::decode_address(claim_address, &a.context().network),
        "SWAP_ADDRESS",
    )
    .to_raw_address_bytes()
    .to_vec();
    let terms = Agreement {
        schema: 1,
        protocol: 1,
        cec_genesis: a.genesis_hash(),
        cec_network: a.context().network,
        cec_configuration: a.context().config,
        native_suite: 1,
        native_profile: a.context().profile,
        external: ExternalNetwork::Bitcoin {
            genesis: must(
                hex::decode("06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f"),
                "SWAP_BTC_GENESIS",
            )
            .try_into()
            .expect("SWAP_BTC_HASH"),
            script_template: [4; 32],
        },
        cec_gross: gross,
        cec_min_receive: gross.checked_sub(1).expect("SWAP_NATIVE_FIXED_FEE"),
        external_gross: 1000,
        external_min_receive: 900,
        fees: FeePolicy {
            cec_native_fee: 1,
            external_funding_max: 10,
            external_claim_max: 10,
            external_refund_max: 10,
            external_withdrawal_max: 0,
            cec_payer: Role::CecContributor,
            external_payer: Role::ExternalContributor,
        },
        cec_claim_destination: destination.clone(),
        cec_refund_destination: must(
            crate::address::decode_address(&f.address, &a.context().network),
            "SWAP_REFUND_ADDRESS",
        )
        .to_raw_address_bytes()
        .to_vec(),
        external_claim_destination: vec![3; 22],
        external_refund_destination: vec![4; 22],
        hashlock: cec_crypto::swap::secret_hash(secret.as_bytes()),
        cec_expiry: now + 1000,
        cec_activation_cutoff: now + 500,
        cec_minimum_remaining: 200,
        cec_fee_policy: [87; 32],
        external_expiry: now + 200,
        quote_expiry: now + 500,
        confirmation_policy: [5; 32],
        deadlines: DeadlinePolicy {
            cec_refund_earliest: now + 998,
            external_refund_earliest: now + 199,
            external_refund_latest: now + 231,
            external_resolution_budget: 30,
            secret_observation_budget: 10,
            cec_claim_budget: 20,
            cec_recovery_budget: 20,
            external_claim_budget: 10,
            safety_margin: 5,
            max_observation_age: 60,
            cec_clock_lag_max: 60,
            external_clock_lag_max: 30,
            clock_uncertainty: 1,
            latest_new_exposure: now + 180,
        },
        nonce: *must(Secret::generate(), "SWAP_NONCE_ENTROPY").as_bytes(),
        cec_identity: cec.verifying_key().to_bytes(),
        external_identity: external.verifying_key().to_bytes(),
        adapter_version: 1,
    };
    let quote = must(
        SignedAgreement::sign(terms, &cec, &external),
        "SWAP_QUOTE_SIGNATURE",
    );
    must(quote.verify(), "SWAP_QUOTE_VERIFY");
    (quote, salt, secret)
}
struct Schedule {
    ledger: cec_ledger::Ledger,
    rows: Vec<serde_json::Value>,
}
impl Schedule {
    fn new(f: &Fixture) -> Self {
        Self {
            ledger: f.genesis.ledger().clone(),
            rows: vec![],
        }
    }
    fn append(&mut self, crypto: &NativeCrypto, block: BlockContext, entries: Vec<Vec<u8>>) {
        check(
            block.height == self.ledger.height() + 1 && block.height <= 6,
            "SWAP_SCHEDULE_BOUND",
        );
        let header = self.ledger.state_hash();
        let prepared = must(
            self.ledger.prepare_with_context(crypto, block, &entries),
            "SWAP_GENUINE_CHECKPOINT_PREPARE",
        );
        must(
            self.ledger.activate(&prepared),
            "SWAP_GENUINE_CHECKPOINT_ACTIVATE",
        );
        let time = block.time.expect("SWAP_SCHEDULE_TIME");
        self.rows.push(serde_json::json!({"schema":"cec-swap-signed-schedule-row-v1", "height":block.height,
            "header_app_hash_hex":hex::encode(header), "post_app_hash_hex":hex::encode(self.ledger.state_hash()),
            "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(), "time_seconds":time.seconds,"time_nanos":time.nanos}));
    }
    fn publish(&self, f: &mut Fixture, plan: &Plan, name: &str) {
        let root = f
            .config
            .engine_genesis_file
            .parent()
            .expect("SWAP_FIXTURE_ROOT");
        let request = root.join(format!("{name}-request.json"));
        let output = root.join(name);
        let signers = f.signers.as_ref().expect("SWAP_RAM_SIGNERS");
        let raw = must(
            serde_json::to_vec(
                &serde_json::json!({"schema":"cec-swap-signed-prefix-request-v1",
            "engine_genesis_file":f.config.engine_genesis_file,
            "engine_genesis_sha256":sha(&read_bounded(&f.config.engine_genesis_file,8*1024*1024)),
            "output_directory":output, "native_public_keys_hex":signers.public, "rows":self.rows}),
            ),
            "SWAP_SIGNED_REQUEST",
        );
        write600(&request, &raw);
        run_signed_wrapper(
            plan,
            &request,
            &sha(&raw),
            root,
            &signers.native,
            name,
            f.genesis.ledger().descriptor().swaps_enabled(),
        );
        f.config.history_cache = output;
    }
}
fn run_signed_wrapper(
    plan: &Plan,
    request: &Path,
    digest: &str,
    root: &Path,
    seeds: &[u8],
    name: &str,
    swaps: bool,
) {
    use std::{
        io::Write,
        os::unix::{fs::OpenOptionsExt, process::CommandExt},
    };
    check(seeds.len() == 128, "SWAP_RAM_SEEDS_BOUND");
    plan.read(&plan.wrapper_binary, 128 * 1024 * 1024);
    plan.read(&plan.wrapper_source, 4 * 1024 * 1024);
    let log = |suffix: &str| {
        must(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(root.join(format!("{name}.{suffix}"))),
            "SWAP_HELPER_LOG",
        )
    };
    let child = must(
        std::process::Command::new(&plan.wrapper_binary.path)
            .arg(if swaps {
                "-test.run=^TestLLWRBackendFairnessSignedSwapReplayFixture$"
            } else {
                "-test.run=^TestPhase3OrdinarySignedReplayFixture$"
            })
            .arg("-test.timeout=300s")
            .env_clear()
            .env("GOMAXPROCS", "2")
            .env("CEC_S2_SIGNED_REPLAY_REQUEST", request)
            .env("CEC_S2_SIGNED_REPLAY_REQUEST_SHA256", digest)
            .env(
                "CEC_S2_SIGNED_REPLAY_SOURCE_SHA256",
                &plan.wrapper_source.sha256,
            )
            .stdin(std::process::Stdio::piped())
            .stdout(log("stdout"))
            .stderr(log("stderr"))
            .process_group(0)
            .spawn(),
        "SWAP_HELPER_SPAWN",
    );
    let mut owned = OwnedWrapperChild {
        child,
        terminal: false,
    };
    let mut input = owned.child.stdin.take().expect("SWAP_RAM_PIPE");
    must(input.write_all(seeds), "SWAP_RAM_PIPE_WRITE");
    drop(input);
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if let Some(status) = must(owned.child.try_wait(), "SWAP_HELPER_WAIT") {
            owned.terminal = true;
            check(status.success(), "SWAP_HELPER_FAILED");
            break;
        }
        check(Instant::now() < deadline, "SWAP_HELPER_TIMEOUT");
        std::thread::sleep(Duration::from_millis(20));
    }
    check(
        sha(&read_bounded(request, 8 * 1024 * 1024)) == digest,
        "SWAP_REQUEST_CHANGED",
    );
}
fn scan_to(f: &Fixture, backend: &mut RuntimeBackend, height: u64) {
    let start = must(
        backend.wallet.begin_runtime_suffix(&f.genesis, &f.pages()),
        "SWAP_SUFFIX_START",
    );
    let mut completed = must(
        start.replay_with_cancel(
            &f.genesis,
            &f.pages(),
            &f.config.native_observer,
            &f.config.engine_genesis_file,
            &f.config.history_cache,
            height,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(300),
        ),
        "SWAP_AUTHENTICATED_SUFFIX",
    );
    let transitions = must(
        backend.completed_native_transitions(&mut completed),
        "SWAP_TRANSITIONS",
    );
    let mut scan = must(
        backend.wallet.begin_runtime_scan(completed),
        "SWAP_SELECTED_SCAN_BEGIN",
    );
    scan.native_transitions(transitions.0, transitions.1);
    let mut chunks = 0;
    loop {
        chunks += 1;
        check(chunks <= 128, "SWAP_SCAN_BOUND");
        if must(
            backend
                .wallet
                .scan_runtime_chunk(&backend.crypto, &mut scan, 1),
            "SWAP_SELECTED_SCAN_CHUNK",
        ) {
            break;
        }
    }
    backend.view = must(
        backend
            .wallet
            .commit_runtime_replay(scan, &f.genesis, &f.pages()),
        "SWAP_SELECTED_SCAN_DURABLE",
    );
    check(backend.view.height() == height, "SWAP_PROTECTED_HEIGHT");
}
fn context(quote: &SignedAgreement, salt: &Secret, bytes: &[u8], role: Role) -> NativeSwapContext {
    NativeSwapContext {
        agreement: quote.terms.clone(),
        quote: quote.clone(),
        role,
        lock_b64: cec_api::encode(bytes),
        salt_b64: cec_api::encode(salt.as_bytes()),
    }
}
fn command(backend: &mut RuntimeBackend, operation: SwapNativeCommand) -> RuntimeResponse {
    must(
        backend.commands(TypedRuntimeCommand::SwapNative { operation }),
        "SWAP_TYPED_CONSUMER",
    )
}
fn funding_effect(quote: &SignedAgreement, bytes: &[u8]) -> cec_swap_core::adapter::PreparedEffect {
    let payload = must(
        Control::Seal {
            lock: bytes.to_vec(),
        }
        .encode_entry(),
        "SWAP_SEAL_PAYLOAD",
    );
    cec_swap_core::adapter::PreparedEffect {
        action: cec_swap_core::adapter::Action::FundCec,
        agreement_digest: must(quote.verify(), "SWAP_AGREEMENT_DIGEST"),
        adapter_version: 1,
        payload_digest: Sha256::digest(&payload).into(),
        payload,
        signer: cec_swap_core::adapter::SignerRef {
            scheme: cec_swap_core::adapter::SignerScheme::CecNative,
            provider: "native-wallet".into(),
            key_reference: "owned".into(),
        },
        fee: u128::from(quote.terms.fees.cec_native_fee),
        replacement_of: None,
    }
}
fn authorization_row(
    backend: &mut RuntimeBackend,
    effect: &cec_swap_core::adapter::PreparedEffect,
) -> serde_json::Value {
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-NATIVE-OUTBOX-v1\0");
    hash.update(effect.agreement_digest);
    hash.update(effect.payload_digest);
    let id: Id = hash.finalize().into();
    let mut key = b"native-outbox/".to_vec();
    key.extend(id);
    let raw = must(
        backend.wallet.runtime_record(&key),
        "SWAP_AUTHORIZATION_ROW",
    )
    .expect("SWAP_AUTHORIZATION_PRESENT");
    must(serde_json::from_slice(&raw), "SWAP_AUTHORIZATION_CODEC")
}
fn renewal(
    backend: &mut RuntimeBackend,
    ctx: &NativeSwapContext,
    effect: &cec_swap_core::adapter::PreparedEffect,
) {
    let latest = must(native_latest_time(1), "SWAP_INITIAL_TIME");
    let first = latest + 2;
    let intent = [19; 32];
    let authorize = |cap| SwapNativeCommand::AuthorizeFunding {
        context: ctx.clone(),
        effect: effect.clone(),
        intent,
        funding_valid_until: cap,
    };
    check(
        command(backend, authorize(first)).status == ResponseStatus::Observed,
        "SWAP_FIRST_AUTHORIZATION",
    );
    let old = authorization_row(backend, effect);
    check(old["authorization_sequence"] == 1, "SWAP_FIRST_AUDIT");
    let before = must(serde_json::to_vec(&old), "SWAP_OLD_AUDIT_CODEC");
    check(
        command(backend, authorize(first)).status == ResponseStatus::Observed,
        "SWAP_DUPLICATE_AUTHORIZATION",
    );
    check(
        must(
            serde_json::to_vec(&authorization_row(backend, effect)),
            "SWAP_DUPLICATE_CODEC",
        ) == before,
        "SWAP_DUPLICATE_NO_AUDIT",
    );
    // Capture the real selected production worker before its authorization
    // expires, then delay execution. The destination is a fresh isolated byte
    // probe; it is never a native node and receives no financial request.
    let Some(WorkJob::Network { ticket, mut job }) = must(
        backend.select_swap_network(),
        "SWAP_LIVE_ORIGINAL_JOB_SELECTION",
    ) else {
        panic!("SWAP_LIVE_ORIGINAL_JOB");
    };
    let listener = must(
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)),
        "SWAP_PRIVATE_HTTP_PROBE",
    );
    must(listener.set_nonblocking(true), "SWAP_HTTP_PROBE_BOUNDED");
    if let NativeNetworkJob::Swap { address, .. } = &mut job {
        *address = must(listener.local_addr(), "SWAP_HTTP_PROBE_ADDRESS");
    } else {
        panic!("SWAP_HTTP_JOB_KIND");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while must(native_latest_time(1), "SWAP_EXPIRED_TIME") < first {
        check(Instant::now() < deadline, "SWAP_EXPIRATION_WAIT_BOUND");
        std::thread::sleep(Duration::from_millis(20));
    }
    let clock = match &job {
        NativeNetworkJob::Swap { clock, .. } => clock.clone(),
        _ => unreachable!(),
    };
    let result = must(
        RuntimeBackend::network(job),
        "SWAP_EXPIRED_ACTUAL_HTTP_WORKER",
    );
    check(
        matches!(&result, NativeNetworkResult::Swap { reported: false }),
        "SWAP_EXPIRED_NO_NODE_ACK",
    );
    check(
        clock.financial_submissions.load(Ordering::Acquire) == 1,
        "SWAP_ONE_SCHEDULED_ATTEMPT",
    );
    check(
        matches!(listener.accept(), Err(error) if error.kind()==std::io::ErrorKind::WouldBlock),
        "SWAP_EXPIRED_NO_CONNECTION_OR_REQUEST_BYTES",
    );
    check(
        matches!(
            must(
                backend.apply_result(ticket, WorkerResult::Network(Ok(result))),
                "SWAP_EXPIRED_DURABLE_RESULT"
            ),
            Apply::DeferredRetained
        ),
        "SWAP_EXPIRED_ORIGINAL_RETAINED",
    );
    check(
        must(
            backend.select_swap_network(),
            "SWAP_EXPIRED_TIMER_SELECTION",
        )
        .is_none(),
        "SWAP_TIMER_CANNOT_RENEW",
    );
    check(
        authorization_row(backend, effect)["authorization_sequence"] == 1,
        "SWAP_TIMER_AUDIT_UNCHANGED",
    );
    check(
        command(
            backend,
            SwapNativeCommand::Submit {
                context: ctx.clone(),
                effect: effect.clone(),
                funding_valid_until: Some(first + 20),
                disclosure_valid_until: None,
            },
        )
        .status
            == ResponseStatus::Refused,
        "SWAP_RAW_SUBMIT_CANNOT_RENEW",
    );
    let new = must(native_latest_time(1), "SWAP_RENEWAL_TIME") + 20;
    check(
        command(backend, authorize(new)).status == ResponseStatus::Observed,
        "SWAP_EXACT_OWNER_REAUTHORIZATION",
    );
    let row = authorization_row(backend, effect);
    check(
        row["authorization_sequence"] == 2
            && row["effect"] == old["effect"]
            && row["lock_id"] == old["lock_id"]
            && row["authorization_intent"] == old["authorization_intent"],
        "SWAP_RENEWAL_EXACT_OPERATION",
    );
    check(
        command(backend, authorize(new)).status == ResponseStatus::Observed,
        "SWAP_RENEWED_DUPLICATE",
    );
    check(
        authorization_row(backend, effect)["authorization_sequence"] == 2,
        "SWAP_RENEWED_DUPLICATE_NO_AUDIT",
    );
    // This is the exact conservative marking routine used after authenticated
    // archive restore. Its storage crash/reopen case is separately non-native.
    must(
        mark_restored_native_funding_uncertain(&mut backend.wallet.store),
        "SWAP_ARCHIVE_UNCERTAINTY",
    );
    must(
        backend.wallet.refresh_view(&mut backend.view),
        "SWAP_ARCHIVE_SELECTED_VIEW",
    );
    check(
        command(backend, authorize(new + 10)).status == ResponseStatus::Refused,
        "SWAP_RESTORED_REAUTHORIZATION_REFUSAL",
    );
    check(
        authorization_row(backend, effect)["authorization_sequence"] == 2,
        "SWAP_RESTORE_CANNOT_APPEND_AUTHORITY",
    );
}
fn provenance(
    backend: &mut RuntimeBackend,
    ctx: &NativeSwapContext,
    branch: NativeBranch,
    tx: Id,
    spent: bool,
) {
    let response = command(
        backend,
        SwapNativeCommand::ReceivedSpent {
            context: ctx.clone(),
            branch,
            ordinary_txid: tx,
        },
    );
    check(
        response.status == ResponseStatus::Observed,
        "SWAP_PROVENANCE_OBSERVATION",
    );
    let Some(SwapNativeResponse::ReceivedSpent {
        owned_outputs,
        spendable_outputs,
        consumed_by_ordinary_tx,
        ordinary_included,
        release_height,
        checkpoint,
        ..
    }) = response.swap_native
    else {
        panic!("SWAP_PROVENANCE_SHAPE")
    };
    check(
        owned_outputs == 2 && release_height == 4 && checkpoint.height == if spent { 5 } else { 4 },
        "SWAP_SELECTED_RELEASE_PROVENANCE",
    );
    check(
        if spent {
            ordinary_included && consumed_by_ordinary_tx == 1 && spendable_outputs == 0
        } else {
            !ordinary_included && consumed_by_ordinary_tx == 0 && spendable_outputs == 2
        },
        "SWAP_EXPECTED_PAYOUT_CONSUMPTION",
    );
}
fn prepare_signed_current(
    backend: &mut RuntimeBackend,
    intent: Id,
    quote: &SignedAgreement,
    salt: &Secret,
) -> Vec<u8> {
    must(quote.verify(), "SWAP_CURRENT_QUOTE");
    let a = &quote.terms;
    let terms = cec_crypto::swap::SwapPublicTerms {
        context: cec_crypto::PaymentContext {
            network_id: a.cec_network,
            config_hash: a.cec_configuration,
            profile_id: a.native_profile,
            fee: a.fees.cec_native_fee,
        },
        genesis_hash: a.cec_genesis,
        capability_version: cec_crypto::swap::SWAP_CAPABILITY_VERSION,
        nonce: a.nonce,
        secret_hash: a.hashlock,
        expiry_unix_seconds: a.cec_expiry,
        activation_cutoff_unix_seconds: a.cec_activation_cutoff,
        minimum_remaining_seconds: a.cec_minimum_remaining,
        fee_policy_id: a.cec_fee_policy,
        private_terms_commitment: must(a.private_commitment(salt), "SWAP_CURRENT_COMMITMENT"),
    };
    let request = |raw: &[u8]| {
        let address = Option::from(cec_crypto::Address::from_raw_address_bytes(&must(
            raw.try_into(),
            "SWAP_CURRENT_ADDRESS_LENGTH",
        )))
        .expect("SWAP_CURRENT_ADDRESS");
        PaymentRequest {
            network: a.cec_network,
            receiver: address,
            amount: a.cec_min_receive,
        }
    };
    let proof = must(
        backend.wallet.reserve_swap_proof(
            &mut backend.view,
            intent,
            &terms,
            &request(&a.cec_claim_destination),
            &request(&a.cec_refund_destination),
        ),
        "SWAP_CURRENT_RESERVATION",
    );
    let result = must(proof.prove(&backend.crypto), "SWAP_CURRENT_GENUINE_PROOF");
    let checked = must(
        backend
            .wallet
            .check_swap_proof(&backend.crypto, &mut backend.view, result),
        "SWAP_CURRENT_CHECKED_PROOF",
    );
    must(
        backend.wallet.publish_swap_proof(checked),
        "SWAP_CURRENT_PUBLISH",
    );
    must(
        backend.wallet.refresh_view(&mut backend.view),
        "SWAP_CURRENT_REFRESH",
    );
    must(backend.wallet.swap_outbox(intent), "SWAP_CURRENT_OUTBOX")
        .expect("SWAP_CURRENT_OUTBOX_PRESENT")
        .bytes
}
fn lifecycle(
    plan: &Plan,
    root: &Path,
    branch: SwapBranch,
    migrate_active: bool,
    test_renewal: bool,
    public_readiness: bool,
) {
    let mut f = Fixture::fresh_swap(root, plan);
    // Past authenticated fixture time reaches refund maturity without a wall
    // sleep or a future-dated chain. Freshness authorization is tested separately.
    let fixture_time = public_readiness.then(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("PUBLIC_NATIVE_FIXTURE_TIME")
            .as_secs()
            .checked_sub(1100)
            .expect("PUBLIC_NATIVE_FIXTURE_EPOCH")
    });
    let (quote, salt, secret) = if public_readiness {
        agreement_for_claim_with_amount_at(&f, &f.address, 0, 101, fixture_time)
    } else {
        agreement(&f)
    };
    let native_intent = [21; 32];
    let exact = {
        let mut backend = f.migrate();
        prepare_signed_current(&mut backend, native_intent, &quote, &salt)
    };
    let seal = Control::Seal {
        lock: exact.clone(),
    };
    let seal_id = must(seal.id(), "SWAP_SEAL_ID");
    let mut schedule = Schedule::new(&f);
    schedule.append(
        &f.genesis.crypto(),
        timestamp(1_700_000_000, 0, 1),
        vec![must(seal.encode_entry(), "SWAP_SEAL_ENTRY")],
    );
    let time = fixture_time.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("SWAP_NATIVE_TIME")
            .as_secs()
    });
    schedule.append(&f.genesis.crypto(), timestamp(time, 0, 2), vec![]);
    if migrate_active {
        let fund = must(
            schedule.ledger.build_swap_funding(
                &f.genesis.crypto(),
                timestamp(time, 1, 3),
                seal_id,
                reports(&f, &schedule.ledger, seal_id),
                vec![],
            ),
            "SWAP_AUTHENTIC_REPORT_FUNDING",
        );
        schedule.append(
            &f.genesis.crypto(),
            timestamp(time, 1, 3),
            vec![must(fund.encode_entry(), "SWAP_FUND_ENTRY")],
        );
    }
    schedule.publish(&mut f, plan, "prefix-initial");
    let mut backend = f.reopen();
    scan_to(&f, &mut backend, if migrate_active { 3 } else { 2 });
    if migrate_active {
        check(
            must(
                backend.view.swap_record(&seal_id),
                "SWAP_CURRENT_ACTIVE_RECORD",
            )
            .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active),
            "SWAP_CURRENT_ACTUAL_ACTIVE",
        );
        drop(backend);
        backend = f.reopen();
    }
    backend.swap_clock_uncertainty = Some(1);
    let saved = must(
        backend.wallet.swap_outbox(native_intent),
        "SWAP_CURRENT_OUTBOX",
    )
    .expect("SWAP_CURRENT_PRESENT");
    check(
        saved.bytes == exact && saved.inputs[0] != saved.inputs[1],
        "SWAP_CURRENT_EXACT_SUITE_BYTES",
    );
    for nf in saved.inputs {
        check(
            must(
                backend.wallet.store.lock_data(&nf),
                "SWAP_CURRENT_ORIGINAL_LOCK",
            )
            .is_some_and(|l| l.original == native_intent && l.current_child.is_none()),
            "SWAP_CURRENT_LOCKS_PERMANENT",
        );
        if migrate_active {
            check(
                must(backend.view.spend(&nf), "SWAP_CURRENT_INPUT_SPEND") == Some(saved.lock_id),
                "SWAP_CURRENT_BURNED_INPUT_RECONCILIATION",
            );
        }
    }
    let fund_context = context(&quote, &salt, &exact, Role::CecContributor);
    if test_renewal {
        renewal(&mut backend, &fund_context, &funding_effect(&quote, &exact));
    }
    if !migrate_active {
        let fund = must(
            schedule.ledger.build_swap_funding(
                &f.genesis.crypto(),
                timestamp(time, 1, 3),
                seal_id,
                reports(&f, &schedule.ledger, seal_id),
                vec![],
            ),
            "SWAP_AUTHENTIC_REPORT_FUNDING",
        );
        schedule.append(
            &f.genesis.crypto(),
            timestamp(time, 1, 3),
            vec![must(fund.encode_entry(), "SWAP_FUND_ENTRY")],
        );
    }
    let (release, role, branch_dto, release_seconds) = match branch {
        SwapBranch::Claim => (
            Control::Claim {
                lock_id: saved.lock_id,
                secret: *secret.as_bytes(),
            },
            Role::ExternalContributor,
            NativeBranch::Claim,
            time,
        ),
        SwapBranch::Refund => (
            Control::Refund {
                lock_id: saved.lock_id,
            },
            Role::CecContributor,
            NativeBranch::Refund,
            quote.terms.cec_expiry,
        ),
    };
    schedule.append(
        &f.genesis.crypto(),
        timestamp(release_seconds, 2, 4),
        vec![must(release.encode_entry(), "SWAP_RELEASE_ENTRY")],
    );
    schedule.publish(&mut f, plan, "prefix-release");
    scan_to(&f, &mut backend, 4);
    let ctx = context(&quote, &salt, &exact, role);
    provenance(&mut backend, &ctx, branch_dto, [22; 32], false);
    if public_readiness {
        public_readiness_observation(
            &mut backend,
            &f.config.wallet_dir,
            &ctx,
            release_seconds,
            2,
            true,
        );
        let mut nonrecipient = ctx.clone();
        nonrecipient.role = match role {
            Role::ExternalContributor => Role::CecContributor,
            Role::CecContributor => Role::ExternalContributor,
        };
        public_readiness_observation(
            &mut backend,
            &f.config.wallet_dir,
            &nonrecipient,
            release_seconds,
            2,
            false,
        );
    }
    drop(backend);
    let mut backend = f.reopen();
    backend.swap_clock_uncertainty = Some(1);
    check(
        backend.view.height() == 4
            && must(backend.wallet.store.metadata(), "SWAP_RESTART_SCAN_CURSOR").swap_scan_count
                == 1,
        "SWAP_RELEASE_DURABLE_RESTART",
    );
    let local = [23; 16];
    check(
        must(
            backend.commands(TypedRuntimeCommand::Prepare {
                command_id: hex::encode(local),
                address: f.address.clone(),
                amount: 150,
            }),
            "SWAP_RECIPIENT_ORDINARY_PREPARE",
        )
        .status
            == ResponseStatus::Accepted,
        "SWAP_RECIPIENT_RESPEND_ADMITTED",
    );
    let tx = publish_held(&mut backend);
    // Prepare acknowledges queue admission. The genuine proof selection and
    // immutable outbox publication above establish the actual input locks.
    if public_readiness {
        public_readiness_observation(
            &mut backend,
            &f.config.wallet_dir,
            &ctx,
            release_seconds,
            2,
            false,
        );
    }
    let command_id = backend
        .id(&hex::encode(local))
        .expect("SWAP_ORDINARY_INTENT");
    let submission = must(
        backend
            .wallet
            .selected_outbox(&backend.crypto, &mut backend.view, command_id),
        "SWAP_GENUINE_ORDINARY_WITNESS_RESPEND",
    );
    check(*submission.tx_id() == tx, "SWAP_ORDINARY_EXACT_TX");
    let receipt = ordinary_entry(&f, &schedule.ledger, submission.bytes());
    schedule.append(
        &f.genesis.crypto(),
        timestamp(release_seconds, 3, 5),
        vec![receipt],
    );
    schedule.publish(&mut f, plan, "prefix-respend");
    scan_to(&f, &mut backend, 5);
    provenance(&mut backend, &ctx, branch_dto, tx, true);
    if public_readiness {
        public_readiness_observation(
            &mut backend,
            &f.config.wallet_dir,
            &ctx,
            release_seconds,
            3,
            false,
        );
    }
    check(
        schedule.ledger.issued() == 202
            && schedule.ledger.collected_fees() == 2
            && schedule.ledger.tree_size() == 6,
        "SWAP_NATIVE_AND_ORDINARY_SUPPLY_ACCOUNTING",
    );
    must(
        backend.wallet.store.audit(),
        "SWAP_FINAL_DURABLE_BACKING_AUDIT",
    );
    drop(backend);
    let mut backend = f.reopen();
    backend.swap_clock_uncertainty = Some(1);
    provenance(&mut backend, &ctx, branch_dto, tx, true);
}
#[test]
#[ignore = "genuine signed native checkpoints, escrow proofs, active current reopen and ordinary re-spend; immutable plan required"]
fn genuine_actor_signed_release_respend_current_reopen_and_authorization_renewal() {
    let plan = Plan::load();
    plan.verify();
    lifecycle(
        &plan,
        &plan.fixture_root.join("renewal-claim"),
        SwapBranch::Claim,
        false,
        true,
        false,
    );
    lifecycle(
        &plan,
        &plan.fixture_root.join("active-current-reopen-claim"),
        SwapBranch::Claim,
        true,
        false,
        false,
    );
    lifecycle(
        &plan,
        &plan.fixture_root.join("active-current-reopen-refund"),
        SwapBranch::Refund,
        true,
        false,
        false,
    );
    plan.verify();
}

// Parent-assigned separate owner: the child reuses this maintained genuine
// fixture and authentic signed-prefix helper without another signing framework.
#[path = "runtime_wallet_unknown_operation_tests.rs"]
mod unknown_operations;

#[path = "runtime_swap_recovery_tests.rs"]
mod recovery_tests;

fn public_readiness_observation(
    backend: &mut RuntimeBackend,
    socket_parent: &Path,
    ctx: &NativeSwapContext,
    seconds: u64,
    nanos: u32,
    ready: bool,
) {
    let response = command(
        backend,
        SwapNativeCommand::ObservePublic {
            context: ctx.clone(),
        },
    );
    check(
        response.status == ResponseStatus::Observed,
        "PUBLIC_NATIVE_OBSERVED",
    );
    let Some(SwapNativeResponse::ObservationPublic {
        version,
        evidence,
        common_now_latest,
    }) = response.swap_native
    else {
        panic!("PUBLIC_NATIVE_V2_REQUIRED")
    };
    check(
        version == 2 && evidence.time.seconds == seconds && evidence.time.nanoseconds == nanos,
        "PUBLIC_NATIVE_AUTHENTICATED_NANOSECONDS",
    );
    check(
        evidence.cursor.native_time == seconds
            && evidence.cursor.undo_digest == backend.view.state_hash()
            && evidence.evidence_ref != [0; 32]
            && common_now_latest >= evidence.observed_at,
        "PUBLIC_NATIVE_EXACT_CURSOR_BINDING",
    );
    check(
        evidence.recipient_spendable == ready,
        if ready {
            "PUBLIC_NATIVE_RELEASE_PAYOUT_READY"
        } else if nanos == 3 {
            "PUBLIC_NATIVE_SPENT_PAYOUT_NOT_READY"
        } else if matches!(
            (&evidence.state, ctx.role),
            (
                cec_swap_core::adapter::LegState::Claimed { .. },
                Role::ExternalContributor
            ) | (
                cec_swap_core::adapter::LegState::Refunded { .. },
                Role::CecContributor
            )
        ) {
            "PUBLIC_NATIVE_LOCKED_PAYOUT_NOT_READY"
        } else {
            "PUBLIC_NATIVE_NONRECIPIENT_PAYOUT_UNKNOWN"
        },
    );
    // Exercise the actual adapter through owner-authenticated Unix IPC; the
    // response is produced by this same genuine protected backend, not a DTO stub.
    let socket = socket_parent.join("p.sock");
    let (normal, normal_rx) = std::sync::mpsc::sync_channel(1);
    let (control, _control_rx) = std::sync::mpsc::sync_channel(1);
    let (emergency, _emergency_rx) = std::sync::mpsc::sync_channel(1);
    let server = must(
        crate::runtime_ipc::UnixServer::bind(
            &socket,
            crate::runtime_ipc::RuntimeChannels {
                normal,
                control,
                emergency,
            },
        ),
        "PUBLIC_NATIVE_AUTHENTICATED_SERVER",
    );
    let mut adapter = must(
        crate::swap_actor_client::ActorCecWallet::new(
            socket,
            ctx.quote.clone(),
            must(
                cec_api::decode(&ctx.lock_b64, cec_crypto::swap::SWAP_LOCK_BYTES),
                "PUBLIC_NATIVE_LOCK",
            ),
            Secret::from_bytes(
                must(cec_api::decode(&ctx.salt_b64, 32), "PUBLIC_NATIVE_SALT")
                    .try_into()
                    .expect("PUBLIC_NATIVE_SALT_LENGTH"),
            ),
            ctx.role,
        ),
        "PUBLIC_NATIVE_ADAPTER",
    );
    let through_adapter = std::thread::scope(|scope| {
        let client = scope.spawn(|| {
            cec_swap_core::adapter::NativeCecLeg::observe_native_public(
                &mut adapter,
                &ctx.agreement,
            )
        });
        let message = must(
            normal_rx.recv_timeout(Duration::from_secs(2)),
            "PUBLIC_NATIVE_IPC_DELIVERY",
        );
        check(
            matches!(
                &message.command,
                TypedRuntimeCommand::SwapNative {
                    operation: SwapNativeCommand::ObservePublic { .. }
                }
            ),
            "PUBLIC_NATIVE_VERSIONED_REQUEST",
        );
        let response = must(
            backend.commands(message.command),
            "PUBLIC_NATIVE_ACTOR_EXECUTION",
        );
        must(
            message.reply.try_send(response),
            "PUBLIC_NATIVE_IPC_RESPONSE",
        );
        must(
            must(client.join(), "PUBLIC_NATIVE_CLIENT_JOIN"),
            "PUBLIC_NATIVE_CLIENT_OBSERVATION",
        )
    });
    check(
        through_adapter.0.time == evidence.time
            && through_adapter.0.cursor == evidence.cursor
            && through_adapter.0.branches == evidence.branches
            && through_adapter.0.recipient_spendable == ready
            && through_adapter.1 >= common_now_latest,
        "PUBLIC_NATIVE_ACTUAL_ADAPTER_MATCHES_PROTECTED_BACKEND",
    );
    drop(server);
    // The old response remains seconds-only and has no synthesized public proof.
    let historical = command(
        backend,
        SwapNativeCommand::Observe {
            context: ctx.clone(),
        },
    );
    check(
        matches!(
            historical.swap_native,
            Some(SwapNativeResponse::Observation { .. })
        ),
        "PUBLIC_NATIVE_HISTORICAL_OBSERVATION_UNCHANGED",
    );
}

#[test]
#[ignore = "focused genuine signed native claim/refund, recipient witness readiness and nanos; immutable plan required"]
fn genuine_public_native_time_and_recipient_readiness() {
    let plan = Plan::load();
    plan.verify();
    lifecycle(
        &plan,
        &plan.fixture_root.join("public-native-claim"),
        SwapBranch::Claim,
        false,
        false,
        true,
    );
    lifecycle(
        &plan,
        &plan.fixture_root.join("public-native-refund"),
        SwapBranch::Refund,
        false,
        false,
        true,
    );
    plan.verify();
}

#[cfg(feature = "local-fault-tests")]
#[path = "runtime_phase4_payment_tests.rs"]
mod phase4_payment_tests;
