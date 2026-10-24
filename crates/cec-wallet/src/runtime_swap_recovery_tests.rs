//! Recovery qualification over genuine signed native checkpoints and original
//! encrypted wallet histories. No native financial server is launched.
use super::*;
use crate::runtime_daemon::{PublicCacheState, RuntimeEnvironment, RuntimeError};
use cec_swap_core::adapter::{Action, PreparedEffect, SignerRef, SignerScheme};

pub(super) fn configuration(f: &Fixture, path: &Path) {
    let original = f
        .config
        .engine_genesis_file
        .parent()
        .unwrap()
        .join("config.json");
    let mut value: serde_json::Value = must(
        serde_json::from_slice(&read_bounded(&original, 65536)),
        "RECOVERY_CONFIG_DATA",
    );
    value["wallet_dir"] = serde_json::json!(f.config.wallet_dir);
    value["keyring_dir"] = serde_json::json!(f.config.keyring_dir);
    value["public_pages_v2"] = serde_json::json!(f.pages());
    value["history_cache"] = serde_json::json!(f.config.history_cache);
    value["swap_clock_uncertainty_seconds"] = serde_json::json!(1);
    let raw = encoded(&value);
    if path.exists() {
        must(fs::write(path, &raw), "RECOVERY_CONFIG_UPDATE");
    } else {
        write600(path, &raw);
    }
}
fn capture_keyring(source: &Path, target: &Path, count: &mut usize, bytes: &mut usize) {
    private_dir(target);
    let entries = must(fs::read_dir(source), "RECOVERY_KEYRING_READ");
    for entry in entries {
        let entry = must(entry, "RECOVERY_KEYRING_ENTRY");
        *count += 1;
        check(*count <= 512, "RECOVERY_KEYRING_ENTRY_BOUND");
        let info = must(
            fs::symlink_metadata(entry.path()),
            "RECOVERY_KEYRING_METADATA",
        );
        check(
            info.uid() == unsafe { libc::geteuid() }
                && info.mode() & 0o077 == 0
                && !info.file_type().is_symlink(),
            "RECOVERY_KEYRING_PRIVATE",
        );
        let destination = target.join(entry.file_name());
        if info.is_dir() {
            capture_keyring(&entry.path(), &destination, count, bytes);
        } else {
            check(info.is_file(), "RECOVERY_KEYRING_REGULAR");
            let raw = Zeroizing::new(must(
                crate::secret_store::read_private(&entry.path(), 1024 * 1024),
                "RECOVERY_KEYRING_BYTES",
            ));
            *bytes += raw.len();
            check(*bytes <= 16 * 1024 * 1024, "RECOVERY_KEYRING_BYTE_BOUND");
            write600(&destination, &raw);
            must(
                fs::set_permissions(
                    &destination,
                    std::os::unix::fs::PermissionsExt::from_mode(info.mode() & 0o777),
                ),
                "RECOVERY_KEYRING_EXACT_MODE",
            );
        }
    }
}
/// The opaque production snapshot owns the sole writer throughout full keyring
/// capture. Restore uses a fresh wallet/cache and the exact captured keyring.
pub(super) fn archive_restore(f: &Fixture, root: &Path) -> Fixture {
    let config_file = f
        .config
        .wallet_dir
        .parent()
        .expect("RECOVERY_WALLET_PARENT")
        .join("config.json");
    configuration(f, &config_file);
    let environment = must(
        RuntimeEnvironment::load(&config_file),
        "RECOVERY_ENVIRONMENT",
    );
    check(
        environment.validated_genesis().ledger().genesis_hash()
            == f.genesis.ledger().genesis_hash(),
        "RECOVERY_PUBLIC_GENESIS_ACCESSOR",
    );
    private_dir(root);
    let archive = root.join("wallet.archive");
    let mut snapshot = must(
        environment.export_archive_locked(
            &config_file,
            &archive,
            Instant::now() + Duration::from_secs(300),
        ),
        "RECOVERY_LOCKED_EXPORT",
    );
    let generation = snapshot.report().private_generation;
    let height = snapshot.report().verified_height;
    check(
        matches!(
            environment.export_archive_locked(
                &config_file,
                &root.join("busy.archive"),
                Instant::now() + Duration::from_secs(5)
            ),
            Err(RuntimeError::Busy)
        ),
        "RECOVERY_SNAPSHOT_RETAINS_WRITER",
    );
    capture_keyring(&f.config.keyring_dir, &root.join("keyring"), &mut 0, &mut 0);
    must(
        snapshot.check_current(),
        "RECOVERY_CAPTURE_CURRENT_PROTECTED_HEAD",
    );
    check(
        snapshot.report().private_generation == generation,
        "RECOVERY_CAPTURE_GENERATION",
    );
    drop(snapshot);
    private_dir(&root.join("wallet"));
    let original = read_bounded(&config_file, 65536);
    let mut value: serde_json::Value = must(
        serde_json::from_slice(&original),
        "RECOVERY_RESTORE_CONFIGURATION",
    );
    value["wallet_dir"] = serde_json::json!(root.join("wallet"));
    value["keyring_dir"] = serde_json::json!(root.join("keyring"));
    value["public_pages_v2"] = serde_json::json!(root.join("public-pages"));
    let restored_config = root.join("config.json");
    write600(&restored_config, &encoded(&value));
    let report = must(
        environment.restore_swap_archive(
            &restored_config,
            &archive,
            Instant::now() + Duration::from_secs(300),
        ),
        "RECOVERY_AUTHENTIC_ARCHIVE_RESTORE",
    );
    check(
        report.verified_height == height
            && matches!(report.public_cache, PublicCacheState::RepairRequired),
        "RECOVERY_CACHE_REPAIR_REQUIRED",
    );
    let repaired = root.join("repaired-public-pages");
    let report = must(
        environment.repair_cache(
            &restored_config,
            &repaired,
            Instant::now() + Duration::from_secs(300),
        ),
        "RECOVERY_AUTHENTIC_PUBLIC_REPAIR",
    );
    check(
        report.verified_height == height
            && matches!(report.public_cache, PublicCacheState::Verified),
        "RECOVERY_REPAIR_EXACT_PROTECTED_HEIGHT",
    );
    value["public_pages_v2"] = serde_json::json!(repaired);
    must(
        fs::write(&restored_config, &encoded(&value)),
        "RECOVERY_REPAIRED_CONFIG",
    );
    Fixture {
        config: must(
            Config::read(&restored_config),
            "RECOVERY_RESTORED_CONFIG_VALIDATE",
        ),
        genesis: f.genesis.clone(),
        address: f.address.clone(),
        signers: None,
    }
}
fn watch(f: &Fixture, root: &Path) -> Fixture {
    private_dir(root);
    let setup = must(
        WalletSetup::create(
            &root.join("wallet"),
            &root.join("keyring"),
            f.context().network,
            f.context().profile,
        ),
        "RECOVERY_WATCH_SETUP",
    );
    let address = must(setup.receiver(), "RECOVERY_WATCH_ADDRESS");
    drop(setup);
    let original = f
        .config
        .engine_genesis_file
        .parent()
        .unwrap()
        .join("config.json");
    let mut value: serde_json::Value = must(
        serde_json::from_slice(&read_bounded(&original, 65536)),
        "RECOVERY_WATCH_CONFIGURATION",
    );
    value["wallet_dir"] = serde_json::json!(root.join("wallet"));
    value["keyring_dir"] = serde_json::json!(root.join("keyring"));
    value["public_pages_v2"] = serde_json::json!(root.join("public-pages"));
    value["history_cache"] = serde_json::json!(f.config.history_cache);
    value["swap_clock_uncertainty_seconds"] = serde_json::json!(1);
    let path = root.join("config.json");
    write600(&path, &encoded(&value));
    Fixture {
        config: must(Config::read(&path), "RECOVERY_WATCH_VALIDATE"),
        genesis: f.genesis.clone(),
        address,
        signers: None,
    }
}
fn prepare_original(f: &Fixture, quote: &SignedAgreement, salt: &Secret, intent: Id) -> Vec<u8> {
    let mut backend = f.migrate();
    prepare_signed_current(&mut backend, intent, quote, salt)
}
fn sealed(f: &Fixture, quote: &SignedAgreement, exact: &[u8]) -> (Schedule, Id, u64) {
    let seal = Control::Seal {
        lock: exact.to_vec(),
    };
    let id = must(seal.id(), "RECOVERY_SEAL_ID");
    let mut schedule = Schedule::new(f);
    schedule.append(
        &f.genesis.crypto(),
        timestamp(1_700_000_000, 0, 1),
        vec![must(seal.encode_entry(), "RECOVERY_SEAL_ENTRY")],
    );
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    check(
        time < quote.terms.cec_activation_cutoff,
        "RECOVERY_NATIVE_TIME",
    );
    schedule.append(&f.genesis.crypto(), timestamp(time, 0, 2), vec![]);
    (schedule, id, time)
}
fn fund(f: &Fixture, s: &mut Schedule, id: Id, time: u64) {
    let entry = must(
        s.ledger.build_swap_funding(
            &f.genesis.crypto(),
            timestamp(time, 1, 3),
            id,
            reports(f, &s.ledger, id),
            vec![],
        ),
        "RECOVERY_GENUINE_FUNDING",
    );
    s.append(
        &f.genesis.crypto(),
        timestamp(time, 1, 3),
        vec![must(entry.encode_entry(), "RECOVERY_FUND_ENTRY")],
    );
}
fn release_effect(quote: &SignedAgreement, control: Control, action: Action) -> PreparedEffect {
    let payload = must(control.encode_entry(), "RECOVERY_EXACT_CONTROL");
    PreparedEffect {
        action,
        agreement_digest: must(quote.verify(), "RECOVERY_SIGNED_QUOTE"),
        adapter_version: 1,
        payload_digest: Sha256::digest(&payload).into(),
        payload,
        signer: SignerRef {
            scheme: SignerScheme::CecNative,
            provider: "native-wallet".into(),
            key_reference: "owned".into(),
        },
        fee: 0,
        replacement_of: None,
    }
}
fn public_terms(
    quote: &SignedAgreement,
    salt: &Secret,
) -> cec_swap_core::Result<cec_crypto::swap::SwapPublicTerms> {
    let a = &quote.terms;
    Ok(cec_crypto::swap::SwapPublicTerms {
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
        private_terms_commitment: a.private_commitment(salt)?,
    })
}
fn claim_submit(
    ctx: &NativeSwapContext,
    effect: &PreparedEffect,
    cap: Option<u64>,
) -> SwapNativeCommand {
    SwapNativeCommand::Submit {
        context: ctx.clone(),
        effect: effect.clone(),
        funding_valid_until: None,
        disclosure_valid_until: cap,
    }
}
fn some_prepare(ctx: &NativeSwapContext, secret: &Secret, cap: u64) -> SwapNativeCommand {
    SwapNativeCommand::Prepare {
        context: ctx.clone(),
        action: Action::ClaimCec,
        intent: [44; 32],
        signer: SignerRef {
            scheme: SignerScheme::CecNative,
            provider: "native-wallet".into(),
            key_reference: "owned".into(),
        },
        secret_b64: Some(cec_api::encode(secret.as_bytes())),
        funding_valid_until: None,
        disclosure_valid_until: Some(cap),
    }
}
fn restored_watch(plan: &Plan, root: &Path) {
    let mut f = Fixture::fresh_swap(&root.join("funder"), plan);
    let mut recipient = watch(&f, &root.join("recipient"));
    let (quote, salt, secret) = agreement_for_claim(&f, &recipient.address);
    let exact = prepare_original(&f, &quote, &salt, [40; 32]);
    let (mut schedule, seal, time) = sealed(&f, &quote, &exact);
    fund(&f, &mut schedule, seal, time);
    schedule.publish(&mut f, plan, "recovery-active");
    recipient.config.history_cache = f.config.history_cache.clone();
    let mut original = recipient.migrate_at_height(3);
    original.swap_clock_uncertainty = Some(1);
    check(
        must(
            original.wallet.store.metadata(),
            "RECOVERY_EMPTY_WATCH_METADATA",
        )
        .swap_count
            == 0
            && original.meta.swap_network_active == 0,
        "RECOVERY_NO_OWN_NATIVE_INTENT_OR_QUEUE",
    );
    let ctx = context(&quote, &salt, &exact, Role::ExternalContributor);
    let lock = must(
        f.genesis.crypto().verify_swap_lock(
            &exact,
            &schedule.ledger.payment_context(),
            &schedule.ledger.genesis_hash(),
            schedule.ledger.accepted_roots(),
        ),
        "RECOVERY_VERIFIED_LOCK",
    );
    let effect = release_effect(
        &quote,
        Control::Claim {
            lock_id: *lock.lock_id(),
            secret: *secret.as_bytes(),
        },
        Action::ClaimCec,
    );
    let cap = must(native_latest_time(1), "RECOVERY_DISCLOSURE_TIME") + 60;
    let active_config = recipient
        .config
        .wallet_dir
        .parent()
        .unwrap()
        .join("config.json");
    configuration(&recipient, &active_config);
    let active_environment = must(
        RuntimeEnvironment::load(&active_config),
        "RECOVERY_PUBLIC_BOOTSTRAP_WITH_ACTIVE_WRITER",
    );
    check(
        active_environment
            .validated_genesis()
            .ledger()
            .genesis_hash()
            == f.genesis.ledger().genesis_hash(),
        "RECOVERY_READ_ONLY_GENESIS_WITH_ACTIVE_WRITER",
    );
    check(
        matches!(
            active_environment.export_archive_locked(
                &active_config,
                &root.join("active-writer.archive"),
                Instant::now() + Duration::from_secs(5)
            ),
            Err(RuntimeError::Busy)
        ),
        "RECOVERY_ACTIVE_WRITER_EXPORT_REFUSED",
    );
    drop(original);
    let empty = archive_restore(&recipient, &root.join("empty-restore"));
    let mut restored = empty.reopen();
    restored.swap_clock_uncertainty = Some(1);
    check(
        command(&mut restored, some_prepare(&ctx, &secret, cap)).error_code
            == Some(ResponseCode::AuthorityGuarded),
        "RECOVERY_EMPTY_WATCH_FIRST_PREPARE_REFUSED",
    );
    check(
        command(&mut restored, claim_submit(&ctx, &effect, Some(cap))).error_code
            == Some(ResponseCode::AuthorityGuarded),
        "RECOVERY_EMPTY_WATCH_FIRST_SUBMIT_REFUSED",
    );
    check(
        restored.meta.swap_network_active == 0 && restored.select_swap_network().unwrap().is_none(),
        "RECOVERY_EMPTY_WATCH_NO_DISPATCH",
    );
    drop(restored);
    let mut original = recipient.reopen();
    original.swap_clock_uncertainty = Some(1);
    check(
        command(&mut original, claim_submit(&ctx, &effect, Some(cap))).status
            == ResponseStatus::Observed,
        "RECOVERY_ORIGINAL_PRIVATE_CLAIM_QUEUED",
    );
    let before = authorization_row(&mut original, &effect);
    check(
        before["disclosure_valid_until"].as_u64() == Some(cap),
        "RECOVERY_ORIGINAL_SOME_CAP",
    );
    drop(original);
    let queued = archive_restore(&recipient, &root.join("queued-restore"));
    let mut restored = queued.reopen();
    restored.swap_clock_uncertainty = Some(1);
    check(
        restored.select_swap_network().unwrap().is_none(),
        "RECOVERY_RESTORED_SOME_TIMER_REFUSED",
    );
    check(
        command(&mut restored, claim_submit(&ctx, &effect, Some(cap))).error_code
            == Some(ResponseCode::AuthorityGuarded),
        "RECOVERY_RESTORED_SOME_RETRY_REFUSED",
    );
    check(
        command(&mut restored, claim_submit(&ctx, &effect, None)).status
            == ResponseStatus::Observed,
        "RECOVERY_EXPLICIT_OWNER_PUBLIC_RECOVERY",
    );
    let after = authorization_row(&mut restored, &effect);
    check(
        before == after,
        "RECOVERY_ORIGINAL_SECRET_EFFECT_AND_CAP_IMMUTABLE",
    );
    let generation = restored.wallet.store.generation();
    check(
        command(&mut restored, claim_submit(&ctx, &effect, None)).status
            == ResponseStatus::Observed
            && restored.wallet.store.generation() == generation,
        "RECOVERY_DUPLICATE_PUBLIC_AUTHORIZATION_NO_COMMIT",
    );
    check(
        restored.meta.swap_network_active == 1,
        "RECOVERY_EXACT_SINGLE_RESTORED_QUEUE",
    );
    // The prior guarded visit retained the sole row's cursor. One normal tick
    // reaches the bounded range end and resets it; the next revisits that row.
    check(
        restored.select_swap_network().unwrap().is_none(),
        "RECOVERY_TIMER_CURSOR_WRAPS_WITHOUT_REAUTHORIZATION",
    );
    check(
        restored.select_swap_network().unwrap().is_some(),
        "RECOVERY_EXPLICIT_PUBLIC_AUTHORIZATION_TIMER_ELIGIBLE",
    );
    must(
        restored.wallet.store.audit(),
        "RECOVERY_RECIPIENT_CONTROL_BACKING_AUDIT",
    );
}
fn pre_fund_archive(plan: &Plan, root: &Path) {
    let mut f = Fixture::fresh_swap(&root.join("original"), plan);
    let (quote, salt, _secret) = agreement(&f);
    let intent = [51; 32];
    let exact = prepare_original(&f, &quote, &salt, intent);
    let (mut schedule, seal, time) = sealed(&f, &quote, &exact);
    schedule.publish(&mut f, plan, "recovery-sealed");
    let mut original = f.reopen();
    scan_to(&f, &mut original, 2);
    drop(original);
    let mut restored_fixture = archive_restore(&f, &root.join("prefund-restore"));
    fund(&f, &mut schedule, seal, time);
    schedule.publish(&mut f, plan, "recovery-funded");
    restored_fixture.config.history_cache = f.config.history_cache.clone();
    let mut restored = restored_fixture.reopen();
    restored.swap_clock_uncertainty = Some(1);
    scan_to(&restored_fixture, &mut restored, 3);
    let saved = must(
        restored.wallet.swap_outbox(intent),
        "RECOVERY_RETAINED_NATIVE_OUTBOX",
    )
    .expect("RECOVERY_RETAINED_NATIVE_PRESENT");
    check(saved.bytes == exact, "RECOVERY_PREFUND_EXACT_LOCK_RETAINED");
    for nf in saved.inputs {
        check(
            must(restored.view.spend(&nf), "RECOVERY_BURNED_SCOPE") == Some(saved.lock_id),
            "RECOVERY_OLD_ARCHIVE_INPUTS_RECONCILED_SPENT",
        );
        check(
            must(
                restored.wallet.store.lock_data(&nf),
                "RECOVERY_PERMANENT_INPUT_LOCK",
            )
            .is_some_and(|l| l.original == intent),
            "RECOVERY_ORIGINAL_RESERVATIONS_RETAINED",
        );
    }
    let ordinary = must(
        restored.commands(TypedRuntimeCommand::Prepare {
            command_id: hex::encode([52; 16]),
            address: f.address.clone(),
            amount: 1,
        }),
        "RECOVERY_ORDINARY_REUSE_ATTEMPT",
    );
    check(
        ordinary.status == ResponseStatus::Accepted,
        "RECOVERY_ORDINARY_REQUEST_IS_QUEUED_DATA_ONLY",
    );
    let ordinary_id = must(
        restored.id(&hex::encode([52; 16])),
        "RECOVERY_ORDINARY_LOCAL_ID",
    );
    let payment = must(
        PaymentRequest::from_address(&f.address, &f.context().network, 1),
        "RECOVERY_ORDINARY_REQUEST",
    );
    check(
        matches!(
            restored
                .wallet
                .select_payment(&mut restored.view, ordinary_id, &payment),
            Err(WalletError::Insufficient)
        ),
        "RECOVERY_SPENT_BASELINE_ORDINARY_SIGNING_REFUSED",
    );
    for _ in 0..4 {
        check(
            must(
                restored.select_work(Pool::Proof),
                "RECOVERY_ORDINARY_BOUNDED_ACTOR_TICK",
            )
            .is_none(),
            "RECOVERY_SPENT_BASELINE_NO_PROOF_WORKER",
        );
    }
    check(
        matches!(
            must(
                restored.wallet.command_status(&ordinary_id),
                "RECOVERY_ORDINARY_NATIVE_STATUS"
            ),
            CommandStatus::Unknown
        ),
        "RECOVERY_SPENT_BASELINE_NO_NATIVE_INTENT_OR_OUTBOX",
    );
    let recovery = must(
        restored.commands(TypedRuntimeCommand::Recover {
            command_id: hex::encode([54; 16]),
            original_tx_id_hex: hex::encode(saved.lock_id),
        }),
        "RECOVERY_ORDINARY_RECOVERY_REUSE_ATTEMPT",
    );
    check(
        recovery.status != ResponseStatus::Accepted,
        "RECOVERY_NATIVE_LOCK_NOT_ORDINARY_RECOVERY_AUTHORITY",
    );
    let (second_quote, second_salt, _) = agreement(&f);
    let second = must(
        restored.commands(TypedRuntimeCommand::SwapPrepare {
            command_id: hex::encode([53; 16]),
            terms_hex: hex::encode(
                must(
                    public_terms(&second_quote, &second_salt),
                    "RECOVERY_SECOND_TERMS",
                )
                .encode()
                .unwrap(),
            ),
            claim_address: f.address.clone(),
            refund_address: f.address.clone(),
            amount: 100,
        }),
        "RECOVERY_SECOND_SWAP_ATTEMPT",
    );
    check(
        second.status != ResponseStatus::Accepted,
        "RECOVERY_SPENT_BASELINE_SECOND_SWAP_REFUSED",
    );
    let ctx = context(&quote, &salt, &exact, Role::CecContributor);
    let monitor = command(
        &mut restored,
        SwapNativeCommand::Observe {
            context: ctx.clone(),
        },
    );
    check(
        matches!(monitor.swap_native,Some(SwapNativeResponse::Observation{state:cec_swap_core::adapter::LegState::Funded(ref leg),..}) if leg.assurance==cec_swap_core::adapter::Assurance::CanonicalFinalized && leg.locator==saved.lock_id.to_vec()),
        "RECOVERY_RESTORED_FUNDED_MONITOR_REMAINS_AUTHENTIC",
    );
    check(
        command(
            &mut restored,
            SwapNativeCommand::AuthorizeFunding {
                context: ctx,
                effect: funding_effect(&quote, &exact),
                intent,
                funding_valid_until: must(native_latest_time(1), "RECOVERY_FUNDING_TIME") + 30,
            },
        )
        .error_code
            == Some(ResponseCode::AuthorityGuarded),
        "RECOVERY_STALE_ARCHIVE_NEW_FUNDING_REFUSED",
    );
    must(
        restored.wallet.store.audit(),
        "RECOVERY_PREFUND_RECONCILIATION_AUDIT",
    );
}
#[test]
#[ignore = "genuine native proofs, Joint archive lease and restored financial guards; immutable plan required"]
fn genuine_joint_archive_empty_watch_public_recovery_and_spent_prefund_archive() {
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("joint-recovery");
    private_dir(&root);
    let watch_root = root.join("watch");
    private_dir(&watch_root);
    restored_watch(&plan, &watch_root);
    let old_root = root.join("prefund");
    private_dir(&old_root);
    pre_fund_archive(&plan, &old_root);
    plan.verify();
}

/// Run one selected production worker against an owned loopback byte sink.
/// Closing after the exact HTTP body models a lost ACK; it cannot grant finality.
fn lose_ack(backend: &mut RuntimeBackend, ctx: &NativeSwapContext, effect: &PreparedEffect) {
    use std::io::{Read, Write};
    check(
        command(
            backend,
            claim_submit(
                ctx,
                effect,
                (effect.action == Action::ClaimCec)
                    .then(|| must(native_latest_time(1), "RECOVERY_SUBMIT_CLOCK") + 60),
            ),
        )
        .status
            == ResponseStatus::Observed,
        "RECOVERY_CURRENT_RELEASE_QUEUED",
    );
    let job = (0..4).find_map(|_| {
        must(
            backend.select_swap_network(),
            "RECOVERY_CURRENT_WORK_SELECTION",
        )
    });
    let Some(WorkJob::Network { ticket, mut job }) = job else {
        panic!("RECOVERY_CURRENT_RELEASE_WORKER")
    };
    let listener = must(
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)),
        "RECOVERY_LOST_ACK_LISTENER",
    );
    must(
        listener.set_nonblocking(true),
        "RECOVERY_LOST_ACK_ACCEPT_BOUND",
    );
    let expected = if let NativeNetworkJob::Swap {
        address, request, ..
    } = &mut job
    {
        *address = must(listener.local_addr(), "RECOVERY_LOST_ACK_ADDRESS");
        encoded(request).to_vec()
    } else {
        panic!("RECOVERY_CURRENT_JOB_KIND")
    };
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    check(
                        Instant::now() < deadline,
                        "RECOVERY_LOST_ACK_ACCEPT_DEADLINE",
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => panic!("RECOVERY_LOST_ACK_ACCEPT"),
            }
        };
        must(
            socket.set_read_timeout(Some(Duration::from_secs(5))),
            "RECOVERY_LOST_ACK_BODY_BOUND",
        );
        let mut received = Zeroizing::new(Vec::new());
        let mut chunk = [0; 4096];
        loop {
            let n = must(socket.read(&mut chunk), "RECOVERY_LOST_ACK_BODY");
            check(
                n > 0 && received.len() + n <= expected.len() + 16384,
                "RECOVERY_LOST_ACK_BODY_LENGTH",
            );
            received.extend_from_slice(&chunk[..n]);
            if let Some(header) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                let body = &received[header + 4..];
                if body.len() >= expected.len() {
                    check(body == expected, "RECOVERY_LOST_ACK_EXACT_CURRENT_REQUEST");
                    break;
                }
            }
        }
        must(socket.flush(), "RECOVERY_LOST_ACK_SINK_FLUSH");
        // Drop without writing a response. No node or validator is running.
    });
    let result = must(
        RuntimeBackend::network(job),
        "RECOVERY_ACTUAL_LOST_ACK_WORKER",
    );
    must(server.join(), "RECOVERY_LOST_ACK_REAP");
    check(
        matches!(&result, NativeNetworkResult::Swap { reported: false }),
        "RECOVERY_LOST_ACK_NOT_FINALITY",
    );
    check(
        matches!(
            must(
                backend.apply_result(ticket, WorkerResult::Network(Ok(result))),
                "RECOVERY_LOST_ACK_RETAIN"
            ),
            Apply::DeferredRetained
        ),
        "RECOVERY_LOST_ACK_ORIGINAL_RETAINED",
    );
}
fn observed(
    backend: &mut RuntimeBackend,
    ctx: &NativeSwapContext,
) -> cec_swap_core::adapter::LegState {
    let response = command(
        backend,
        SwapNativeCommand::Observe {
            context: ctx.clone(),
        },
    );
    check(
        response.status == ResponseStatus::Observed,
        "RECOVERY_AUTHENTIC_CURRENT_OBSERVATION",
    );
    let Some(SwapNativeResponse::Observation { state, .. }) = response.swap_native else {
        panic!("RECOVERY_OBSERVATION_SHAPE")
    };
    state
}
fn lost_ack_branch(plan: &Plan, root: &Path, branch: SwapBranch) {
    let mut f = Fixture::fresh_swap(root, plan);
    let (quote, salt, secret) = agreement(&f);
    let exact = prepare_original(&f, &quote, &salt, [62; 32]);
    let (mut schedule, seal, time) = sealed(&f, &quote, &exact);
    fund(&f, &mut schedule, seal, time);
    let (role, action, control, height, release_time) = match branch {
        SwapBranch::Claim => (
            Role::ExternalContributor,
            Action::ClaimCec,
            Control::Claim {
                lock_id: seal,
                secret: *secret.as_bytes(),
            },
            3,
            time,
        ),
        SwapBranch::Refund => {
            schedule.append(
                &f.genesis.crypto(),
                timestamp(quote.terms.cec_expiry, 0, 4),
                vec![],
            );
            (
                Role::CecContributor,
                Action::RefundCec,
                Control::Refund { lock_id: seal },
                4,
                quote.terms.cec_expiry,
            )
        }
    };
    schedule.publish(&mut f, plan, "lost-ack-active");
    let mut backend = f.reopen();
    backend.swap_clock_uncertainty = Some(1);
    scan_to(&f, &mut backend, height);
    let ctx = context(&quote, &salt, &exact, role);
    let request = SwapNativeCommand::Prepare {
        context: ctx.clone(),
        action,
        intent: [63; 32],
        signer: SignerRef {
            scheme: SignerScheme::CecNative,
            provider: "native-wallet".into(),
            key_reference: "owned".into(),
        },
        secret_b64: (action == Action::ClaimCec).then(|| cec_api::encode(secret.as_bytes())),
        funding_valid_until: None,
        disclosure_valid_until: (action == Action::ClaimCec)
            .then(|| must(native_latest_time(1), "RECOVERY_PREPARE_CLOCK") + 60),
    };
    let Some(SwapNativeResponse::Prepared { effect }) = command(&mut backend, request).swap_native
    else {
        panic!("RECOVERY_CURRENT_PREPARATION")
    };
    check(
        effect.payload == must(control.encode_entry(), "RECOVERY_EXACT_CONTROL"),
        "RECOVERY_CURRENT_EXACT_RELEASE",
    );
    lose_ack(&mut backend, &ctx, &effect);
    let active = observed(&mut backend, &ctx);
    check(
        must(
            crate::swap_native::completed_native_locator(&quote.terms, &effect, &exact, &active),
            "RECOVERY_PENDING_LOCATOR",
        )
        .is_none(),
        "RECOVERY_PENDING_DOES_NOT_GRANT_RECEIPT",
    );
    let generation = backend.wallet.store.generation();
    let mut foreign = ctx.clone();
    foreign.lock_b64 = cec_api::encode(&[0; 32]);
    check(
        command(
            &mut backend,
            SwapNativeCommand::Observe { context: foreign },
        )
        .status
            == ResponseStatus::Refused
            && backend.wallet.store.generation() == generation,
        "RECOVERY_UNAUTHENTICATED_DOES_NOT_GRANT_RECEIPT",
    );
    schedule.append(
        &f.genesis.crypto(),
        timestamp(release_time, 1, height + 1),
        vec![must(control.encode_entry(), "RECOVERY_TERMINAL_ENTRY")],
    );
    schedule.publish(&mut f, plan, "lost-ack-terminal");
    scan_to(&f, &mut backend, height + 1);
    let terminal = observed(&mut backend, &ctx);
    let id = must(
        crate::swap_native::completed_native_locator(&quote.terms, &effect, &exact, &terminal),
        "RECOVERY_TERMINAL_LOCATOR",
    )
    .expect("RECOVERY_AUTHENTIC_TERMINAL");
    check(id == seal, "RECOVERY_ORIGINAL_EFFECT_LOCATOR");
    must(
        crate::swap_native::completed_control_binding(&quote.terms, &effect, &exact, id),
        "RECOVERY_ORIGINAL_EXACT_EFFECT_BINDING",
    );
    let opposite = release_effect(
        &quote,
        match branch {
            SwapBranch::Claim => Control::Refund { lock_id: seal },
            SwapBranch::Refund => Control::Claim {
                lock_id: seal,
                secret: *secret.as_bytes(),
            },
        },
        match branch {
            SwapBranch::Claim => Action::RefundCec,
            SwapBranch::Refund => Action::ClaimCec,
        },
    );
    check(
        must(
            crate::swap_native::completed_native_locator(
                &quote.terms,
                &opposite,
                &exact,
                &terminal,
            ),
            "RECOVERY_OPPOSITE_LOCATOR",
        )
        .is_none(),
        "RECOVERY_OPPOSITE_AUTHENTIC_TERMINAL_REFUSED",
    );
    let mut altered = effect.clone();
    altered.payload_digest[0] ^= 1;
    check(
        crate::swap_native::completed_control_binding(&quote.terms, &altered, &exact, id).is_err(),
        "RECOVERY_CHANGED_EFFECT_REFUSED",
    );
    for _ in 0..3 {
        check(
            must(backend.select_swap_network(), "RECOVERY_TERMINAL_TIMER").is_none(),
            "RECOVERY_POLLING_NEVER_RESUBMITS",
        );
    }
    check(
        must(
            backend.wallet.swap_outbox([62; 32]),
            "RECOVERY_ORIGINAL_OUTBOX",
        )
        .expect("RECOVERY_ORIGINAL_PRESENT")
        .bytes
            == exact,
        "RECOVERY_ORIGINAL_PRIVATE_HISTORY_RETAINED",
    );
    drop(backend);
    let mut reopened = f.reopen();
    check(
        must(
            reopened.wallet.swap_outbox([62; 32]),
            "RECOVERY_REOPEN_OUTBOX",
        )
        .expect("RECOVERY_REOPEN_PRESENT")
        .bytes
            == exact,
        "RECOVERY_RESTART_EXACT_HISTORY",
    );
}
#[test]
#[ignore = "genuine signed release finality and current actor lost-ACK worker; immutable plan required"]
fn genuine_lost_ack_poll_accepts_only_exact_authenticated_terminal() {
    let plan = Plan::load();
    plan.verify();
    lost_ack_branch(
        &plan,
        &plan.fixture_root.join("current-lost-ack-claim"),
        SwapBranch::Claim,
    );
    lost_ack_branch(
        &plan,
        &plan.fixture_root.join("current-lost-ack-refund"),
        SwapBranch::Refund,
    );
    plan.verify();
}
#[test]
#[ignore = "genuine two-input native fixed-fee preparation; immutable plan required"]
fn genuine_two_fifty_inputs_refuse_hundred_payout_then_prepare_ninety_nine() {
    let plan = Plan::load();
    plan.verify();
    let f = Fixture::fresh_swap_fee_pair(&plan.fixture_root.join("native-fixed-fee"), &plan);
    let (too_large, salt, _) = agreement_for_claim_with_amount(&f, &f.address, 0, 101);
    let mut backend = f.migrate();
    let before = backend.wallet.store.generation();
    let metadata = must(backend.wallet.store.metadata(), "FEE_METADATA").clone();
    let request = must(
        PaymentRequest::from_address(&f.address, &f.context().network, 100),
        "FEE_REQUEST",
    );
    check(
        matches!(
            backend.wallet.reserve_swap_proof(
                &mut backend.view,
                [81; 32],
                &must(public_terms(&too_large, &salt), "FEE_TERMS"),
                &request,
                &request
            ),
            Err(WalletError::Consolidation)
        ),
        "FEE_TWO_FIFTY_CANNOT_PAY_HUNDRED_PLUS_ONE",
    );
    let after = must(backend.wallet.store.metadata(), "FEE_AFTER_METADATA");
    check(
        after.next_receiver == metadata.next_receiver
            && after.next_change == metadata.next_change
            && after.swap_count == 0
            && backend.wallet.store.generation() == before
            && must(backend.wallet.swap_pending(None), "FEE_PENDING").is_empty(),
        "FEE_REFUSAL_NO_RESERVATION_OUTBOX_OR_STORE_MUTATION",
    );
    let (valid, salt, _) = agreement_for_claim_with_amount(&f, &f.address, 0, 100);
    let exact = prepare_signed_current(&mut backend, [82; 32], &valid, &salt);
    let proof = must(
        f.genesis.crypto().verify_swap_lock(
            &exact,
            &f.genesis.ledger().payment_context(),
            &f.genesis.ledger().genesis_hash(),
            f.genesis.ledger().accepted_roots(),
        ),
        "FEE_NATIVE_FROZEN_BRANCHES",
    );
    let out = must(backend.wallet.swap_outbox([82; 32]), "FEE_OUTBOX").expect("FEE_OUTBOX_PRESENT");
    check(
        proof.lock_id() == &out.lock_id
            && out.inputs[0] != out.inputs[1]
            && must(backend.wallet.store.metadata(), "FEE_EXACT_COUNT").swap_count == 1,
        "FEE_EXACT_ORIGINAL_PAIR_RESERVED_ONCE",
    );
    for nf in out.inputs {
        check(
            must(backend.wallet.store.lock_data(&nf), "FEE_LOCK")
                .is_some_and(|lock| lock.original == [82; 32]),
            "FEE_EXACT_ORIGINAL_INPUT_LOCK",
        );
    }
    must(backend.wallet.store.audit(), "FEE_DURABLE_AUDIT");
    plan.verify();
}

// Storage fault controls use the same direct Joint fixture and production
// WalletStore. The bounded DTO outbox below provides no valid native proof.
fn storage_intent(backend: &mut RuntimeBackend) -> crate::wallet_store::SwapIntentData {
    let (notes, _) = must(
        backend.wallet.store.current_note_page(None, 2),
        "SWAP_STORAGE_NOTES",
    );
    check(notes.len() == 2, "SWAP_STORAGE_REAL_NOTE_PAIR");
    let witnesses = notes
        .iter()
        .map(|note| {
            let path = must(
                backend
                    .view
                    .witness(note.position.expect("SWAP_STORAGE_POSITION")),
                "SWAP_STORAGE_WITNESS",
            );
            crate::wallet_store::WitnessData {
                position: path.position(),
                siblings: path
                    .auth_path()
                    .iter()
                    .map(|node| node.to_bytes())
                    .collect(),
            }
        })
        .collect();
    crate::wallet_store::SwapIntentData {
        id: [74; 32],
        request_digest: [75; 32],
        terms: vec![0; cec_crypto::swap::SWAP_TERMS_BYTES],
        claim_receiver: vec![76; 43],
        refund_receiver: vec![77; 43],
        amount: 60,
        inputs: [notes[0].nullifier, notes[1].nullifier],
        witnesses,
        anchor: backend.view.root(),
        snapshot: crate::wallet_store::CursorData {
            height: backend.view.height(),
            state_hash: backend.view.state_hash(),
        },
        selection_hash: backend.view.selection_hash(),
        change: 141,
        change_index: [0; 11],
    }
}
fn storage_outbox(
    intent: &crate::wallet_store::SwapIntentData,
) -> crate::wallet_store::SwapOutboxData {
    crate::wallet_store::SwapOutboxData {
        id: intent.id,
        request_digest: intent.request_digest,
        lock_id: [82; 32],
        inputs: intent.inputs,
        bytes: vec![83; cec_crypto::swap::SWAP_LOCK_BYTES],
    }
}
#[test]
#[ignore = "current Joint storage failpoints and restart controls; immutable signed-genesis plan required; no native proofs"]
fn current_joint_swap_reservation_and_publication_faults_preserve_both_input_locks() {
    use crate::indexed_store::Failpoint;
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("current-swap-storage-faults");
    private_dir(&root);
    let source = Fixture::fresh_swap(&root.join("source"), &plan);
    drop(source.migrate());
    for (index, point) in [
        Failpoint::ObjectWrite,
        Failpoint::ObjectSync,
        Failpoint::ObjectDurable,
        Failpoint::ManifestDurable,
        Failpoint::HeadDurable,
    ]
    .into_iter()
    .enumerate()
    {
        let f = archive_restore(&source, &root.join(format!("reserve-{index}")));
        let mut backend = f.reopen();
        let request = storage_intent(&mut backend);
        let change = must(
            backend.wallet.store.metadata(),
            "SWAP_STORAGE_COUNTER_BEFORE",
        )
        .next_change;
        backend.wallet.store.fail_once(point);
        check(
            backend.wallet.store.reserve_swap(request.clone()).is_err(),
            "SWAP_STORAGE_RESERVATION_FAULT_REACHED",
        );
        drop(backend);
        let mut backend = f.reopen();
        let selected = must(
            backend.wallet.store.swap_intent(&request.id),
            "SWAP_STORAGE_INTENT",
        )
        .is_some();
        for nf in request.inputs {
            check(
                must(backend.wallet.store.lock_data(&nf), "SWAP_STORAGE_LOCK").is_some()
                    == selected,
                "SWAP_STORAGE_NO_HALF_RESERVATION",
            );
        }
        check(
            must(
                backend.wallet.store.pending_swaps(None, 32),
                "SWAP_STORAGE_PENDING",
            )
            .len()
                == usize::from(selected)
                && must(backend.wallet.store.metadata(), "SWAP_STORAGE_COUNT").swap_count
                    == u16::from(selected),
            "SWAP_STORAGE_RESERVATION_ATOMIC",
        );
        if !selected {
            check(
                must(
                    backend.wallet.store.metadata(),
                    "SWAP_STORAGE_UNSELECTED_COUNTER",
                )
                .next_change
                    == change,
                "SWAP_STORAGE_NO_UNCOMMITTED_COUNTER",
            );
        }
        must(
            backend.wallet.store.audit(),
            "SWAP_STORAGE_RESERVATION_AUDIT",
        );
    }
    for (index, point) in [
        Failpoint::ObjectDurable,
        Failpoint::ManifestDurable,
        Failpoint::HeadDurable,
    ]
    .into_iter()
    .enumerate()
    {
        let f = archive_restore(&source, &root.join(format!("publish-{index}")));
        let mut backend = f.reopen();
        let request = storage_intent(&mut backend);
        let request = must(
            backend.wallet.store.reserve_swap(request),
            "SWAP_STORAGE_RESERVE",
        );
        let metadata = must(
            backend.wallet.store.metadata(),
            "SWAP_STORAGE_NATIVE_BACKING_METADATA",
        )
        .clone();
        must(
            backend
                .wallet
                .store
                .audit_native_metadata_for_test(&metadata),
            "SWAP_STORAGE_NATIVE_BACKING_VALID",
        );
        let generation = backend.wallet.store.generation();
        let mut missing_count = metadata.clone();
        missing_count.swap_count = 0;
        check(
            backend
                .wallet
                .store
                .audit_native_metadata_for_test(&missing_count)
                .is_err(),
            "SWAP_STORAGE_MISSING_COUNT_REFUSED",
        );
        let mut underfunded = metadata;
        underfunded.swap_credit_objects -= 1;
        check(
            backend
                .wallet
                .store
                .audit_native_metadata_for_test(&underfunded)
                .is_err()
                && backend.wallet.store.generation() == generation,
            "SWAP_STORAGE_UNDERFUNDED_METADATA_REFUSED_WITHOUT_MUTATION",
        );
        let outbox = storage_outbox(&request);
        let change = must(backend.wallet.store.metadata(), "SWAP_STORAGE_CHANGE").next_change;
        backend.wallet.store.fail_once(point);
        check(
            backend.wallet.store.finish_swap(&outbox).is_err(),
            "SWAP_STORAGE_PUBLICATION_FAULT_REACHED",
        );
        drop(backend);
        let mut backend = f.reopen();
        check(
            must(
                backend.wallet.store.swap_intent(&request.id),
                "SWAP_STORAGE_RETAINED_INTENT",
            )
            .is_some(),
            "SWAP_STORAGE_IMMUTABLE_INTENT",
        );
        for nf in request.inputs {
            check(
                must(
                    backend.wallet.store.lock_data(&nf),
                    "SWAP_STORAGE_RETAINED_LOCK",
                )
                .is_some_and(|lock| lock.original == request.id),
                "SWAP_STORAGE_EXACT_INPUT_OWNERSHIP",
            );
        }
        if let Some(saved) = must(
            backend.wallet.store.swap_outbox(&request.id),
            "SWAP_STORAGE_PARTIAL_OUTBOX",
        ) {
            check(
                saved.bytes == outbox.bytes,
                "SWAP_STORAGE_EXACT_PUBLISHED_BYTES",
            );
        }
        must(
            backend.wallet.store.finish_swap(&outbox),
            "SWAP_STORAGE_EXACT_RETRY",
        );
        must(
            backend.wallet.store.finish_swap(&outbox),
            "SWAP_STORAGE_DUPLICATE_PUBLICATION",
        );
        check(
            must(
                backend.wallet.store.swap_outbox(&request.id),
                "SWAP_STORAGE_FINAL_OUTBOX",
            )
            .expect("SWAP_STORAGE_FINAL_PRESENT")
            .bytes
                == outbox.bytes
                && must(
                    backend.wallet.store.pending_swaps(None, 32),
                    "SWAP_STORAGE_FINISHED_PENDING",
                )
                .is_empty()
                && must(
                    backend.wallet.store.metadata(),
                    "SWAP_STORAGE_FINAL_COUNTER",
                )
                .next_change
                    == change,
            "SWAP_STORAGE_RETRY_EXACT_AND_SINGLE_CHANGE",
        );
        let mut conflicting = outbox.clone();
        conflicting.bytes[0] ^= 1;
        let generation = backend.wallet.store.generation();
        check(
            backend.wallet.store.finish_swap(&conflicting).is_err()
                && backend.wallet.store.generation() == generation,
            "SWAP_STORAGE_CHANGED_RETRY_REFUSED",
        );
        must(
            backend.wallet.store.audit(),
            "SWAP_STORAGE_PUBLICATION_AUDIT",
        );
    }
    plan.verify();
}
#[test]
#[ignore = "current Joint finite native control credits and abandoned-result restart; immutable signed-genesis plan required; no native proofs"]
fn current_joint_native_control_retry_credit_and_restart_keep_original_binding() {
    use crate::wallet_store::{NativeControlIdentity, NativeControlPhase};
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("current-native-control-credit");
    let f = Fixture::fresh_swap(&root, &plan);
    let mut backend = f.migrate();
    let id = NativeControlIdentity {
        id: [91; 32],
        agreement: [92; 32],
        payload: [93; 32],
        lock_id: [94; 32],
        action: 1,
    };
    must(
        backend
            .wallet
            .store
            .native_control_commit(&id, NativeControlPhase::Queue, &[]),
        "CONTROL_QUEUE",
    );
    let metadata = must(backend.wallet.store.metadata(), "CONTROL_BACKING_METADATA").clone();
    must(
        backend
            .wallet
            .store
            .audit_native_metadata_for_test(&metadata),
        "CONTROL_BACKING_VALID",
    );
    let generation = backend.wallet.store.generation();
    let mut missing_count = metadata.clone();
    missing_count.native_control_count = 0;
    check(
        backend
            .wallet
            .store
            .audit_native_metadata_for_test(&missing_count)
            .is_err(),
        "CONTROL_MISSING_COUNT_REFUSED",
    );
    let mut underfunded = metadata;
    underfunded.native_control_objects -= 1;
    check(
        backend
            .wallet
            .store
            .audit_native_metadata_for_test(&underfunded)
            .is_err()
            && backend.wallet.store.generation() == generation,
        "CONTROL_UNDERFUNDED_METADATA_REFUSED_WITHOUT_MUTATION",
    );
    let unit =
        must(backend.wallet.store.metadata(), "CONTROL_QUEUED_CREDIT").native_control_objects / 3;
    check(unit > 0, "CONTROL_CURRENT_BACKING_UNIT");
    let generation = backend.wallet.store.generation();
    must(
        backend
            .wallet
            .store
            .native_control_commit(&id, NativeControlPhase::Queue, &[]),
        "CONTROL_DUPLICATE_QUEUE",
    );
    check(
        backend.wallet.store.generation() == generation,
        "CONTROL_DUPLICATE_NO_COMMIT",
    );
    must(
        backend.wallet.store.native_control_commit(
            &id,
            NativeControlPhase::Select { generation: 1 },
            &[],
        ),
        "CONTROL_FIRST_SELECT",
    );
    check(
        must(backend.wallet.store.metadata(), "CONTROL_SELECTED_CREDIT").native_control_objects
            == unit * 2,
        "CONTROL_SELECTION_DRAW",
    );
    drop(backend);
    let mut backend = f.reopen();
    must(
        backend.wallet.store.native_control_commit(
            &id,
            NativeControlPhase::Select { generation: 2 },
            &[],
        ),
        "CONTROL_ABANDONED_RESELECT",
    );
    check(
        must(backend.wallet.store.metadata(), "CONTROL_ABANDONED_CREDIT").native_control_objects
            == unit * 3,
        "CONTROL_ABANDONED_RESULT_CREDIT_RETAINED",
    );
    let generation = backend.wallet.store.generation();
    check(
        backend
            .wallet
            .store
            .native_control_commit(&id, NativeControlPhase::Result { generation: 1 }, &[])
            .is_err()
            && backend.wallet.store.generation() == generation,
        "CONTROL_OLD_RESULT_REFUSED_WITHOUT_COMMIT",
    );
    must(
        backend.wallet.store.native_control_commit(
            &id,
            NativeControlPhase::Result { generation: 2 },
            &[],
        ),
        "CONTROL_EXACT_RESULT",
    );
    let mut conflict = id.clone();
    conflict.lock_id = [95; 32];
    let generation = backend.wallet.store.generation();
    check(
        backend
            .wallet
            .store
            .native_control_commit(&conflict, NativeControlPhase::Queue, &[])
            .is_err()
            && backend.wallet.store.generation() == generation,
        "CONTROL_CHANGED_BINDING_REFUSED",
    );
    must(
        backend
            .wallet
            .store
            .native_control_commit(&id, NativeControlPhase::Terminal, &[]),
        "CONTROL_TERMINAL",
    );
    check(
        must(backend.wallet.store.metadata(), "CONTROL_TERMINAL_CREDIT").native_control_objects
            == unit,
        "CONTROL_ABANDONED_CREDIT_BEHIND_TOMBSTONE",
    );
    must(
        backend.wallet.store.audit(),
        "CONTROL_TERMINAL_BACKING_AUDIT",
    );
    drop(backend);
    let mut backend = f.reopen();
    check(
        backend
            .wallet
            .store
            .native_control_commit(&id, NativeControlPhase::Select { generation: 3 }, &[])
            .is_err(),
        "CONTROL_TERMINAL_CANNOT_RESTART",
    );
    let mut bounded = id.clone();
    bounded.id = [96; 32];
    bounded.lock_id = [97; 32];
    must(
        backend
            .wallet
            .store
            .native_control_commit(&bounded, NativeControlPhase::Queue, &[]),
        "CONTROL_BOUNDED_QUEUE",
    );
    for generation in 1..=128 {
        must(
            backend.wallet.store.native_control_commit(
                &bounded,
                NativeControlPhase::Select { generation },
                &[],
            ),
            "CONTROL_BOUNDED_SELECT",
        );
        must(
            backend.wallet.store.native_control_commit(
                &bounded,
                NativeControlPhase::Result { generation },
                &[],
            ),
            "CONTROL_BOUNDED_RESULT",
        );
    }
    let generation = backend.wallet.store.generation();
    check(
        matches!(
            backend.wallet.store.native_control_commit(
                &bounded,
                NativeControlPhase::Select { generation: 129 },
                &[]
            ),
            Err(WalletError::Limit)
        ) && backend.wallet.store.generation() == generation,
        "CONTROL_RETRY_LIMIT_PRESERVES_TERMINAL_CREDIT",
    );
    must(
        backend
            .wallet
            .store
            .native_control_commit(&bounded, NativeControlPhase::Terminal, &[]),
        "CONTROL_BOUNDED_TERMINAL",
    );
    must(backend.wallet.store.audit(), "CONTROL_FINITE_BACKING_AUDIT");
    drop(backend);
    let mut backend = f.reopen();
    must(
        backend.wallet.store.audit(),
        "CONTROL_DURABLE_BACKING_AUDIT",
    );
    plan.verify();
}

#[test]
#[ignore = "current Joint full funding-category/refund-reservation capacity and finite retry backing; immutable signed-genesis plan required; no native proofs"]
fn current_joint_full_funding_category_preserves_reserved_refund_capacity() {
    use crate::wallet_store::{NativeControlIdentity, NativeControlPhase, future_refund_identity};
    let plan = Plan::load();
    plan.verify();
    // The plan's ignored artifact filesystem supplies the same conservative
    // inode headroom required by the current full128 admission contract.
    let root = plan
        .fixture_root
        .join("current-full-native-control-capacity");
    let f = Fixture::fresh_swap(&root, &plan);
    let mut backend = f.migrate();
    let mut original = NativeControlIdentity {
        id: [0; 32],
        agreement: [92; 32],
        payload: [93; 32],
        lock_id: [0; 32],
        action: 0,
    };
    for n in 0..128u16 {
        let mut funding = original.clone();
        funding.id = [0; 32];
        funding.id[..2].copy_from_slice(&n.to_be_bytes());
        funding.lock_id = [0; 32];
        funding.lock_id[..2].copy_from_slice(&n.to_be_bytes());
        must(
            backend
                .wallet
                .store
                .native_control_commit(&funding, NativeControlPhase::Queue, &[]),
            "CAPACITY_ADMIT_EXACT_FUNDING",
        );
        if n == 0 {
            original = funding;
        }
    }
    check(
        must(backend.wallet.store.metadata(), "CAPACITY_FULL_CATEGORIES").native_control_counts
            == [128, 0, 128, 0],
        "CAPACITY_FUNDING_HAS_RESERVED_EVERY_REFUND",
    );
    let generation = backend.wallet.store.generation();
    let mut excess = original.clone();
    excess.id = [99; 32];
    excess.lock_id = [99; 32];
    check(
        matches!(
            backend
                .wallet
                .store
                .native_control_commit(&excess, NativeControlPhase::Queue, &[]),
            Err(WalletError::Limit)
        ) && backend.wallet.store.generation() == generation,
        "CAPACITY_EXCESS_FUNDING_REFUSED_WITHOUT_COMMIT",
    );
    let refund = must(
        future_refund_identity(&original),
        "CAPACITY_ORIGINAL_RESERVED_REFUND",
    );
    let before = must(
        backend.wallet.store.metadata(),
        "CAPACITY_REFUND_CREDIT_BEFORE",
    )
    .native_control_objects;
    let before_generation = backend.wallet.store.generation();
    must(
        backend
            .wallet
            .store
            .native_control_commit(&refund, NativeControlPhase::Queue, &[]),
        "CAPACITY_RESERVED_REFUND_ADMITTED_AT_FULL_FUNDING",
    );
    let after_queue = must(
        backend.wallet.store.metadata(),
        "CAPACITY_REFUND_QUEUE_CREDIT",
    )
    .native_control_objects;
    let unit = before
        .checked_sub(after_queue)
        .expect("CAPACITY_QUEUE_DRAWS_ONE_EXISTING_UNIT");
    check(
        unit > 0
            && must(
                backend.wallet.store.metadata(),
                "CAPACITY_REFUND_REUSES_CATEGORY",
            )
            .native_control_counts
                == [128, 0, 128, 0],
        "CAPACITY_RESERVED_REFUND_NEEDS_NO_ADDITIONAL_CATEGORY",
    );
    // ReserveRefund already retained the first immutable event. Queue, both
    // phases of128 attempts, and Terminal retain258 more:259 total events.
    for generation in 1..=128 {
        must(
            backend.wallet.store.native_control_commit(
                &refund,
                NativeControlPhase::Select { generation },
                &[],
            ),
            "CAPACITY_REFUND_SELECT",
        );
        must(
            backend.wallet.store.native_control_commit(
                &refund,
                NativeControlPhase::Result { generation },
                &[],
            ),
            "CAPACITY_REFUND_RESULT",
        );
    }
    let generation = backend.wallet.store.generation();
    check(
        matches!(
            backend.wallet.store.native_control_commit(
                &refund,
                NativeControlPhase::Select { generation: 129 },
                &[]
            ),
            Err(WalletError::Limit)
        ) && backend.wallet.store.generation() == generation,
        "CAPACITY_REFUND_RETRY_BOUND_LEAVES_TERMINAL_CREDIT",
    );
    must(
        backend
            .wallet
            .store
            .native_control_commit(&refund, NativeControlPhase::Terminal, &[]),
        "CAPACITY_REFUND_TERMINAL",
    );
    check(
        backend.wallet.store.generation() == before_generation + 258
            && must(
                backend.wallet.store.metadata(),
                "CAPACITY_REFUND_EXACT_COMPLETION",
            )
            .native_control_objects
                == before - 4 * unit,
        "CAPACITY_REFUND_ALL259_EVENTS_RETAINED_AND_EXACT_BACKING_DRAWN",
    );
    must(
        backend.wallet.store.audit(),
        "CAPACITY_ORIGINAL_BACKING_AUDIT",
    );
    drop(backend);
    let mut backend = f.reopen();
    check(
        must(
            backend.wallet.store.metadata(),
            "CAPACITY_RESTART_CATEGORIES",
        )
        .native_control_counts
            == [128, 0, 128, 0],
        "CAPACITY_RESTART_RETAINS_ALL_ORIGINAL_CATEGORIES",
    );
    must(
        backend.wallet.store.audit(),
        "CAPACITY_RESTART_BACKING_AUDIT",
    );
    plan.verify();
}

#[test]
#[ignore = "current Joint native queue parser/reopen controls; immutable signed-genesis plan required; no native proofs"]
fn current_joint_native_queue_pages_are_key_bound_and_durable() {
    let plan = Plan::load();
    plan.verify();
    let f = Fixture::fresh_swap(
        &plan.fixture_root.join("current-native-queue-parser"),
        &plan,
    );
    let mut backend = f.migrate();
    // Parser-only current records confer no financial or dispatch authority.
    let changes = (1u8..=35)
        .map(|n| {
            let id = [n; 32];
            let mut key = b"native-active/".to_vec();
            key.extend(id);
            (key, Some(encoded(&id)))
        })
        .collect::<Vec<_>>();
    must(
        backend.wallet.store.runtime_commit(&changes),
        "QUEUE_CURRENT_RECORDS",
    );
    check(
        must(
            backend.wallet.store.native_queue_ids(None),
            "QUEUE_FIRST_PAGE",
        ) == (1u8..=32).map(|n| [n; 32]).collect::<Vec<_>>(),
        "QUEUE_BOUNDED_PAGE32",
    );
    drop(backend);
    let mut backend = f.reopen();
    check(
        must(
            backend.wallet.store.native_queue_ids(Some(&[32; 32])),
            "QUEUE_REOPEN_SUFFIX",
        ) == (33u8..=35).map(|n| [n; 32]).collect::<Vec<_>>(),
        "QUEUE_EXACT_DURABLE_SUFFIX",
    );
    check(
        must(
            backend.wallet.store.native_queue_ids(Some(&[35; 32])),
            "QUEUE_RANGE_END",
        )
        .is_empty(),
        "QUEUE_EXACT_RANGE_END",
    );
    let mut key = b"native-active/".to_vec();
    key.extend([1; 32]);
    must(
        backend
            .wallet
            .store
            .runtime_commit(&[(key.clone(), Some(encoded(&[99u8; 32])))]),
        "QUEUE_MISMATCH_FIXTURE",
    );
    check(
        matches!(
            backend.wallet.store.native_queue_ids(None),
            Err(WalletError::Artifact)
        ),
        "QUEUE_KEY_ID_BINDING_REFUSED",
    );
    must(
        backend
            .wallet
            .store
            .runtime_commit(&[(key, Some(Zeroizing::new(vec![0xff; 32])))]),
        "QUEUE_FOREIGN_BYTES_FIXTURE",
    );
    check(
        matches!(
            backend.wallet.store.native_queue_ids(None),
            Err(WalletError::Artifact)
        ),
        "QUEUE_FOREIGN_ENCODING_REFUSED",
    );
    plan.verify();
}
