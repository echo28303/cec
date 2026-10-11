//! Recovery qualification over genuine signed native checkpoints and original
//! encrypted wallet histories. No native financial server is launched.
use super::*;
use crate::runtime_daemon::{PublicCacheState, RuntimeEnvironment, RuntimeError};
use cec_swap_core::adapter::{Action, PreparedEffect, SignerRef, SignerScheme};

fn configuration(f: &Fixture, path: &Path) {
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
        }
    }
}
/// The opaque production snapshot owns the sole writer throughout full keyring
/// capture. Restore uses a fresh wallet/cache and the exact captured keyring.
fn archive_restore(f: &Fixture, root: &Path) -> Fixture {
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
    let mut wallet = must(
        Wallet::create(
            &root.join("wallet"),
            &root.join("keyring"),
            f.context().network,
            f.context().profile,
        ),
        "RECOVERY_WATCH_CREATE",
    );
    let address = must(wallet.receiver(), "RECOVERY_WATCH_ADDRESS");
    must(
        wallet.initialize_genesis(
            &f.genesis.crypto(),
            f.genesis.ledger(),
            f.genesis.ledger().genesis_hash(),
        ),
        "RECOVERY_WATCH_TRUSTED_GENESIS",
    );
    drop(wallet);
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
    let mut wallet = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "RECOVERY_ORIGINAL_WALLET",
    );
    must(
        wallet.initialize_genesis(
            &f.genesis.crypto(),
            f.genesis.ledger(),
            f.genesis.ledger().genesis_hash(),
        ),
        "RECOVERY_ORIGINAL_GENESIS",
    );
    match must(
        wallet.prepare_signed_escrow(
            &f.genesis.crypto(),
            intent,
            quote,
            salt,
            quote.terms.cec_activation_cutoff,
            quote.terms.cec_minimum_remaining,
        ),
        "RECOVERY_GENUINE_PREPARATION",
    ) {
        crate::swap::EscrowPreparation::Ready(out) => out.bytes().to_vec(),
        _ => panic!("RECOVERY_TWO_REAL_INPUTS"),
    }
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
    let original = f.migrate_at_height(2);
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

/// Only refresh supplies authority: the genuine native verifier and CEC replay
/// authenticate the requested prefix under the same absolute recovery deadline.
struct FailedControlTransport {
    genesis: Arc<ApplicationGenesis>,
    observer: PathBuf,
    engine: PathBuf,
    history: PathBuf,
    height: u64,
    next_height: Option<u64>,
    latest: u64,
    authenticate: bool,
    releases: Arc<std::sync::atomic::AtomicUsize>,
    refreshes: Arc<std::sync::atomic::AtomicUsize>,
}
impl crate::swap_native::NativeTransport for FailedControlTransport {
    fn safety_time(&mut self) -> cec_swap_core::Result<u64> {
        Ok(self.latest)
    }
    fn refresh(&mut self, wallet: &mut Wallet, crypto: &NativeCrypto) -> cec_swap_core::Result<()> {
        self.refresh_until(wallet, crypto, Instant::now() + Duration::from_secs(30))
    }
    fn refresh_until(
        &mut self,
        wallet: &mut Wallet,
        crypto: &NativeCrypto,
        deadline: Instant,
    ) -> cec_swap_core::Result<()> {
        self.refreshes.fetch_add(1, Ordering::Relaxed);
        if !self.authenticate {
            return Err(cec_swap_core::Error::Adapter);
        }
        let replay = cec_abci::observer::VerifiedReplay::replay_until(
            &self.genesis,
            &self.observer,
            &self.engine,
            &self.history,
            self.height,
            deadline,
        )
        .map_err(|_| cec_swap_core::Error::Adapter)?;
        wallet
            .scan(crypto, &replay)
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        if let Some(height) = self.next_height.take() {
            self.height = height;
        }
        Ok(())
    }
    fn fund(
        &mut self,
        _wallet: &mut Wallet,
        _crypto: &NativeCrypto,
        _agreement: &Agreement,
        _permit: &cec_swap_core::adapter::FundingPermit,
        _lock: &[u8],
        _payload: [u8; 32],
    ) -> cec_swap_core::Result<cec_swap_core::adapter::Receipt> {
        Err(cec_swap_core::Error::Adapter)
    }
    fn release(
        &mut self,
        control: &Control,
        digest: [u8; 32],
        _permit: Option<&cec_swap_core::adapter::ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<cec_swap_core::adapter::Receipt> {
        use std::io::{Read, Write};
        self.releases.fetch_add(1, Ordering::Relaxed);
        let payload = control
            .encode_entry()
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        if <[u8; 32]>::from(Sha256::digest(&payload)) != digest {
            return Err(cec_swap_core::Error::Adapter);
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        let address = listener
            .local_addr()
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        let len = payload.len();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = must(listener.accept(), "RECOVERY_FAILED_CONTROL_ACCEPT");
            must(
                socket.set_read_timeout(Some(Duration::from_secs(5))),
                "RECOVERY_FAILED_CONTROL_READ_BOUND",
            );
            let mut raw = Zeroizing::new(vec![0; len]);
            must(
                socket.read_exact(&mut raw),
                "RECOVERY_FAILED_CONTROL_EXACT_BYTES",
            );
            check(
                <[u8; 32]>::from(Sha256::digest(&raw)) == digest,
                "RECOVERY_FAILED_CONTROL_EXACT_DIGEST",
            );
            // The mock endpoint closes without an ACK. It grants no inclusion.
        });
        let mut client =
            std::net::TcpStream::connect(address).map_err(|_| cec_swap_core::Error::Adapter)?;
        client
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        client
            .write_all(&payload)
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        client
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| cec_swap_core::Error::Adapter)?;
        let mut reply = [0; 1];
        check(
            must(client.read(&mut reply), "RECOVERY_FAILED_CONTROL_EOF") == 0,
            "RECOVERY_FAILED_CONTROL_NO_ACK",
        );
        must(server.join(), "RECOVERY_FAILED_CONTROL_REAP");
        Err(cec_swap_core::Error::Adapter)
    }
}
fn failed_transport(
    f: &Fixture,
    height: u64,
    authenticate: bool,
    releases: &Arc<std::sync::atomic::AtomicUsize>,
    refreshes: &Arc<std::sync::atomic::AtomicUsize>,
) -> FailedControlTransport {
    FailedControlTransport {
        genesis: f.genesis.clone(),
        observer: f.config.native_observer.clone(),
        engine: f.config.engine_genesis_file.clone(),
        history: f.config.history_cache.clone(),
        height,
        next_height: None,
        latest: must(native_latest_time(1), "RECOVERY_TRANSPORT_REFUSAL_CLOCK"),
        authenticate,
        releases: releases.clone(),
        refreshes: refreshes.clone(),
    }
}
#[test]
#[ignore = "genuine signed release finality and original-wallet bounded lost-ACK reconciliation; immutable plan required"]
fn genuine_lost_ack_poll_accepts_only_exact_authenticated_terminal() {
    use crate::swap_native::NativeTransport;
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("lost-ack-recovery");
    let mut f = Fixture::fresh_swap(&root, &plan);
    let (quote, salt, secret) = agreement(&f);
    let exact = prepare_original(&f, &quote, &salt, [62; 32]);
    let (mut schedule, seal, time) = sealed(&f, &quote, &exact);
    fund(&f, &mut schedule, seal, time);
    schedule.publish(&mut f, &plan, "lost-ack-active");
    let replay = must(
        cec_abci::observer::VerifiedReplay::replay(
            &f.genesis,
            &f.config.native_observer,
            &f.config.engine_genesis_file,
            &f.config.history_cache,
            3,
        ),
        "RECOVERY_INITIAL_SIGNED_ACTIVE",
    );
    let mut wallet = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "RECOVERY_LOST_ACK_ORIGINAL_WALLET",
    );
    must(
        wallet.scan(&f.genesis.crypto(), &replay),
        "RECOVERY_LOST_ACK_ACTIVE_SCAN",
    );
    let verified = must(
        f.genesis.crypto().verify_swap_lock(
            &exact,
            &schedule.ledger.payment_context(),
            &schedule.ledger.genesis_hash(),
            schedule.ledger.accepted_roots(),
        ),
        "RECOVERY_LOST_ACK_NATIVE_PROOF",
    );
    let control = Control::Claim {
        lock_id: *verified.lock_id(),
        secret: *secret.as_bytes(),
    };
    let effect = release_effect(&quote, control.clone(), Action::ClaimCec);
    let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refreshes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut transport = failed_transport(&f, 3, true, &releases, &refreshes);
    check(
        matches!(
            transport.release(&control, effect.payload_digest, None),
            Err(cec_swap_core::Error::Adapter)
        ),
        "RECOVERY_PHYSICAL_LOST_ACK_CLASS",
    );
    {
        let crypto = f.genesis.crypto();
        let mut leg = crate::swap_native::NativeCecWallet::new(
            &mut wallet,
            &crypto,
            transport,
            exact.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::ExternalContributor,
        );
        check(
            leg.reconcile_failed_release(
                &quote.terms,
                &effect,
                Instant::now() + Duration::from_millis(750),
            )
            .is_err(),
            "RECOVERY_PENDING_DOES_NOT_GRANT_RECEIPT",
        );
    }
    {
        let crypto = f.genesis.crypto();
        let mut leg = crate::swap_native::NativeCecWallet::new(
            &mut wallet,
            &crypto,
            failed_transport(&f, 3, false, &releases, &refreshes),
            exact.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::ExternalContributor,
        );
        check(
            leg.reconcile_failed_release(
                &quote.terms,
                &effect,
                Instant::now() + Duration::from_secs(5),
            )
            .is_err(),
            "RECOVERY_UNAUTHENTICATED_DOES_NOT_GRANT_RECEIPT",
        );
    }
    schedule.append(
        &f.genesis.crypto(),
        timestamp(time, 2, 4),
        vec![must(
            control.encode_entry(),
            "RECOVERY_AUTHENTIC_CLAIM_ENTRY",
        )],
    );
    schedule.publish(&mut f, &plan, "lost-ack-claimed");
    {
        let crypto = f.genesis.crypto();
        let mut leg = crate::swap_native::NativeCecWallet::new(
            &mut wallet,
            &crypto,
            failed_transport(&f, 4, true, &releases, &refreshes),
            exact.clone(),
            Secret::from_bytes(*salt.as_bytes()),
            Role::ExternalContributor,
        );
        let receipt = must(
            leg.reconcile_failed_release(
                &quote.terms,
                &effect,
                Instant::now() + Duration::from_secs(30),
            ),
            "RECOVERY_EXACT_AUTHENTIC_TERMINAL_RECEIPT",
        );
        check(
            receipt.payload_digest == effect.payload_digest
                && receipt.locator == verified.lock_id().to_vec(),
            "RECOVERY_SAME_ORIGINAL_EFFECT_RECEIPT",
        );
    }
    let opposite = release_effect(
        &quote,
        Control::Refund {
            lock_id: *verified.lock_id(),
        },
        Action::RefundCec,
    );
    {
        let crypto = f.genesis.crypto();
        let mut leg = crate::swap_native::NativeCecWallet::new(
            &mut wallet,
            &crypto,
            failed_transport(&f, 4, true, &releases, &refreshes),
            exact.clone(),
            salt,
            Role::CecContributor,
        );
        check(
            leg.reconcile_failed_release(
                &quote.terms,
                &opposite,
                Instant::now() + Duration::from_secs(30),
            )
            .is_err(),
            "RECOVERY_OPPOSITE_AUTHENTIC_TERMINAL_REFUSED",
        );
    }
    check(
        releases.load(Ordering::Relaxed) == 1 && refreshes.load(Ordering::Relaxed) >= 4,
        "RECOVERY_POLLING_NEVER_RESUBMITS",
    );
    check(
        wallet.escrow_outbox([62; 32]).unwrap().bytes() == exact,
        "RECOVERY_ORIGINAL_PRIVATE_HISTORY_RETAINED",
    );
    drop(wallet);
    let wallet = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "RECOVERY_LOST_ACK_RESTART",
    );
    check(
        wallet.escrow_outbox([62; 32]).unwrap().bytes() == exact,
        "RECOVERY_RESTART_EXACT_HISTORY",
    );
    refund_lost_ack(&plan, &plan.fixture_root.join("lost-ack-refund"));
    plan.verify();
}

#[test]
#[ignore = "genuine two-input native fixed-fee preparation; immutable plan required"]
fn genuine_two_fifty_inputs_refuse_hundred_payout_then_prepare_ninety_nine() {
    let plan = Plan::load();
    plan.verify();
    let root = plan.fixture_root.join("native-fixed-fee");
    let f = Fixture::fresh_swap_fee_pair(&root, &plan);
    let (too_large, salt, _) = agreement_for_claim_with_amount(&f, &f.address, 0, 101);
    let mut wallet = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "FEE_ORIGINAL_WALLET",
    );
    must(
        wallet.initialize_genesis(
            &f.genesis.crypto(),
            f.genesis.ledger(),
            f.genesis.ledger().genesis_hash(),
        ),
        "FEE_TRUSTED_GENESIS",
    );
    let before = sha(&read_bounded(
        &f.config.wallet_dir.join("wallet.age"),
        16 * 1024 * 1024,
    ));
    let locks = wallet.operation_nullifiers.len();
    let counter = wallet.disk.next_receiver;
    check(
        matches!(
            wallet.prepare_signed_escrow(
                &f.genesis.crypto(),
                [81; 32],
                &too_large,
                &salt,
                too_large.terms.cec_activation_cutoff,
                too_large.terms.cec_minimum_remaining
            ),
            Err(WalletError::Insufficient)
        ),
        "FEE_TWO_FIFTY_CANNOT_PAY_HUNDRED_PLUS_ONE",
    );
    check(
        wallet.operation_nullifiers.len() == locks
            && wallet.disk.next_receiver == counter
            && wallet.disk.escrows.is_empty()
            && wallet.disk.escrow_preparations.is_empty()
            && sha(&read_bounded(
                &f.config.wallet_dir.join("wallet.age"),
                16 * 1024 * 1024,
            )) == before,
        "FEE_REFUSAL_NO_RESERVATION_OUTBOX_OR_STORE_MUTATION",
    );
    let (valid, salt, _) = agreement_for_claim_with_amount(&f, &f.address, 0, 100);
    let out = match must(
        wallet.prepare_signed_escrow(
            &f.genesis.crypto(),
            [82; 32],
            &valid,
            &salt,
            valid.terms.cec_activation_cutoff,
            valid.terms.cec_minimum_remaining,
        ),
        "FEE_NINETY_NINE_FROM_ORIGINAL_INPUTS",
    ) {
        crate::swap::EscrowPreparation::Ready(out) => out,
        _ => panic!("FEE_NO_SELF_PREPARATION_SUBSTITUTE"),
    };
    let proof = must(
        f.genesis.crypto().verify_swap_lock(
            out.bytes(),
            &f.genesis.ledger().payment_context(),
            &f.genesis.ledger().genesis_hash(),
            f.genesis.ledger().accepted_roots(),
        ),
        "FEE_NATIVE_FROZEN_BRANCHES",
    );
    check(
        proof.lock_id() == &out.lock_id()
            && wallet.disk.escrows.len() == 1
            && wallet.disk.escrows[0].inputs[0] != wallet.disk.escrows[0].inputs[1]
            && wallet.disk.escrows[0].inputs.iter().all(|nf| {
                wallet
                    .notes
                    .get(nf)
                    .is_some_and(|n| n.state == crate::NoteState::Pending)
            }),
        "FEE_EXACT_ORIGINAL_PAIR_RESERVED_ONCE",
    );
    plan.verify();
}

fn refund_lost_ack(plan: &Plan, root: &Path) {
    use cec_swap_core::adapter::{LegState, NativeCecLeg};
    let mut f = Fixture::fresh_swap(root, plan);
    let (quote, salt, _) = agreement(&f);
    let exact = prepare_original(&f, &quote, &salt, [72; 32]);
    let (mut schedule, seal, time) = sealed(&f, &quote, &exact);
    fund(&f, &mut schedule, seal, time);
    let verified = must(
        f.genesis.crypto().verify_swap_lock(
            &exact,
            &schedule.ledger.payment_context(),
            &schedule.ledger.genesis_hash(),
            schedule.ledger.accepted_roots(),
        ),
        "RECOVERY_REFUND_GENUINE_PROOF",
    );
    schedule.append(
        &f.genesis.crypto(),
        timestamp(quote.terms.cec_expiry, 0, 4),
        vec![],
    );
    let control = Control::Refund {
        lock_id: *verified.lock_id(),
    };
    schedule.append(
        &f.genesis.crypto(),
        timestamp(quote.terms.cec_expiry, 1, 5),
        vec![must(
            control.encode_entry(),
            "RECOVERY_REFUND_GENUINE_ENTRY",
        )],
    );
    schedule.publish(&mut f, plan, "lost-ack-refunded");
    let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refreshes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut transport = failed_transport(&f, 4, true, &releases, &refreshes);
    transport.next_height = Some(5);
    transport.latest = quote.terms.cec_expiry + 1;
    let mut wallet = must(
        Wallet::open(&f.config.wallet_dir, &f.config.keyring_dir),
        "RECOVERY_REFUND_ORIGINAL_WALLET",
    );
    let crypto = f.genesis.crypto();
    {
        let mut leg = crate::swap_native::NativeCecWallet::new(
            &mut wallet,
            &crypto,
            transport,
            exact.clone(),
            salt,
            Role::CecContributor,
        );
        let (state, _, _, now) = must(
            leg.observe_native(&quote.terms),
            "RECOVERY_REFUND_OBSERVE_AUTHENTIC_MATURE_ACTIVE",
        );
        check(
            matches!(state, LegState::Funded(_)) && now >= quote.terms.cec_expiry,
            "RECOVERY_REFUND_AUTHENTIC_ELIGIBILITY",
        );
        let signer = SignerRef {
            scheme: SignerScheme::CecNative,
            provider: "native-wallet".into(),
            key_reference: "owned".into(),
        };
        let effect = must(
            leg.prepare_native(&quote.terms, Action::RefundCec, [73; 32], &signer, None),
            "RECOVERY_REFUND_PRODUCTION_PREPARATION",
        );
        must(
            leg.validate_native_effect(&quote.terms, &effect),
            "RECOVERY_REFUND_PRODUCTION_EFFECT_VALIDATION",
        );
        let receipt = must(
            leg.submit_native(&effect, None),
            "RECOVERY_REFUND_ACTUAL_ADAPTER_FAILURE_CATCH_AND_POLL",
        );
        check(
            receipt.payload_digest == effect.payload_digest
                && receipt.locator == verified.lock_id().to_vec(),
            "RECOVERY_REFUND_EXACT_RECONCILED_RECEIPT",
        );
    }
    check(
        releases.load(Ordering::Relaxed) == 1 && refreshes.load(Ordering::Relaxed) >= 2,
        "RECOVERY_REFUND_NO_FINANCIAL_RESUBMISSION",
    );
    check(
        wallet.escrow_outbox([72; 32]).unwrap().bytes() == exact,
        "RECOVERY_REFUND_ORIGINAL_HISTORY_RETAINED",
    );
}
