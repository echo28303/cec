//! Compact S23 preparation against fresh offline history and real local providers.
//! No validator, financial API, original wallet, or retained S23 run is an input.
use super::*;
use crate::wallet_store::{WalletStore, pndr_recovery};
use cec_abci::{
    joint_head::{Context as JointContext, OpenedJointHead},
    pndr_publication::{self as publication, Floor, Observation, Publication, Transport},
    pndr_transport::UnixTransport,
};
use cec_core::pndr_publication::NativeBinding;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

const ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/pre-native-repair-01";

/// Count the real signed observation call, without changing its payload or
/// outcome. The one injected unavailable response is only a negative control.
struct ObservedTransport {
    inner: UnixTransport,
    observations: AtomicUsize,
    unavailable: AtomicBool,
    fail_on_observation: AtomicUsize,
}
impl Transport for ObservedTransport {
    fn check_archive_admission(
        &self,
        archive_length: u64,
        descriptor_length: usize,
    ) -> publication::Result<()> {
        self.inner
            .check_archive_admission(archive_length, descriptor_length)
    }
    fn observe(
        &self,
        challenge: crate::Id,
        floors: [Floor; 2],
    ) -> [publication::Result<Observation>; 2] {
        let observation = self.observations.fetch_add(1, Ordering::SeqCst) + 1;
        if self.unavailable.load(Ordering::SeqCst)
            || self.fail_on_observation.load(Ordering::SeqCst) == observation
        {
            return [
                Err(publication::Error::Unavailable),
                Err(publication::Error::Unavailable),
            ];
        }
        self.inner.observe(challenge, floors)
    }
    fn current_publication(&self) -> publication::Result<Publication> {
        self.inner.current_publication()
    }
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> publication::Result<Publication> {
        self.inner.publish(candidate, descriptor, archive)
    }
    fn escape(
        &self,
        intent: &cec_core::pndr_send_protection::EscapeIntent,
    ) -> publication::Result<Vec<u8>> {
        self.inner.escape(intent)
    }
    fn lookup_escapes(
        &self,
        command: crate::Id,
        candidate: crate::Id,
    ) -> publication::Result<Vec<Vec<u8>>> {
        self.inner.lookup_escapes(command, candidate)
    }
}

fn guarded(f: &Fixture, receiver: Receiver) -> Check<Receiver> {
    let Receiver { wallet, view, root } = receiver;
    let identity = wallet
        .store
        .joint_head()
        .map_err(|_| "PRE_NATIVE_HEAD")?
        .wallet_identity()
        .map_err(|_| "PRE_NATIVE_IDENTITY")?;
    drop((wallet, view));
    open_guarded(f, root, identity)
}
fn open_guarded(f: &Fixture, root: PathBuf, identity: crate::Id) -> Check<Receiver> {
    let context = f.genesis.ledger().context();
    let indexed = root.join("wallet/indexed-objects-v2");
    let head = OpenedJointHead::open_guarded(
        &root.join("keyring"),
        &indexed.join("objects"),
        JointContext {
            network: context.network,
            config: context.config,
            genesis: f.genesis.ledger().genesis_hash(),
            profile: context.profile,
        },
        identity,
    )
    .map_err(|_| "PRE_NATIVE_GUARDED_HEAD")?;
    let store = WalletStore::open_joint(&indexed, head).map_err(|_| "PRE_NATIVE_GUARDED_STORE")?;
    let view = VerifiedIncremental::restore(
        &f.genesis,
        store.joint_head().map_err(|_| "PRE_NATIVE_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "PRE_NATIVE_GUARDED_VIEW")?;
    Ok(Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root,
    })
}

fn projection(terminal: bool) -> Check {
    let f = Fixture::load_mode_in_scope("projection", false, Path::new(ROOT))?;
    let mut alice = f.fresh_sender("alice")?;
    // Pin this fixture's local-only selection before any signing intent, as
    // the real private transport actor requires. This grants no network access.
    alice
        .wallet
        .store
        .private_transport_pin(Some(b"S23_PRE_NATIVE_LOCAL_PROVIDER_SELECTION_V1"))
        .map_err(|_| "PRE_NATIVE_PRIVATE_SELECTION")?;
    alice
        .wallet
        .refresh_view(&mut alice.view)
        .map_err(|_| "PRE_NATIVE_PRIVATE_SELECTION_VIEW")?;
    let mut bob = f.fresh("bob", 2, 3)?;
    let (owner_path, owner_hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let owner = pndr_recovery::PinnedArchiveWorker::pin(&owner_path, owner_hash)
        .map_err(|_| "PRE_NATIVE_ARCHIVE_PIN")?;
    let enrollment_root = if terminal {
        let case = f
            .cases
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .ok_or("PRE_NATIVE_CASE_NAME")?;
        need(
            case.len() == 8
                && case.starts_with("cases-")
                && case[6..].bytes().all(|c| c.is_ascii_digit()),
            "PRE_NATIVE_CASE_NAME",
        )?;
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01/s23-prep-01",
        )
        .join(format!("e-{}", &case[6..]));
        new_dir(&root)?;
        root
    } else {
        f.cases.clone()
    };
    let sender = f.recovery_enrollment(
        &mut alice,
        2,
        &owner,
        &f.raw("sender-delivery-seed.bin")?,
        &enrollment_root.join("sender-recovery"),
    )?;
    let recipient = f.recovery_enrollment(
        &mut bob,
        1,
        &owner,
        &f.raw("recipient-delivery-seed.bin")?,
        &enrollment_root.join("recipient-recovery"),
    )?;
    if terminal {
        let recovered = owner
            .recover_delivery_key(
                &sender.original,
                &sender.backend,
                sender.protected_key.ciphertext(),
                &f.cases,
            )
            .map_err(|_| "PRE_NATIVE_CHANGE_KEY_RECOVERY")?;
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            if std::env::var("CEC_S23_GENUINE_SUFFIX").as_deref() == Ok("1") {
                continue;
            }
            alice
                .wallet
                .pndr_enroll_delivery(&mut alice.view, &recovered.grant(purpose))
                .map_err(|_| "PRE_NATIVE_CHANGE_KEY_ENROLLMENT")?;
        }
    }
    drop(bob);
    let (provider_path, provider_hash) = role_env("CEC_PNDR_S17_PROVIDER_WORKER")?;
    // The maintained S17 local provisioner has a fixed laboratory scope.
    // This new provider directory has no predecessor state or signing inputs.
    let case_name = f
        .cases
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .ok_or("PRE_NATIVE_CASE_NAME")?;
    need(
        case_name.starts_with("cases-")
            && case_name.len() == 8
            && case_name[6..].bytes().all(|b| b.is_ascii_digit()),
        "PRE_NATIVE_CASE_NAME",
    )?;
    let provider_root = Path::new(if terminal {
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01/s23-prep-01"
    } else {
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/resumption-01/s23-prep-01"
    })
    .join(format!("p-{}", &case_name[6..]));
    let start = if terminal {
        ProviderProcess::start_s19
    } else {
        ProviderProcess::start
    };
    let provider = start(
        &provider_root,
        &sender,
        &recipient,
        &provider_path,
        provider_hash,
        &owner_path,
        owner_hash,
    )?;
    let enrollment = read_private(&provider.root.join("enrollment"), 16384)?;
    let (_, recipient_refs, sender_refs) =
        crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| "PRE_NATIVE_ENROLLMENT")?;
    let refs =
        |original: &RecoveryEnrollment,
         r: crate::pndr_send_protection::EnrolledContactReferences| EnrollmentRefs {
            recovery_key: original.public_key,
            directory: r.directory,
            arrangement: r.arrangement,
            policy: r.policy,
            locator: original.protected_key.digest(),
        };
    let recipient_policy = f.original_policy(
        2,
        1,
        recipient.protected_key.delivery_public(),
        &refs(&recipient, recipient_refs),
        &f.cases.join("recipient-contact"),
        100,
        900,
    )?;
    let sender_policy = f.original_policy(
        1,
        2,
        sender.protected_key.delivery_public(),
        &refs(&sender, sender_refs),
        &f.cases.join("sender-contact"),
        100,
        900,
    )?;
    let (seal_path, seal_hash) = role_env("CEC_PNDR_S17_SEAL_WORKER")?;
    let seal = crate::pndr_seal::PinnedSealWorker::pin(&seal_path, seal_hash)
        .map_err(|_| "PRE_NATIVE_SEAL_PIN")?;
    let build =
        || f.prepare_native_candidate(alice, &recipient_policy, &sender_policy, &seal, None);
    let NativeCandidate { mut alice, command } = if terminal {
        let slot: usize = std::env::var("CEC_S23_FIXTURE_CHANGE_SLOT")
            .map_err(|_| "PRE_NATIVE_SLOT")?
            .parse()
            .map_err(|_| "PRE_NATIVE_SLOT")?;
        need(slot <= 1, "PRE_NATIVE_SLOT")?;
        crate::wallet_v2::pndr_send::with_fixture_change_slot(slot, build)?
    } else {
        build()?
    };
    let (verifier_path, verifier_hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let transport = Arc::new(ObservedTransport {
        inner: UnixTransport::new_for_capacity(
            &provider.endpoint,
            if terminal {
                cec_core::pndr_publication::Capacity::S18LabV1
            } else {
                cec_core::pndr_publication::Capacity::Legacy
            },
        )
        .map_err(|_| "PRE_NATIVE_TRANSPORT")?,
        observations: AtomicUsize::new(0),
        unavailable: AtomicBool::new(false),
        fail_on_observation: AtomicUsize::new(0),
    });
    let native = f.bootstrap_native_publication_transport(
        &mut alice,
        &sender.original,
        &provider,
        &verifier_path,
        verifier_hash,
        transport.clone(),
    )?;
    if terminal {
        let recovered = owner
            .recover_delivery_key(
                &sender.original,
                &sender.backend,
                sender.protected_key.ciphertext(),
                &f.cases,
            )
            .map_err(|_| "PRE_NATIVE_CHANGE_KEY_RECOVERY")?;
        let generation = alice.wallet.store.generation();
        let selected = alice.view.selection_hash();
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            if std::env::var("CEC_S23_GENUINE_SUFFIX").as_deref() == Ok("1") {
                continue;
            }
            alice
                .wallet
                .pndr_enroll_delivery(&mut alice.view, &recovered.grant(purpose))
                .map_err(|_| "PRE_NATIVE_ENROLL_REPEAT")?;
        }
        need(
            alice.wallet.store.generation() == generation
                && alice.view.selection_hash() == selected,
            "PRE_NATIVE_ENROLL_NO_PUBLICATION",
        )?;
    }
    let mut alice = guarded(&f, alice)?;
    transport.observations.store(0, Ordering::SeqCst);
    let mut missing = command;
    missing[0] ^= 1;
    need(
        matches!(
            pndr_recovery::retained_signed_projection_diagnosed(&mut alice.wallet.store, missing),
            Err(("REQUEST", crate::WalletError::Artifact))
        ),
        "PRE_NATIVE_DATA_ERROR_TYPE",
    )?;
    let before = pndr_recovery::retained_signed_projection(&mut alice.wallet.store, command)
        .map_err(|_| "PRE_NATIVE_DATA_PROJECTION")?;
    need(
        transport.observations.load(Ordering::SeqCst) == 0,
        "PRE_NATIVE_DATA_NO_PROVIDER_CALLBACK",
    )?;
    alice
        .wallet
        .store
        .activate_private_reopen(native.clone(), &alice.view)
        .map_err(|_| "PRE_NATIVE_ACTIVATION")?;
    let activation = transport.observations.swap(0, Ordering::SeqCst);
    let after =
        pndr_recovery::retained_signed_projection_diagnosed(&mut alice.wallet.store, command)
            .map_err(|_| "PRE_NATIVE_LIVE_PROJECTION")?;
    let live_reads = transport.observations.swap(0, Ordering::SeqCst);
    need(
        before.as_slice() == after.as_slice() && activation > 0 && live_reads > 0,
        "PRE_NATIVE_EXACT_PROJECTION",
    )?;
    let selection = alice.view.selection_hash();
    let generation = alice.wallet.store.generation();
    let frozen = pndr_recovery::selected_signed_projection_diagnosed(
        &mut alice.wallet.store,
        selection,
        generation,
        command,
    )
    .map_err(|_| "PRE_NATIVE_FROZEN_PROJECTION")?;
    let frozen_reads = transport.observations.swap(0, Ordering::SeqCst);
    need(
        before.as_slice() == frozen.as_slice() && frozen_reads > 0 && frozen_reads < live_reads,
        "PRE_NATIVE_FROZEN_EXACT_PROJECTION",
    )?;
    need(
        matches!(
            pndr_recovery::selected_signed_projection_diagnosed(
                &mut alice.wallet.store,
                selection,
                generation + 1,
                command,
            ),
            Err(("SNAPSHOT_SELECTION", crate::WalletError::JournalRollback))
        ),
        "PRE_NATIVE_FROZEN_GENERATION_REFUSAL",
    )?;
    let mut wrong_selection = selection;
    wrong_selection[0] ^= 1;
    need(
        pndr_recovery::selected_signed_projection_diagnosed(
            &mut alice.wallet.store,
            wrong_selection,
            generation,
            command,
        )
        .is_err(),
        "PRE_NATIVE_FROZEN_SELECTION_REFUSAL",
    )?;
    need(
        matches!(
            pndr_recovery::selected_signed_projection_diagnosed(
                &mut alice.wallet.store,
                selection,
                generation,
                missing,
            ),
            Err(("REQUEST", crate::WalletError::Artifact))
        ),
        "PRE_NATIVE_FROZEN_DATA_ATTRIBUTION",
    )?;
    let position = native
        .diagnostic_position()
        .map_err(|_| "PRE_NATIVE_DIAGNOSTIC")?;
    transport.unavailable.store(true, Ordering::SeqCst);
    let failure =
        pndr_recovery::retained_signed_projection_diagnosed(&mut alice.wallet.store, command);
    need(
        matches!(
            failure,
            Err(("REQUEST", crate::WalletError::PersistenceUncertain))
        ),
        "PRE_NATIVE_PROVIDER_ERROR_TYPE",
    )?;
    let failure = native
        .diagnostic_failure_since(position)
        .map_err(|_| "PRE_NATIVE_DIAGNOSTIC")?
        .ok_or("PRE_NATIVE_DIAGNOSTIC")?;
    need(
        failure.stage() == publication::FailureStage::Current
            && failure.error() == publication::Error::Unavailable,
        "PRE_NATIVE_PROVIDER_ERROR_ATTRIBUTION",
    )?;
    transport.unavailable.store(false, Ordering::SeqCst);
    // The second callback is the exact wallet/context binding access. Keep
    // its native failure type, rather than remapping every failure to History.
    transport.observations.store(0, Ordering::SeqCst);
    transport.fail_on_observation.store(2, Ordering::SeqCst);
    need(
        matches!(
            pndr_recovery::selected_signed_projection_diagnosed(
                &mut alice.wallet.store,
                selection,
                generation,
                command,
            ),
            Err((
                "SNAPSHOT_SELECTION",
                crate::WalletError::PersistenceUncertain
            ))
        ),
        "PRE_NATIVE_FROZEN_IDENTITY_ERROR_TYPE",
    )?;
    transport.fail_on_observation.store(0, Ordering::SeqCst);
    alice
        .wallet
        .store
        .check_native_writable()
        .map_err(|_| "PRE_NATIVE_LIVE_WRITER_AFTER_DATA_CHECK")?;
    println!(
        "S23_PRE_NATIVE_PROJECTION PASS guarded_callbacks=0 activation_callbacks={activation} live_projection_callbacks={live_reads} frozen_projection_callbacks={frozen_reads} provider_failure_access=REQUEST provider_failure_stage=CURRENT provider_failure_class=UNAVAILABLE"
    );
    if terminal {
        complete_terminal(
            &f,
            alice,
            command,
            &sender,
            &owner,
            &provider,
            native.clone(),
        )?;
    } else {
        drop(alice);
    }
    drop(native);
    drop(provider);
    Ok(())
}

#[test]
#[ignore = "explicit fresh S23 offline fixture and pinned local provider roles required"]
fn genuine_activation_projection() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PRE_NATIVE FAIL PANIC")));
    let result = projection(false);
    if let Err(class) = result {
        eprintln!("S23_PRE_NATIVE FAIL {class}");
    }
    assert!(result.is_ok(), "S23_PRE_NATIVE_FAILED");
}

#[test]
#[ignore = "explicit fresh offline terminal-history bridge and local S19 providers required"]
fn genuine_atomic_completion() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PRE_NATIVE FAIL PANIC")));
    let result = projection(true);
    if let Err(class) = result {
        eprintln!("S23_PRE_NATIVE FAIL {class}");
    }
    assert!(result.is_ok(), "S23_PRE_NATIVE_FAILED");
}

fn complete_terminal(
    f: &Fixture,
    mut alice: Receiver,
    command: crate::Id,
    sender: &RecoveryEnrollment,
    owner: &pndr_recovery::PinnedArchiveWorker,
    provider: &ProviderProcess,
    native: Arc<publication::Authority>,
) -> Check {
    use cec_core::certificate::Receipt;
    use std::time::{Duration, Instant};
    let outbox = alice
        .wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "PRE_NATIVE_TERMINAL_OUTBOX")?
        .ok_or("PRE_NATIVE_TERMINAL_OUTBOX")?;
    let slot = cec_crypto::pndr_nd1::Package::decode(&outbox.packages[1])
        .map_err(|_| "PRE_NATIVE_TERMINAL_PACKAGE")?
        .slot;
    // The existing offline builder checks genuine payment/proof/signatures and
    // creates a signed suffix. No dispatch or financial endpoint is involved.
    write_private_new(&f.source.join("terminal-candidate.bin"), &outbox.bytes)?;
    let end = Instant::now() + Duration::from_secs(420);
    loop {
        if let Ok(raw) = read_private(&f.source.join("terminal-manifest.json"), 1024 * 1024) {
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) {
                need(
                    value["schema"] == "cec-pndr-s17-terminal-signed-history-fixture-v1",
                    "PRE_NATIVE_TERMINAL_MANIFEST",
                )?;
                break;
            }
        }
        need(Instant::now() < end, "PRE_NATIVE_TERMINAL_BRIDGE_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(50));
    }
    let receipt_bytes = read_private(&f.source.join("released-receipt.bin"), 32768)?;
    let descriptor = alice.view.network_descriptor();
    let receipt = Receipt::decode_selected(
        &receipt_bytes,
        &alice.view.context(),
        descriptor.roster(),
        descriptor.limits().max_transaction_bytes,
        descriptor.receipt_profile(),
    )
    .map_err(|_| "PRE_NATIVE_TERMINAL_RECEIPT")?;
    need(
        receipt.payment == outbox.bytes.as_slice(),
        "PRE_NATIVE_TERMINAL_RECEIPT_EXACT",
    )?;
    need(
        matches!(
            alice
                .wallet
                .pndr_inspect_inclusion(&mut alice.view, &f.genesis.crypto(), command),
            Err(crate::WalletError::NotSynchronized)
        ),
        "PRE_NATIVE_RECEIPT_NOT_INCLUSION",
    )?;
    let receipt_path = f.cases.join("authenticated-receipt");
    crate::pndr_s18_local_network::retain_exact(&receipt_path, &receipt_bytes)?;
    crate::pndr_s18_local_network::retain_exact(&receipt_path, &receipt_bytes)?;
    need(
        read_private(&receipt_path, 32768)?.as_slice() == receipt_bytes.as_slice(),
        "PRE_NATIVE_RECEIPT_RETAINED_EXACT",
    )?;
    let engine = f.source.join("engine-genesis.json");
    let blocks = f.source.join("terminal-blocks");
    let pages = alice.root.join("public-pages");
    let suffix = std::env::var("CEC_S23_GENUINE_SUFFIX").as_deref() == Ok("1");
    for height in if suffix { vec![4, 5, 6] } else { vec![6] } {
        alice.view = pndr_import_history::advance(
            &mut alice.wallet,
            &f.genesis,
            &HistoryPaths {
                helper: &f.helper,
                engine_genesis: &engine,
                blocks: &blocks,
                pages: &pages,
            },
            height,
        )
        .map_err(|_| "PRE_NATIVE_TERMINAL_HISTORY")?;
    }
    if suffix {
        let recovered = owner
            .recover_delivery_key(
                &sender.original,
                &sender.backend,
                sender.protected_key.ciphertext(),
                &f.cases,
            )
            .map_err(|_| "PRE_NATIVE_SUFFIX_KEY_RECOVERY")?;
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            alice
                .wallet
                .pndr_enroll_delivery(&mut alice.view, &recovered.grant(purpose))
                .map_err(|_| "PRE_NATIVE_SUFFIX_ENROLLMENT")?;
        }
        let generation = alice.wallet.store.generation();
        let selection = alice.view.selection_hash();
        for purpose in [Purpose::Note, Purpose::LaterReference] {
            alice
                .wallet
                .pndr_enroll_delivery(&mut alice.view, &recovered.grant(purpose))
                .map_err(|_| "PRE_NATIVE_SUFFIX_ENROLL_REPEAT")?;
        }
        need(
            alice.wallet.store.generation() == generation
                && alice.view.selection_hash() == selection,
            "PRE_NATIVE_SUFFIX_ENROLL_NOOP",
        )?;
    }
    let predecessor = alice
        .wallet
        .store
        .pndr_progress()
        .map_err(|_| "PRE_NATIVE_PROGRESS")?
        .delivered;
    let retained = retained_financial(&mut alice.wallet.store, command)?;
    let active = alice
        .wallet
        .store
        .metadata()
        .map_err(|_| "PRE_NATIVE_METADATA")?
        .active_ordinary;
    let complete = |alice: &mut Receiver| -> Check<_> {
        let included = crate::pndr_s23_transport::authenticated_private_inclusion(
            alice,
            command,
            &f.genesis.crypto(),
            &receipt_bytes,
        )?;
        alice
            .wallet
            .pndr_complete_sender_change_atomic(
                &mut alice.view,
                included,
                command,
                b"s23-pre-native-change",
                predecessor,
                &f.worker,
                &f.genesis.crypto(),
            )
            .map_err(|error| {
                eprintln!("S23_PRE_NATIVE_ATOMIC_ERROR {error}");
                "PRE_NATIVE_TERMINAL_ATOMIC"
            })
    };
    let killed_generation = if std::env::var("CEC_S23_ATOMIC_KILL").as_deref() == Ok("1") {
        let root = alice.root.clone();
        drop(alice);
        kill_atomic_child(f, provider)?;
        alice = f.open_with_authority(root, native.clone())?;
        Some(alice.wallet.store.generation())
    } else {
        None
    };
    let (sequence, nf) = complete(&mut alice)?;
    need(
        killed_generation.is_none_or(|g| g == alice.wallet.store.generation()),
        "PRE_NATIVE_KILL_REENTRY_NO_COMMIT",
    )?;
    need(
        retained_financial(&mut alice.wallet.store, command)? == retained,
        "PRE_NATIVE_FINANCIAL_RETAINED",
    )?;
    need(
        alice
            .wallet
            .store
            .metadata()
            .map_err(|_| "PRE_NATIVE_METADATA")?
            .active_ordinary
            .checked_add(1)
            == Some(active),
        "PRE_NATIVE_RETIRE_ONCE",
    )?;
    let snapshot = crate::pndr_s19_recovery::terminal_financial_projection(&mut alice, command)?;
    let generation = alice.wallet.store.generation();
    let selection = alice.view.selection_hash();
    need(
        complete(&mut alice)? == (sequence, nf)
            && alice.wallet.store.generation() == generation
            && alice.view.selection_hash() == selection,
        "PRE_NATIVE_TERMINAL_IDEMPOTENT",
    )?;
    need(
        crate::pndr_s19_recovery::terminal_financial_projection(&mut alice, command)? == snapshot,
        "PRE_NATIVE_TERMINAL_REPEAT",
    )?;
    drop(
        alice
            .wallet
            .pndr_eligible(&mut alice.view, nf)
            .map_err(|_| "PRE_NATIVE_CHANGE_SPENDABILITY")?,
    );
    let enrollment = read_private(&provider.root.join("enrollment"), 16384)?;
    let pair = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| "PRE_NATIVE_RESTORE_PAIR")?
        .0;
    let (_cold_coordinator, cold_endpoint) = original_coordinator(f, provider, sender)?;
    let discovered = crate::pndr_s19_recovery::discover(&cold_endpoint, &pair)?;
    need(
        discovered.current.statement().native.head == selection,
        "PRE_NATIVE_COMPLETED_ARCHIVE_CURRENT",
    )?;
    let destination = f.cases.join("completed-original-restore");
    new_dir(&destination)?;
    let guarded = owner
        .recover_discovered_sender_archive(
            &sender.original,
            &sender.backend,
            &pair,
            &discovered.current,
            &discovered.history,
            [&discovered.providers[0], &discovered.providers[1]],
            &destination,
            &destination.join("quarantine"),
        )
        .map_err(|_| "PRE_NATIVE_COMPLETED_ARCHIVE_RESTORE")?;
    let first_pages = crate::pndr_s18_local_network::fresh_cold_replay_path(&destination)?;
    let mut first = guarded
        .verify_history(
            &f.genesis,
            &first_pages,
            &f.helper,
            &engine,
            &blocks,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(180),
        )
        .map_err(|_| "PRE_NATIVE_FIRST_RESTORE_HISTORY")?;
    need(
        first.height() == 6
            && crate::pndr_s19_recovery::terminal_financial_projection_data(
                first
                    .guarded_data()
                    .map_err(|_| "PRE_NATIVE_FIRST_RESTORE_DATA")?,
                command,
            )? == snapshot,
        "PRE_NATIVE_FIRST_RESTORE_EXACT",
    )?;
    drop(first);
    let guarded = owner
        .resume_discovered_sender_archive(
            &sender.original,
            &sender.backend,
            &pair,
            &discovered.current,
            &discovered.history,
            [&discovered.providers[0], &discovered.providers[1]],
            &destination,
            &destination.join("quarantine"),
        )
        .map_err(|_| "PRE_NATIVE_EXISTING_QUARANTINE_ORIGINAL_RESUME")?;
    let recovered_pages = crate::pndr_s18_local_network::fresh_cold_replay_path(&destination)?;
    let mut bound = guarded
        .verify_history(
            &f.genesis,
            &recovered_pages,
            &f.helper,
            &engine,
            &blocks,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(180),
        )
        .map_err(|_| "PRE_NATIVE_COMPLETED_RESTORE_HISTORY")?;
    need(bound.height() == 6, "PRE_NATIVE_COMPLETED_RESTORE_HEIGHT")?;
    let restored = bound
        .guarded_data()
        .map_err(|_| "PRE_NATIVE_COMPLETED_RESTORE_DATA")?;
    need(
        crate::pndr_s19_recovery::terminal_financial_projection_data(restored, command)?
            == snapshot,
        "PRE_NATIVE_COMPLETED_RESTORE_EXACT",
    )?;
    let wallet_id = restored
        .joint_head()
        .map_err(|_| "PRE_NATIVE_RESTORE_HEAD")?
        .wallet_identity()
        .map_err(|_| "PRE_NATIVE_RESTORE_IDENTITY")?;
    let raw = crate::pndr_send_protection::coordinator_request_for_capacity(
        &cold_endpoint,
        33,
        &[],
        pair.capacity,
    )
    .map_err(|_| "PRE_NATIVE_FENCE")?;
    let fence = crate::pndr_s19_recovery::committed(&raw, &pair)?;
    let before = discovered.current.statement();
    let after = fence.statement();
    let mut expected = before.native.clone();
    expected.parent = expected.head;
    need(
        after.kind == cec_core::pndr_publication::FENCE && after.native == expected,
        "PRE_NATIVE_EXACT_FENCE",
    )?;
    for domain in 0..2 {
        need(
            before.closure[domain]
                .members
                .iter()
                .all(|m| after.closure[domain].members.contains(m))
                && before.closure[domain]
                    .sets
                    .iter()
                    .all(|m| after.closure[domain].sets.contains(m)),
            "PRE_NATIVE_FENCE_CLOSURE",
        )?;
    }
    need(
        alice.wallet.store.check_native_writable().is_err(),
        "PRE_NATIVE_OLD_WRITER_FENCED",
    )?;
    let (generation, session) = crate::pndr_s19_recovery::epoch(&fence)?;
    let (vp, vh) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let vr = destination.join("writer-verifier");
    new_dir(&vr)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&vp, vh, &vr, 60)
            .map_err(|_| "PRE_NATIVE_VERIFIER")?,
    );
    let transport = Arc::new(
        UnixTransport::new_for_capacity(&cold_endpoint, pair.capacity)
            .map_err(|_| "PRE_NATIVE_TRANSPORT")?,
    );
    let authority = Arc::new(
        publication::Authority::connect(
            pair.clone(),
            generation,
            session,
            crate::pndr_s19_recovery::floors(&fence)?,
            transport,
            verifier,
        )
        .map_err(|_| "PRE_NATIVE_AUTHORITY")?,
    );
    let (store, view) = bound
        .into_authorized(authority.clone(), &f.genesis, &recovered_pages)
        .map_err(|_| "PRE_NATIVE_RESTORE_ACTIVATION")?;
    let mut resumed = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: destination.clone(),
    };
    need(
        crate::pndr_s19_recovery::terminal_financial_projection(&mut resumed, command)? == snapshot,
        "PRE_NATIVE_RESTORE_ACTIVATION_EXACT",
    )?;
    drop(resumed);
    let q = destination.join("quarantine");
    let c = f.genesis.ledger().context();
    let head = OpenedJointHead::open_publication(
        &q.join("keyring"),
        &q.join("data/objects"),
        JointContext {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: f.genesis.ledger().genesis_hash(),
        },
        wallet_id,
        authority.clone(),
    )
    .map_err(|_| "PRE_NATIVE_RESTORE_REOPEN")?;
    let store =
        WalletStore::open_joint(&q.join("data"), head).map_err(|_| "PRE_NATIVE_RESTORE_STORE")?;
    let view = VerifiedIncremental::restore(
        &f.genesis,
        store.joint_head().map_err(|_| "PRE_NATIVE_RESTORE_HEAD")?,
        &recovered_pages,
    )
    .map_err(|_| "PRE_NATIVE_RESTORE_VIEW")?;
    let mut resumed = Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: destination.clone(),
    };
    need(
        crate::pndr_s19_recovery::terminal_financial_projection(&mut resumed, command)? == snapshot,
        "PRE_NATIVE_RESTORE_REOPEN_EXACT",
    )?;
    drop(
        resumed
            .wallet
            .pndr_eligible(&mut resumed.view, nf)
            .map_err(|_| "PRE_NATIVE_RESTORED_SPENDABILITY")?,
    );
    println!(
        "S23_PRE_NATIVE_ATOMIC PASS change_slot={slot} atomic_commit=true repeat_unchanged=true change_spendable=true original_inputs_archive_restore=true restored_height=6 fresh_original_coordinator=true takeover=true old_writer_refused=true reopen=true"
    );
    if suffix {
        let shadow = &provider.root;
        for serial in 5..=7 {
            need(
                read_private(&shadow.join(format!("strict-suffix-replay-{serial}")), 256)?
                    .as_slice()
                    == format!("S23_PRE_NATIVE_STRICT_SUFFIX_PASS serial={serial} committed_replay_unchanged=true\n").as_bytes(),
                "PRE_NATIVE_SUFFIX_REPLAY_CAPTURE",
            )?;
        }
        println!(
            "S23_PRE_NATIVE_SUFFIX PASS genuine_native5=NOTE_GRANT genuine_native6=REFERENCE_GRANT genuine_native7=ATOMIC same_epoch=true strict_signed_suffix_reopen=true exact_committed_replay_no_growth=true"
        );
    }

    Ok(())
}

fn retained_financial(store: &mut WalletStore, command: crate::Id) -> Check<Zeroizing<Vec<u8>>> {
    let request = store
        .pndr_send_request(&command)
        .map_err(|_| "PRE_NATIVE_REQUEST")?;
    let intent = store
        .intent_data(&command)
        .map_err(|_| "PRE_NATIVE_INTENT")?;
    let outbox = store
        .pndr_outbox(&command)
        .map_err(|_| "PRE_NATIVE_OUTBOX")?;
    let frames = store
        .pndr_frames(&command)
        .map_err(|_| "PRE_NATIVE_FRAMES")?;
    encode_private(&(request, intent, outbox, frames))
}
#[test]
#[ignore = "parent-owned stopped case15 cold tail; exact existing FENCE, original inputs and providers required"]
fn retained_case15_cold_tail() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("S23_PRE_NATIVE_COLD_REENTRY FAIL PANIC")
    }));
    let result = (|| -> Check {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let mark = |stage: &'static str| {
            eprintln!(
                "S23_PRE_NATIVE_COLD_REENTRY_STAGE stage={stage} elapsed_ms={}",
                started.elapsed().as_millis()
            )
        };
        need(
            std::env::var("CEC_S23_RETAINED_COLD").as_deref() == Ok("15"),
            "PRE_NATIVE_COLD_REENTRY_SELECTION",
        )?;
        let f = Fixture::load_mode_in_scope("projection", true, Path::new(ROOT))?;
        need(
            f.cases == Path::new(ROOT).join("cases-15/projection")
                && f.source == Path::new(ROOT).join("history-15"),
            "PRE_NATIVE_COLD_REENTRY_SCOPE",
        )?;
        let base = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01/s23-prep-01",
        );
        let provider = base.join("p-15");
        let cold = base.join("c-15");
        let backend = base.join("e-15/sender-recovery/original-recovery-backend");
        let alias = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01/rescue-01",
        );
        let shadow = alias.join("p");
        let endpoint = cold.join("c.sock");
        let fence_endpoint = alias.join("s/c.sock");
        private_dir(&provider)?;
        private_dir(&cold)?;
        private_dir(&shadow)?;
        private_dir(&alias.join("s"))?;
        let shadow_actual = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/pre-native-repair/driver-shadow-15/p",
        );
        private_dir(shadow_actual)?;
        let expected_shadow =
            fs::symlink_metadata(shadow_actual).map_err(|_| "PRE_NATIVE_COLD_REENTRY_ALIAS")?;
        let mounted_shadow =
            fs::symlink_metadata(&shadow).map_err(|_| "PRE_NATIVE_COLD_REENTRY_ALIAS")?;
        let actual = fs::symlink_metadata(&cold).map_err(|_| "PRE_NATIVE_COLD_REENTRY_ALIAS")?;
        let mounted =
            fs::symlink_metadata(alias.join("s")).map_err(|_| "PRE_NATIVE_COLD_REENTRY_ALIAS")?;
        need(
            actual.dev() == mounted.dev()
                && actual.ino() == mounted.ino()
                && expected_shadow.dev() == mounted_shadow.dev()
                && expected_shadow.ino() == mounted_shadow.ino()
                && read_private(&shadow.join("pre-native-shadow-only"), 128)?.as_slice()
                    == b"S23_PRE_NATIVE_DISPOSABLE_SHADOW_ONLY\n",
            "PRE_NATIVE_COLD_REENTRY_ALIAS",
        )?;
        let pair = crate::pndr_send_protection::enrollment_context(&read_private(
            &provider.join("enrollment"),
            16384,
        )?)
        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_ENROLLMENT")?
        .0;
        let raw = read_private(&provider.join("alice-original"), 160)?;
        let original = pndr_recovery::Original(
            raw.as_slice()
                .try_into()
                .map_err(|_| "PRE_NATIVE_COLD_REENTRY_ORIGINAL")?,
        );
        let context = f.genesis.ledger().context();
        need(
            pair.capacity == cec_core::pndr_publication::Capacity::S18LabV1
                && pair.original == original.0
                && original.0[..32] == context.network
                && original.0[32..64] == context.config
                && original.0[64..96] == context.profile
                && original.0[96..128] == f.genesis.ledger().genesis_hash()
                && read_private(&shadow.join("pre-native-original"), 160)?.as_slice() == original.0,
            "PRE_NATIVE_COLD_REENTRY_ORIGINAL",
        )?;
        let end = started + Duration::from_secs(2100);
        let _scope = crate::pndr_send_protection::coordinator_request_scope(end);
        // Original-only provider discovery precedes all original-wallet reads.
        let discovered = crate::pndr_s19_recovery::discover(&endpoint, &pair)?;
        need(
            discovered.current.statement().kind == cec_core::pndr_publication::FENCE,
            "PRE_NATIVE_COLD_REENTRY_EXISTING_FENCE",
        )?;
        let fence_dir = shadow.join("send/fence");
        let fence_raw = read_private(&fence_dir.join("committed"), pair.capacity.max_body())?;
        let fence = crate::pndr_s19_recovery::committed(&fence_raw, &pair)?;
        need(
            fence.statement() == discovered.current.statement()
                && read_private(&fence_dir.join("statement"), pair.capacity.max_statement())?
                    .as_slice()
                    == fence
                        .statement()
                        .encode()
                        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_FENCE")?
                        .as_slice()
                && !read_private(&fence_dir.join("intent"), pair.capacity.max_statement())?
                    .is_empty(),
            "PRE_NATIVE_COLD_REENTRY_FENCE",
        )?;
        let archive_dir = shadow.join("send/native-7");
        let native7 = read_private(&archive_dir.join("committed"), pair.capacity.max_body())?;
        let descriptor7 = read_private(&archive_dir.join("descriptor"), 24576)?;
        let archive7 = read_private(&archive_dir.join("archive"), 1_300_000)?;
        let prior = crate::pndr_s19_recovery::committed(&native7, &pair)?;
        let mut expected = prior.statement().native.clone();
        expected.parent = expected.head;
        need(
            prior.statement().kind == cec_core::pndr_publication::PUBLISH
                && fence.statement().native == expected
                && discovered
                    .history
                    .iter()
                    .any(|entry| entry.statement() == prior.statement()),
            "PRE_NATIVE_COLD_REENTRY_NATIVE7",
        )?;
        let (owner_path, owner_hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
        let owner = pndr_recovery::PinnedArchiveWorker::pin(&owner_path, owner_hash)
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_OWNER")?;
        let destination = f.cases.join("completed-original-restore");
        private_dir(&destination)?;
        private_dir(&destination.join("quarantine"))?;
        let quarantine_before = fs::symlink_metadata(destination.join("quarantine"))
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_QUARANTINE")?;
        let mut recovered = owner
            .resume_discovered_sender_archive(
                &original,
                &backend,
                &pair,
                &discovered.current,
                &discovered.history,
                [&discovered.providers[0], &discovered.providers[1]],
                &destination,
                &destination.join("quarantine"),
            )
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_ORIGINAL_RESUME")?;
        let commands = recovered
            .pndr_sender_commands(2)
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_COMMAND")?;
        need(commands.len() == 1, "PRE_NATIVE_COLD_REENTRY_COMMAND")?;
        let command = commands[0];
        let pages = crate::pndr_s18_local_network::fresh_cold_replay_path(&destination)?;
        let mut bound = recovered
            .verify_history(
                &f.genesis,
                &pages,
                &f.helper,
                &f.source.join("engine-genesis.json"),
                &f.source.join("terminal-blocks"),
                Arc::new(AtomicBool::new(false)),
                end,
            )
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_HISTORY")?;
        need(bound.height() == 6, "PRE_NATIVE_COLD_REENTRY_HEIGHT")?;
        let restored = bound
            .guarded_data()
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_DATA")?;
        let restored_snapshot =
            crate::pndr_s19_recovery::terminal_financial_projection_data(restored, command)?;
        let wallet_id = restored
            .joint_head()
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_HEAD")?
            .wallet_identity()
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_WALLET")?;
        // Only after independent original-only reconstruction and genuine
        // history completion may the controller compare the original sender.
        let mut alice = open_guarded(&f, f.cases.join("alice"), wallet_id)?;
        need(
            alice
                .wallet
                .store
                .pndr_send_commands(2)
                .map_err(|_| "PRE_NATIVE_COLD_REENTRY_COMPARE")?
                == [command],
            "PRE_NATIVE_COLD_REENTRY_COMPARE",
        )?;
        let snapshot =
            crate::pndr_s19_recovery::terminal_financial_projection(&mut alice, command)?;
        need(
            snapshot == restored_snapshot,
            "PRE_NATIVE_COLD_REENTRY_EXACT",
        )?;
        let progress = alice
            .wallet
            .store
            .pndr_progress()
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_PROGRESS")?;
        let state = alice
            .wallet
            .store
            .pndr_delivery_state(progress.delivered)
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_DELIVERY")?;
        need(
            state.disposition == crate::wallet_store::pndr_import::ImportDisposition::Imported,
            "PRE_NATIVE_COLD_REENTRY_DELIVERY",
        )?;
        let nf = state.nullifier.ok_or("PRE_NATIVE_COLD_REENTRY_NULLIFIER")?;
        drop(alice);
        mark("ORIGINAL_HISTORY_EXACT");
        // Require the already durable exact certificate back, rather than
        // permitting a fresh FENCE or a replacement takeover epoch.
        let replay = crate::pndr_send_protection::coordinator_request_for_capacity(
            &fence_endpoint,
            33,
            &[],
            pair.capacity,
        )
        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_FENCE_REPLAY")?;
        need(
            replay.as_slice() == fence_raw.as_slice()
                && read_private(&fence_dir.join("committed"), pair.capacity.max_body())?.as_slice()
                    == fence_raw.as_slice(),
            "PRE_NATIVE_COLD_REENTRY_FENCE_REPLAY",
        )?;
        let after = crate::pndr_s19_recovery::discover(&endpoint, &pair)?;
        need(
            after.current.statement() == fence.statement()
                && read_private(&archive_dir.join("committed"), pair.capacity.max_body())?
                    .as_slice()
                    == native7.as_slice()
                && read_private(&archive_dir.join("descriptor"), 24576)?.as_slice()
                    == descriptor7.as_slice()
                && read_private(&archive_dir.join("archive"), 1_300_000)?.as_slice()
                    == archive7.as_slice(),
            "PRE_NATIVE_COLD_REENTRY_NO_PUBLICATION",
        )?;
        mark("EXACT_FENCE_REPLAY");
        let (vp, vh) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
        let verifier = Arc::new(
            cec_abci::pndr_archive::Verifier::pin(
                &vp,
                vh,
                pages.parent().ok_or("PRE_NATIVE_COLD_REENTRY_VERIFIER")?,
                60,
            )
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_VERIFIER")?,
        );
        let old = publication::Authority::connect(
            pair.clone(),
            prior.statement().generation,
            prior.statement().session,
            crate::pndr_s19_recovery::floors(&prior)?,
            Arc::new(
                UnixTransport::new_for_capacity(&endpoint, pair.capacity)
                    .map_err(|_| "PRE_NATIVE_COLD_REENTRY_TRANSPORT")?,
            ),
            verifier.clone(),
        )
        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_OLD_AUTHORITY")?;
        need(
            matches!(
                old.verify_existing(prior.statement().native.head),
                Err(publication::Error::Stale)
            ),
            "PRE_NATIVE_COLD_REENTRY_OLD_EPOCH_REFUSAL",
        )?;
        let (generation, session) = crate::pndr_s19_recovery::epoch(&fence)?;
        let authority = Arc::new(
            publication::Authority::connect(
                pair.clone(),
                generation,
                session,
                crate::pndr_s19_recovery::floors(&fence)?,
                Arc::new(
                    UnixTransport::new_for_capacity(&endpoint, pair.capacity)
                        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_TRANSPORT")?,
                ),
                verifier,
            )
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_AUTHORITY")?,
        );
        authority
            .verify_existing(fence.statement().native.head)
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_CURRENT")?;
        let (store, view) = bound
            .into_authorized(authority.clone(), &f.genesis, &pages)
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_ACTIVATION")?;
        let mut resumed = Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root: destination.clone(),
        };
        need(
            crate::pndr_s19_recovery::terminal_financial_projection(&mut resumed, command)?
                == snapshot,
            "PRE_NATIVE_COLD_REENTRY_ACTIVATION_EXACT",
        )?;
        drop(resumed);
        let q = destination.join("quarantine");
        let head = OpenedJointHead::open_publication(
            &q.join("keyring"),
            &q.join("data/objects"),
            JointContext {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            wallet_id,
            authority,
        )
        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_DISK_HEAD")?;
        let store = WalletStore::open_joint(&q.join("data"), head)
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_DISK_STORE")?;
        let view = VerifiedIncremental::restore(
            &f.genesis,
            store
                .joint_head()
                .map_err(|_| "PRE_NATIVE_COLD_REENTRY_HEAD")?,
            &pages,
        )
        .map_err(|_| "PRE_NATIVE_COLD_REENTRY_DISK_VIEW")?;
        let mut resumed = Receiver {
            wallet: WalletV2::from_store(store),
            view,
            root: destination,
        };
        need(
            crate::pndr_s19_recovery::terminal_financial_projection(&mut resumed, command)?
                == snapshot,
            "PRE_NATIVE_COLD_REENTRY_DISK_EXACT",
        )?;
        drop(
            resumed
                .wallet
                .pndr_eligible(&mut resumed.view, nf)
                .map_err(|_| "PRE_NATIVE_COLD_REENTRY_SPENDABILITY")?,
        );
        let quarantine_after = fs::symlink_metadata(resumed.root.join("quarantine"))
            .map_err(|_| "PRE_NATIVE_COLD_REENTRY_QUARANTINE")?;
        need(
            quarantine_before.dev() == quarantine_after.dev()
                && quarantine_before.ino() == quarantine_after.ino(),
            "PRE_NATIVE_COLD_REENTRY_SAME_QUARANTINE",
        )?;
        need(
            read_private(&fence_dir.join("committed"), pair.capacity.max_body())?.as_slice()
                == fence_raw.as_slice()
                && read_private(&archive_dir.join("committed"), pair.capacity.max_body())?
                    .as_slice()
                    == native7.as_slice()
                && read_private(&archive_dir.join("descriptor"), 24576)?.as_slice()
                    == descriptor7.as_slice()
                && read_private(&archive_dir.join("archive"), 1_300_000)?.as_slice()
                    == archive7.as_slice(),
            "PRE_NATIVE_COLD_REENTRY_FINAL_ARTIFACTS_UNCHANGED",
        )?;
        need(Instant::now() < end, "PRE_NATIVE_COLD_REENTRY_DEADLINE")?;
        println!(
            "S23_PRE_NATIVE_CASE15_COLD_REENTRY PASS existing_fence_exact_replay=true additional_publication=false original_only_existing_quarantine=true history_height=6 activation=true disk_reopen=true spendability=true old_signed_epoch_refused=true"
        );
        Ok(())
    })();
    if let Err(stage) = result {
        eprintln!("S23_PRE_NATIVE_COLD_REENTRY FAIL {stage}");
    }
    assert!(result.is_ok(), "S23_PRE_NATIVE_COLD_REENTRY_FAILED");
}

#[test]
#[ignore = "explicit retained fresh pre-native fixture DATA-only audit"]
fn retained_terminal_predecessor() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PRE_NATIVE FAIL PANIC")));
    let result = (|| -> Check {
        let f = Fixture::load_mode_in_scope("projection", true, Path::new(ROOT))?;
        let root = f.cases.join("alice");
        let id = read_private(&root.join("keyring/llwr-wallet-id"), 32)?;
        let mut alice = open_guarded(
            &f,
            root,
            id.as_slice()
                .try_into()
                .map_err(|_| "PRE_NATIVE_IDENTITY")?,
        )?;
        let commands = alice
            .wallet
            .store
            .pndr_send_commands(2)
            .map_err(|_| "PRE_NATIVE_COMMAND")?;
        need(commands.len() == 1, "PRE_NATIVE_COMMAND")?;
        let frames = alice
            .wallet
            .store
            .pndr_frames(&commands[0])
            .map_err(|_| "PRE_NATIVE_FRAMES")?
            .ok_or("PRE_NATIVE_FRAMES")?;
        let progress = alice
            .wallet
            .store
            .pndr_progress()
            .map_err(|_| "PRE_NATIVE_PROGRESS")?;
        let plan = alice
            .wallet
            .store
            .pndr_plan_delivery(
                b"s23-pre-native-change",
                &frames[1].note,
                Some(&frames[1].reference),
                crate::wallet_store::pndr_import::ImportDisposition::Pending,
            )
            .map_err(|_| "PRE_NATIVE_PLAN")?;
        need(
            progress.delivered == 1 && plan.data().sequence == 2,
            "PRE_NATIVE_PREDECESSOR_MISMATCH",
        )?;
        println!(
            "S23_PRE_NATIVE_PREDECESSOR PASS retained_delivered=1 planned_sequence=2 failed_expected_sequence=1 data_only=true"
        );
        Ok(())
    })();
    if let Err(class) = result {
        eprintln!("S23_PRE_NATIVE FAIL {class}");
    }
    assert!(result.is_ok(), "S23_PRE_NATIVE_FAILED");
}

#[test]
#[ignore = "fresh independent wallet, retained public signed history and genuine receipt; no providers"]
fn indexed_receipt_parser_boundary() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PRE_NATIVE FAIL PANIC")));
    let result = (|| -> Check {
        use rand_core::{OsRng, RngCore};
        let f = Fixture::load_mode_in_scope("projection", true, Path::new(ROOT))?;
        need(
            f.cases == Path::new(ROOT).join("cases-10/projection"),
            "PRE_NATIVE_RECEIPT_SCOPE",
        )?;
        let destination = f.cases.join("receipt-indexed-data-02");
        private_dir(&destination)?;
        let archive = destination.join("native.archive");
        let descriptor_path = destination.join("descriptor");
        let original_path = destination.join("original");
        let quarantine = destination.join("quarantine");
        let engine = f.source.join("engine-genesis.json");
        let blocks = f.source.join("terminal-blocks");
        let recheck = std::env::var("CEC_S23_RECEIPT_DATA_RECHECK").as_deref() == Ok("1");
        let recovered = if recheck {
            let original = read_private(&original_path, 160)?;
            let original = pndr_recovery::Original(
                original
                    .as_slice()
                    .try_into()
                    .map_err(|_| "PRE_NATIVE_ORIGINAL")?,
            );
            pndr_recovery::reopen_guarded_joint(
                &original,
                &read_private(&descriptor_path, 65536)?,
                &archive,
                &quarantine,
            )
            .map_err(|_| "PRE_NATIVE_RECEIPT_DATA_REOPEN")?
        } else {
            let mut seed = Zeroizing::new([0; 32]);
            OsRng
                .try_fill_bytes(seed.as_mut())
                .map_err(|_| "PRE_NATIVE_ENTROPY")?;
            let pages = destination.join("initial-pages");
            let (mut wallet, mut view) = pndr_import_history::create_fresh(
                &destination.join("wallet"),
                &destination.join("keyring"),
                seed,
                &f.genesis,
                &HistoryPaths {
                    helper: &f.helper,
                    engine_genesis: &engine,
                    blocks: &blocks,
                    pages: &pages,
                },
                6,
            )
            .map_err(|_| "PRE_NATIVE_RECEIPT_FRESH")?;
            let bytes = read_private(&f.source.join("released-receipt.bin"), 32768)?;
            let descriptor = view.network_descriptor();
            let receipt = cec_core::certificate::Receipt::decode_selected(
                &bytes,
                &view.context(),
                descriptor.roster(),
                descriptor.limits().max_transaction_bytes,
                descriptor.receipt_profile(),
            )
            .map_err(|_| "PRE_NATIVE_RECEIPT_AUTH")?;
            let replay = cec_abci::observer::VerifiedReplay::replay_until(
                &f.genesis,
                &f.helper,
                &engine,
                &blocks,
                6,
                std::time::Instant::now() + std::time::Duration::from_secs(120),
            )
            .map_err(|_| "PRE_NATIVE_RECEIPT_REPLAY")?;
            let payment = f
                .genesis
                .crypto()
                .verify_checked_payment(
                    receipt.payment,
                    &replay.ledger().payment_context(),
                    &replay.ledger().genesis_hash(),
                    replay.ledger().accepted_roots(),
                    replay.ledger().descriptor().payment_profile(),
                )
                .map_err(|_| "PRE_NATIVE_RECEIPT_PAYMENT")?;
            need(
                view.applied(payment.tx_id())
                    .map_err(|_| "PRE_NATIVE_RECEIPT_HISTORY")?
                    .is_some(),
                "PRE_NATIVE_RECEIPT_ACCEPTED",
            )?;
            wallet
                .store
                .retain_receipt_data(*payment.tx_id(), &bytes, *payment.nullifiers())
                .map_err(|_| "PRE_NATIVE_RECEIPT_INDEX")?;
            wallet
                .refresh_view(&mut view)
                .map_err(|_| "PRE_NATIVE_RECEIPT_REFRESH")?;
            need(
                wallet
                    .store
                    .metadata()
                    .map_err(|_| "PRE_NATIVE_METADATA")?
                    .receipt_count
                    == 1,
                "PRE_NATIVE_RECEIPT_INDEX_COUNT",
            )?;
            let original = pndr_recovery::joint_enrollment(&mut wallet.store)
                .map_err(|_| "PRE_NATIVE_ORIGINAL")?;
            let descriptor = pndr_recovery::export_joint(&mut wallet.store, &original, &archive)
                .map_err(|_| "PRE_NATIVE_RECEIPT_EXPORT")?;
            let raw = descriptor.encode().map_err(|_| "PRE_NATIVE_DESCRIPTOR")?;
            write_private_new(&original_path, &original.0)?;
            write_private_new(&descriptor_path, &raw)?;
            pndr_recovery::import_joint(&original, &raw, &archive, &quarantine, None)
                .map_err(|_| "PRE_NATIVE_RECEIPT_IMPORT")?
        };
        let result = recovered.verify_history(
            &f.genesis,
            &destination.join(if recheck {
                "rechecked-pages"
            } else {
                "recovered-pages"
            }),
            &f.helper,
            &engine,
            &blocks,
            Arc::new(AtomicBool::new(false)),
            std::time::Instant::now() + std::time::Duration::from_secs(180),
        );
        let mut bound = result.map_err(|error| {
            let class = match error {
                crate::WalletError::Receipt => "RECEIPT",
                crate::WalletError::Artifact => "ARTIFACT",
                crate::WalletError::Crypto => "CRYPTO",
                crate::WalletError::History => "HISTORY",
                crate::WalletError::Note => "NOTE",
                _ => "OTHER",
            };
            eprintln!("S23_PRE_NATIVE_RECEIPT_AUDIT_ERROR {class}");
            "PRE_NATIVE_RECEIPT_REPAIRED_HISTORY"
        })?;
        need(
            bound.height() == 6
                && bound
                    .guarded_data()
                    .map_err(|_| "PRE_NATIVE_RECEIPT_GUARD")?
                    .metadata()
                    .map_err(|_| "PRE_NATIVE_METADATA")?
                    .receipt_count
                    == 1,
            "PRE_NATIVE_RECEIPT_REPAIRED_COUNT",
        )?;
        println!(
            "S23_PRE_NATIVE_RECEIPT_REPAIR PASS genuine_indexed_receipts=1 restored_height=6 same_guarded_archive={recheck} providers=0"
        );
        Ok(())
    })();
    if let Err(class) = result {
        eprintln!("S23_PRE_NATIVE FAIL {class}");
    }
    assert!(result.is_ok(), "S23_PRE_NATIVE_FAILED");
}

pub(super) struct OwnedFixtureChild {
    pub(super) child: std::process::Child,
    pub(super) capture: Option<PathBuf>,
}
impl Drop for OwnedFixtureChild {
    fn drop(&mut self) {
        use std::os::unix::process::ExitStatusExt;
        if matches!(self.child.try_wait(), Ok(None)) {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGTERM);
            }
            let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while matches!(self.child.try_wait(), Ok(None)) && std::time::Instant::now() < end {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if matches!(self.child.try_wait(), Ok(None)) {
                unsafe {
                    libc::kill(-(self.child.id() as i32), libc::SIGKILL);
                }
                let _ = self.child.kill();
            }
        }
        let status = self.child.wait().ok();
        if let Some(root) = &self.capture {
            if let Ok(raw) = serde_json::to_vec(
                &serde_json::json!({"actual_exit":status.and_then(|s|s.code()),"actual_signal":status.and_then(|s|s.signal())}),
            ) {
                let _ = write_private_new(&root.join("wait.json"), &raw);
            }
        }
    }
}
fn kill_atomic_child(f: &Fixture, provider: &ProviderProcess) -> Check {
    use std::{
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::process::{CommandExt, ExitStatusExt},
        },
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let captures = f.cases.join("atomic-kill");
    new_dir(&captures)?;
    let mut fds = [-1; 2];
    need(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "PRE_NATIVE_KILL_PIPE",
    )?;
    let mut input = unsafe { fs::File::from_raw_fd(fds[0]) };
    let writer = unsafe { fs::File::from_raw_fd(fds[1]) };
    let fd = writer.as_raw_fd();
    let mut command = Command::new(std::env::current_exe().map_err(|_| "PRE_NATIVE_KILL_EXE")?);
    command
        .args([
            "pndr_s17_fixture::pre_native::atomic_sigkill_child",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S23_KILL_FD", fd.to_string())
        .env("CEC_S23_PROVIDER_ROOT", &provider.root)
        .stdin(Stdio::null())
        .stdout(private_sink(&captures.join("stdout"))?)
        .stderr(private_sink(&captures.join("stderr"))?);
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 || libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = OwnedFixtureChild {
        child: command.spawn().map_err(|_| "PRE_NATIVE_KILL_SPAWN")?,
        capture: None,
    };
    drop(writer);
    let end = Instant::now() + Duration::from_secs(420);
    let status = loop {
        if let Some(status) = child.child.try_wait().map_err(|_| "PRE_NATIVE_KILL_WAIT")? {
            break status;
        }
        need(Instant::now() < end, "PRE_NATIVE_KILL_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(25));
    };
    write_private_new(
        &captures.join("wait.json"),
        &serde_json::to_vec(&serde_json::json!({"signal":status.signal(),"exit":status.code()}))
            .map_err(|_| "PRE_NATIVE_KILL_STATUS")?,
    )?;
    let mut receipt = Vec::new();
    input
        .by_ref()
        .take(129)
        .read_to_end(&mut receipt)
        .map_err(|_| "PRE_NATIVE_KILL_RECEIPT")?;
    write_private_new(&captures.join("boundary-receipt"), &receipt)?;
    need(
        status.signal() == Some(libc::SIGKILL) && receipt == b"LLWR_KILL_HEAD_DURABLE\n",
        "PRE_NATIVE_KILL_BOUNDARY",
    )?;
    println!(
        "S23_PRE_NATIVE_KILL PASS signal=9 boundary=HEAD_DURABLE same_state_reopen_pending=true"
    );
    Ok(())
}
#[test]
#[ignore = "parent-owned same-state atomic completion kill child only"]
fn atomic_sigkill_child() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_PRE_NATIVE FAIL PANIC")));
    let result = (|| -> Check {
        use std::os::fd::FromRawFd;
        let fd: i32 = std::env::var("CEC_S23_KILL_FD")
            .map_err(|_| "PRE_NATIVE_KILL_PARENT")?
            .parse()
            .map_err(|_| "PRE_NATIVE_KILL_PARENT")?;
        need(fd >= 3, "PRE_NATIVE_KILL_PARENT")?;
        let writer = unsafe { fs::File::from_raw_fd(fd) };
        let m = writer.metadata().map_err(|_| "PRE_NATIVE_KILL_PIPE")?;
        need(
            m.mode() & libc::S_IFMT == libc::S_IFIFO && m.uid() == unsafe { libc::geteuid() },
            "PRE_NATIVE_KILL_PIPE",
        )?;
        need(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
            "PRE_NATIVE_KILL_PIPE",
        )?;
        let f = Fixture::load_mode_in_scope("projection", true, Path::new(ROOT))?;
        let root = PathBuf::from(
            std::env::var_os("CEC_S23_PROVIDER_ROOT").ok_or("PRE_NATIVE_KILL_PROVIDER")?,
        );
        need(
            root == Path::new(
                "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01/s23-prep-01/p-10",
            ),
            "PRE_NATIVE_KILL_PROVIDER",
        )?;
        let enrollment = read_private(&root.join("enrollment"), 16384)?;
        let pair = crate::pndr_send_protection::enrollment_context(&enrollment)
            .map_err(|_| "PRE_NATIVE_ENROLLMENT")?
            .0;
        let endpoint = root.join("c.sock");
        let discovered = crate::pndr_s19_recovery::discover(&endpoint, &pair)?;
        let raw = read_private(&root.join("writer-context"), 40)?;
        need(raw.len() == 40, "PRE_NATIVE_WRITER")?;
        let generation = u64::from_be_bytes(raw[..8].try_into().map_err(|_| "PRE_NATIVE_WRITER")?);
        let session = raw[8..].try_into().map_err(|_| "PRE_NATIVE_WRITER")?;
        need(
            crate::pndr_s19_recovery::epoch(&discovered.current)? == (generation, session),
            "PRE_NATIVE_WRITER",
        )?;
        let (vp, vh) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
        let verifier_root = f.cases.join("atomic-child-verifier");
        new_dir(&verifier_root)?;
        let verifier = Arc::new(
            cec_abci::pndr_archive::Verifier::pin(&vp, vh, &verifier_root, 60)
                .map_err(|_| "PRE_NATIVE_VERIFIER")?,
        );
        let transport = Arc::new(
            UnixTransport::new_for_capacity(&endpoint, pair.capacity)
                .map_err(|_| "PRE_NATIVE_TRANSPORT")?,
        );
        let native = Arc::new(
            publication::Authority::connect(
                pair,
                generation,
                session,
                crate::pndr_s19_recovery::floors(&discovered.current)?,
                transport,
                verifier,
            )
            .map_err(|_| "PRE_NATIVE_AUTHORITY")?,
        );
        let mut alice = f.open_with_authority(f.cases.join("alice"), native)?;
        let commands = alice
            .wallet
            .store
            .pndr_send_commands(2)
            .map_err(|_| "PRE_NATIVE_COMMAND")?;
        need(commands.len() == 1, "PRE_NATIVE_COMMAND")?;
        let predecessor = alice
            .wallet
            .store
            .pndr_progress()
            .map_err(|_| "PRE_NATIVE_PROGRESS")?
            .delivered;
        let included = alice
            .wallet
            .pndr_inspect_inclusion(&mut alice.view, &f.genesis.crypto(), commands[0])
            .map_err(|_| "PRE_NATIVE_TERMINAL_INCLUSION")?;
        crate::indexed_store::IndexedStore::set_crash_receipt(writer);
        alice
            .wallet
            .store
            .fail_once(crate::indexed_store::Failpoint::KillHeadDurable);
        let result = alice.wallet.pndr_complete_sender_change_atomic(
            &mut alice.view,
            included,
            commands[0],
            b"s23-pre-native-change",
            predecessor,
            &f.worker,
            &f.genesis.crypto(),
        );
        if let Err(error) = result {
            eprintln!("S23_PRE_NATIVE_ATOMIC_ERROR {error}");
        }
        Err("PRE_NATIVE_EXPECTED_PROCESS_DEATH")
    })();
    if let Err(class) = result {
        eprintln!("S23_PRE_NATIVE FAIL {class}");
    }
    assert!(result.is_ok(), "S23_PRE_NATIVE_FAILED");
}

fn original_coordinator(
    f: &Fixture,
    provider: &ProviderProcess,
    sender: &RecoveryEnrollment,
) -> Check<(OwnedFixtureChild, PathBuf)> {
    use std::{
        os::{fd::AsRawFd, unix::process::CommandExt},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let label = provider
        .root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("PRE_NATIVE_COLD_ROOT")?;
    let root = provider
        .root
        .parent()
        .ok_or("PRE_NATIVE_COLD_ROOT")?
        .join(format!("c-{}", &label[2..]));
    new_dir(&root)?;
    let captures = f.cases.join("cold-coordinator");
    new_dir(&captures)?;
    let (owner_path, owner_hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let mut plan = b"PNDRS19D\x01".to_vec();
    plan.push(3);
    for path in [
        &root,
        &provider.root.join("original-recovery-kit"),
        &sender.backend,
        &provider.root.join("clock"),
        &owner_path,
    ] {
        let raw = path.to_str().ok_or("PRE_NATIVE_COLD_PLAN")?.as_bytes();
        need(raw.len() <= 1000, "PRE_NATIVE_COLD_PLAN")?;
        plan.extend((raw.len() as u32).to_be_bytes());
        plan.extend(raw);
    }
    plan.extend(owner_hash);
    let plan_path = captures.join("plan");
    write_private_new(&plan_path, &plan)?;
    let fd = provider.executable.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{fd}"));
    command
        .arg(&plan_path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(private_sink(&captures.join("stdout"))?)
        .stderr(private_sink(&captures.join("stderr"))?);
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0
                || libc::fcntl(fd, libc::F_SETFD, 0) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    let mut child = OwnedFixtureChild {
        child: command.spawn().map_err(|_| "PRE_NATIVE_COLD_SPAWN")?,
        capture: Some(captures),
    };
    let endpoint = root.join("c.sock");
    let end = Instant::now() + Duration::from_secs(45);
    while !endpoint.exists() {
        need(
            child
                .child
                .try_wait()
                .map_err(|_| "PRE_NATIVE_COLD_WAIT")?
                .is_none(),
            "PRE_NATIVE_COLD_CHILD_EXIT",
        )?;
        need(Instant::now() < end, "PRE_NATIVE_COLD_START_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok((child, endpoint))
}
