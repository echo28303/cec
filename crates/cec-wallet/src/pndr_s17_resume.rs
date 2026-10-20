//! S17 child rehydration of the exact existing operation. No initializer,
//! builder, proof job, signature application or sealing path is reachable here.
use super::*;
use crate::pndr_s17_kill_tests::{self as kills, Boundary};
use crate::pndr_send_protection::{
    self as protect, Dependency, Obligation, Role, Scope as OwnerScope,
};
use crate::wallet_store::pndr_recovery::{Original, PinnedArchiveWorker};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// Diagnose the retained terminal suffix without authorizing a writer, staging
/// a wallet update, or replacing selected financial state. The guarded handle
/// takes the existing lease; replay may append unselected public cache objects.
pub(super) fn retained_terminal_public_replay() -> Check {
    use cec_abci::joint_head::{Context, OpenedJointHead};
    use cec_abci::observer::ReplayError;
    fn class(error: ReplayError) -> &'static str {
        match error {
            ReplayError::Native(_) => "TERMINAL_REPLAY_NATIVE",
            ReplayError::Ledger(_) => "TERMINAL_REPLAY_LEDGER",
            ReplayError::Evidence => "TERMINAL_REPLAY_EVIDENCE",
            ReplayError::ProtectedState => "TERMINAL_REPLAY_PROTECTED_STATE",
            ReplayError::PagedAttempt { .. } => "TERMINAL_REPLAY_PAGED_ATTEMPT",
            ReplayError::Observed { source, .. } => class(*source),
        }
    }
    let f = Fixture::load_existing_named("native-final")?;
    let root = f.cases.join("normal-archive-restore");
    let keyring = root.join("quarantine/keyring");
    // A recovered quarantine deliberately has no current-device identity file.
    // Use only the original recovery invocation's retained descriptor/material.
    let mut recovered = Vec::new();
    for entry in fs::read_dir(&root)
        .map_err(|_| "TERMINAL_REPLAY_RECOVERY_INPUTS")?
        .take(16)
    {
        let path = entry.map_err(|_| "TERMINAL_REPLAY_RECOVERY_INPUTS")?.path();
        if path.join("descriptor.recovered").exists() {
            private_dir(&path)?;
            recovered.push(path);
        }
    }
    need(recovered.len() == 1, "TERMINAL_REPLAY_RECOVERY_INPUTS")?;
    let original = read_private(&recovered[0].join("original"), 160)?;
    let original = Original(
        original
            .as_slice()
            .try_into()
            .map_err(|_| "TERMINAL_REPLAY_IDENTITY")?,
    );
    let raw = read_private(&recovered[0].join("descriptor.recovered"), 1024 * 1024)?;
    let descriptor = crate::wallet_store::pndr_recovery::JointDescriptor::decode(&raw, &original)
        .map_err(|_| "TERMINAL_REPLAY_DESCRIPTOR")?;
    let context = f.genesis.ledger().context();
    let head = OpenedJointHead::open_guarded(
        &keyring,
        &root.join("quarantine/data/objects"),
        Context {
            network: context.network,
            config: context.config,
            genesis: f.genesis.ledger().genesis_hash(),
            profile: context.profile,
        },
        descriptor.selected_wallet_data(),
    )
    .map_err(|_| "TERMINAL_REPLAY_GUARDED_HEAD")?;
    let before = head
        .selection_hash()
        .map_err(|_| "TERMINAL_REPLAY_SELECTED_HEAD")?;
    need(
        head.replay_height()
            .map_err(|_| "TERMINAL_REPLAY_SELECTED_HEAD")?
            == 3,
        "TERMINAL_REPLAY_SOURCE_NO_LONGER_THREE",
    )?;
    let completed = cec_abci::incremental::replay_suffix(
        &f.genesis,
        &head,
        &root.join("public-pages"),
        &f.helper,
        &f.source.join("engine-genesis.json"),
        &f.source.join("terminal-blocks"),
        6,
    )
    .map_err(class)?;
    need(
        completed.height() == 6
            && head
                .selection_hash()
                .map_err(|_| "TERMINAL_REPLAY_SELECTED_HEAD")?
                == before,
        "TERMINAL_REPLAY_UNCHANGED_SELECTED_HEAD",
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedNode {
    scope: u8,
    role: u8,
    digest: crate::Id,
    length: u32,
    generation: u64,
    ancestors: Vec<usize>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedContext {
    provider_root: PathBuf,
    original: Vec<u8>,
    backend: PathBuf,
    enrollment: Vec<u8>,
    candidate: crate::Id,
    local_state: crate::Id,
    nodes: Vec<SavedNode>,
    dispatch: PathBuf,
    export: PathBuf,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextData {
    schema: String,
    root: PathBuf,
    command: crate::Id,
    protected: Option<ProtectedContext>,
}

pub(super) fn signed_private_kill(
    f: &Fixture,
    mut alice: Receiver,
    command: crate::Id,
) -> Check<Receiver> {
    let before = cases::NativeSnapshot::take(&mut alice.wallet, command)?;
    let context = f.cases.join("signed-crash-context");
    let data = ContextData {
        schema: "cec-pndr-s17-crash-context-v1".into(),
        root: alice.root.clone(),
        command,
        protected: None,
    };
    write_private_new(&context, &encode_private(&data)?)?;
    let root = alice.root.clone();
    drop(alice);
    case("T07.kill_signed_private", || {
        kills::kill_at_native_boundary(
            Boundary::SignedPrivate,
            &f.cases.join("kill-signed-private"),
            &context,
        )?;
        let (wallet, view) = pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &f.genesis,
            &root.join("public-pages"),
        )
        .map_err(|_| "CRASH_SIGNED_REOPEN")?;
        let mut reopened = Receiver { wallet, view, root };
        before.matches(&mut reopened.wallet, command)?;
        Ok(reopened)
    })
}

pub(super) fn save_protected(
    f: &Fixture,
    root: &Path,
    command: crate::Id,
    provider: &ProviderProcess,
    sender: &RecoveryEnrollment,
    enrollment: &[u8],
    obligation: &Obligation,
    dispatch: &Path,
    export: &Path,
) -> Check<PathBuf> {
    let mut nodes = Vec::new();
    for node in &obligation.nodes {
        nodes.push(SavedNode {
            scope: match node.scope {
                OwnerScope::Recipient => 0,
                OwnerScope::Sender => 1,
            },
            role: match node.role {
                Role::Note => 0,
                Role::FinalReference => 1,
                Role::RecoveryKey => 2,
                Role::FinancialArchive => 3,
                Role::OwnerCapsule => 4,
                Role::OwnerControl => 5,
            },
            digest: node.digest,
            length: node.length,
            generation: node.generation,
            ancestors: node.ancestors.clone(),
        });
    }
    let data = ContextData {
        schema: "cec-pndr-s17-crash-context-v1".into(),
        root: root.into(),
        command,
        protected: Some(ProtectedContext {
            provider_root: provider.root.clone(),
            original: sender.original.0.to_vec(),
            backend: sender.backend.clone(),
            enrollment: enrollment.to_vec(),
            candidate: obligation.candidate,
            local_state: obligation.local_state,
            nodes,
            dispatch: dispatch.into(),
            export: export.into(),
        }),
    };
    let path = f.cases.join("protected-crash-context");
    write_private_new(&path, &encode_private(&data)?)?;
    Ok(path)
}

/// Consume the sole old writer and restore the exact operation from BOTH
/// authenticated original-provider readbacks, through the normal recovery APIs.
/// No native builder, signer, copied wallet directory, or supplied replay is used.
pub(super) fn normal_archive_restore(
    f: &Fixture,
    mut c: crate::runtime_actor::pndr_send_actor::Coordinator,
    provider: &ProviderProcess,
    sender: &RecoveryEnrollment,
    enrollment: &[u8],
    obligation: &Obligation,
    worker: &PinnedArchiveWorker,
) -> Check<crate::runtime_actor::pndr_send_actor::Coordinator> {
    use crate::runtime_actor::pndr_send_actor::Coordinator;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    let command = c.command;
    let before = cases::NativeSnapshot::take(&mut c.wallet, command)?;
    let pair = protect::enrollment_context(enrollment)
        .map_err(|_| "NORMAL_RESTORE_ORIGINAL_PAIR")?
        .0;
    let discovered =
        provider.discover_original(false, &f.cases.join("normal-restore-original-discovery"))?;
    // The live selection is an independent same-operation comparison only.
    // The discovery worker receives its ORIGINAL catalog/read kit, never this
    // selection, a latest locator, the upload list, or a replacement keyring.
    let remote = worker
        .audit_discovered_sender_archive(
            &mut c.wallet.store,
            &sender.original,
            &sender.backend,
            command,
            &pair,
            [&discovered[0], &discovered[1]],
            &f.cases,
        )
        .map_err(|_| "NORMAL_RESTORE_REMOTE_ARCHIVE")?;
    need(
        remote.command() == command
            && remote.candidate() == obligation.candidate
            && remote.local_state() == obligation.local_state,
        "NORMAL_RESTORE_EXACT_OBLIGATION",
    )?;
    // Clone only owner ciphertext bytes obtained from the authentic GETs.
    let objects = remote.objects().to_vec();
    need(objects.len() >= 2, "NORMAL_RESTORE_COMPLETE_OBJECTS")?;
    before.matches(&mut c.wallet, command)?;

    let Coordinator {
        wallet,
        view,
        crypto,
        command,
        native,
        escape,
        protection,
        protection_source,
        archive: _,
        dispatch,
        export,
        export_path,
        successful_sinks,
    } = c;
    // RuntimeActor is already shut down by the caller. Release the original
    // financial writer before opening the fresh normal archive quarantine.
    drop((wallet, view, crypto, escape, protection, protection_source));

    let root = f.cases.join("normal-archive-restore");
    new_dir(&root)?;
    let quarantine = root.join("quarantine");
    let pages = root.join("public-pages");
    // Both paths are absent beneath this exclusively created owned directory.
    let guarded = worker
        .recover_existing_sender_archive(
            &sender.original,
            &sender.backend,
            &objects[0],
            &objects[1..],
            &root,
            &quarantine,
        )
        .map_err(|_| "NORMAL_RESTORE_ARCHIVE_IMPORT")?;
    let bound = guarded
        .verify_history(
            &f.genesis,
            &pages,
            &f.helper,
            &f.source.join("engine-genesis.json"),
            &f.source.join("blocks"),
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(120),
        )
        .map_err(|_| "NORMAL_RESTORE_GENUINE_HISTORY")?;
    // This authenticates the existing signed current publication. It does not
    // initialize a provider ledger, create a new epoch, or call bootstrap.
    let (store, view) = bound
        .into_authorized(native.clone(), &f.genesis, &pages)
        .map_err(|_| "NORMAL_RESTORE_CURRENT_AUTHORITY")?;
    let mut wallet = WalletV2::from_store(store);
    before.matches(&mut wallet, command)?;
    need(
        wallet
            .store
            .pndr_send_local_state(&command)
            .map_err(|_| "NORMAL_RESTORE_LOCAL_STATE")?
            == remote.local_state(),
        "NORMAL_RESTORE_SAME_FINANCIAL_STATE",
    )?;
    let outbox = wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "NORMAL_RESTORE_OUTBOX")?
        .ok_or("NORMAL_RESTORE_OUTBOX")?;
    need(
        <crate::Id>::from(Sha256::digest(&outbox.bytes)) == remote.candidate(),
        "NORMAL_RESTORE_SAME_SIGNED_CANDIDATE",
    )?;
    let source = protect::SocketProtectionSource::enrolled(
        provider.endpoint.clone(),
        enrollment,
        obligation.clone(),
        remote.clone(),
        provider.root.join("clock"),
        180,
    )
    .map_err(|_| "NORMAL_RESTORE_FRESH_REAL_SOURCE")?;
    Ok(Coordinator {
        wallet,
        view,
        crypto: self_checked_crypto()?,
        command,
        native: native.clone(),
        escape: Box::new(OwnedEscape(native)),
        protection: None,
        protection_source: Some(Box::new(source)),
        archive: Some(remote),
        dispatch,
        export,
        export_path,
        successful_sinks,
    })
}

/// Cold DATA-only reopen after the genuine fence. Releasing the original
/// wallet/view/authority first proves the native keyring is reopened, while the
/// existing guarded marker prevents this observer from reviving a writer.
pub(super) fn fenced_cold_reopen(
    f: &Fixture,
    root: &Path,
    c: crate::runtime_actor::pndr_send_actor::Coordinator,
    before: cases::NativeSnapshot,
    provider: &ProviderProcess,
    enrollment: &[u8],
    obligation: &Obligation,
    phase: cases::EscapePause,
) -> Check {
    use crate::wallet_store::pndr_send_store::ExposureObservation;
    use cec_abci::joint_head::{Context as NativeContext, OpenedJointHead};
    use cec_abci::pndr_publication::{Authority, Floor};

    need(
        c.command == obligation.command && root == f.cases.join("alice"),
        "FENCE_COLD_OPERATION_BINDING",
    )?;
    let dispatch = c.dispatch.clone();
    let export = c.export.clone();
    let dispatch_before = cases::sink_bytes(&dispatch)?;
    let export_before = cases::sink_bytes(&export)?;
    let mut decisions_before = c
        .native
        .lookup_escapes(c.command, obligation.candidate)
        .map_err(|_| "FENCE_COLD_BEFORE_ORIGINAL_LOOKUP")?
        .into_iter()
        .map(|d| d.bytes().to_vec())
        .collect::<Vec<_>>();
    decisions_before.sort();
    need(
        decisions_before.len() == usize::from(matches!(phase, cases::EscapePause::AfterDecision)),
        "FENCE_COLD_EXPECTED_DECISION_ORDER",
    )?;
    // This consumes every old wallet/view/authority reference in the coordinator.
    // Only owner ciphertext snapshots and already-owned sink handles survive.
    drop(c);

    let indexed = root.join("wallet/indexed-objects-v2");
    let keyring = root.join("keyring");
    let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
    let context = f.genesis.ledger().context();
    let head = OpenedJointHead::open_guarded(
        &keyring,
        &indexed.join("objects"),
        NativeContext {
            network: context.network,
            config: context.config,
            genesis: f.genesis.ledger().genesis_hash(),
            profile: context.profile,
        },
        identity
            .as_slice()
            .try_into()
            .map_err(|_| "FENCE_COLD_IDENTITY")?,
    )
    .map_err(|_| "FENCE_COLD_GUARDED_REOPEN")?;
    need(
        matches!(
            head.check_writable(),
            Err(cec_abci::joint_head::Error::Poisoned)
        ),
        "FENCE_COLD_NO_WRITER_AUTHORITY",
    )?;
    let store = crate::wallet_store::WalletStore::open_joint(&indexed, head)
        .map_err(|_| "FENCE_COLD_NATIVE_STORE")?;
    let mut wallet = WalletV2::from_store(store);
    before.matches(&mut wallet, obligation.command)?;

    let saved = read_private(&provider.root.join("enrollment"), 16384)?;
    need(
        saved.as_slice() == enrollment,
        "FENCE_COLD_ORIGINAL_ENROLLMENT",
    )?;
    let pair = protect::enrollment_context(&saved)
        .map_err(|_| "FENCE_COLD_ORIGINAL_PAIR")?
        .0;
    let writer = read_private(&provider.root.join("writer-context"), 40)?;
    need(writer.len() == 40, "FENCE_COLD_ORIGINAL_WRITER")?;
    let generation = u64::from_be_bytes(
        writer[..8]
            .try_into()
            .map_err(|_| "FENCE_COLD_ORIGINAL_WRITER")?,
    );
    let session = writer[8..]
        .try_into()
        .map_err(|_| "FENCE_COLD_ORIGINAL_WRITER")?;
    let (path, hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let verifier_root = f.cases.join("fence-cold-verifier");
    new_dir(&verifier_root)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&path, hash, &verifier_root, 60)
            .map_err(|_| "FENCE_COLD_VERIFIER_PIN")?,
    );
    let floor = Floor::genesis(&pair).map_err(|_| "FENCE_COLD_ORIGINAL_FLOOR")?;
    let transport = Arc::new(
        cec_abci::pndr_transport::UnixTransport::new(&provider.endpoint)
            .map_err(|_| "FENCE_COLD_ORIGINAL_TRANSPORT")?,
    );
    // A fresh original-enrollment observer, not a remembered escape permit.
    let native = Authority::connect(pair, generation, session, [floor; 2], transport, verifier)
        .map_err(|_| "FENCE_COLD_ORIGINAL_AUTHORITY")?;
    let mut decisions_after = native
        .lookup_escapes(obligation.command, obligation.candidate)
        .map_err(|_| "FENCE_COLD_AUTHENTICATED_GET_ESCAPE_FOR")?
        .into_iter()
        .map(|d| d.bytes().to_vec())
        .collect::<Vec<_>>();
    decisions_after.sort();
    need(
        decisions_after == decisions_before,
        "FENCE_COLD_EXACT_DURABLE_DECISIONS",
    )?;
    let exposure = wallet
        .store
        .pndr_recovered_exposure(&obligation.command, &native);
    need(
        match phase {
            cases::EscapePause::BeforeDecision => {
                matches!(exposure, Ok(ExposureObservation::Unknown))
            }
            cases::EscapePause::AfterDecision => matches!(exposure,
            Ok(ExposureObservation::AuthenticatedPossible { decisions }) if decisions == 1),
        },
        "FENCE_COLD_CONSERVATIVE_EXPOSURE",
    )?;
    need(
        wallet.store.check_native_writable().is_err(),
        "FENCE_COLD_REMAINS_GUARDED",
    )?;
    before.matches(&mut wallet, obligation.command)?;
    need(
        cases::sink_bytes(&dispatch)? == dispatch_before
            && cases::sink_bytes(&export)? == export_before,
        "FENCE_COLD_ZERO_NEW_EGRESS",
    )
}

pub(super) fn open_published(
    f: &Fixture,
    root: &Path,
    authority: Arc<cec_abci::pndr_publication::Authority>,
) -> Check<Receiver> {
    use cec_abci::joint_head::{Context as NativeContext, OpenedJointHead};
    let indexed = root.join("wallet/indexed-objects-v2");
    let keyring = root.join("keyring");
    let identity = read_private(&keyring.join("llwr-wallet-id"), 32)?;
    let c = f.genesis.ledger().context();
    let head = OpenedJointHead::open_publication(
        &keyring,
        &indexed.join("objects"),
        NativeContext {
            network: c.network,
            config: c.config,
            genesis: f.genesis.ledger().genesis_hash(),
            profile: c.profile,
        },
        identity
            .as_slice()
            .try_into()
            .map_err(|_| "CRASH_ORIGINAL_IDENTITY")?,
        authority,
    )
    .map_err(|_| "CRASH_PUBLICATION_REOPEN")?;
    let store = crate::wallet_store::WalletStore::open_joint(&indexed, head)
        .map_err(|_| "CRASH_NATIVE_STORE_REOPEN")?;
    let view = VerifiedIncremental::restore(
        &f.genesis,
        store.joint_head().map_err(|_| "CRASH_NATIVE_HEAD")?,
        &root.join("public-pages"),
    )
    .map_err(|_| "CRASH_NATIVE_VIEW_REOPEN")?;
    Ok(Receiver {
        wallet: WalletV2::from_store(store),
        view,
        root: root.into(),
    })
}

pub(super) fn existing_sink(path: &Path) -> Check<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "CRASH_EXISTING_SINK")?;
    let m = file.metadata().map_err(|_| "CRASH_EXISTING_SINK")?;
    need(
        m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o600,
        "CRASH_EXISTING_SINK",
    )?;
    Ok(file)
}

pub(super) fn protected_kill(
    f: &Fixture,
    mut c: crate::runtime_actor::pndr_send_actor::Coordinator,
    root: &Path,
    context: &Path,
    boundary: Boundary,
    provider: &ProviderProcess,
    enrollment: &[u8],
    obligation: &Obligation,
    dispatch_path: &Path,
    export_path: &Path,
) -> Check<crate::runtime_actor::pndr_send_actor::Coordinator> {
    use crate::runtime_actor::pndr_send_actor::Coordinator;
    let before = cases::NativeSnapshot::take(&mut c.wallet, c.command)?;
    let before_sink = cases::sink_bytes(&c.dispatch)?;
    let before_export = cases::sink_bytes(&c.export)?;
    let row = c
        .wallet
        .store
        .pndr_outbox(&c.command)
        .map_err(|_| "CRASH_BEFORE_OUTBOX")?
        .ok_or("CRASH_BEFORE_OUTBOX")?;
    let exact = Zeroizing::new(row.bytes.clone());
    let mut decisions_before = c
        .native
        .lookup_escapes(c.command, obligation.candidate)
        .map_err(|_| "CRASH_BEFORE_ESCAPE_LOOKUP")?
        .into_iter()
        .map(|d| d.bytes().to_vec())
        .collect::<Vec<_>>();
    decisions_before.sort();
    let decision_count = decisions_before.len();
    let Coordinator {
        wallet,
        view,
        crypto,
        command,
        native,
        escape,
        protection,
        protection_source,
        archive,
        dispatch,
        export,
        export_path: _,
        successful_sinks,
    } = c;
    drop((
        wallet,
        view,
        crypto,
        escape,
        protection,
        protection_source,
        dispatch,
        export,
    ));
    let (name, component) = match boundary {
        Boundary::Protected => ("T07.kill_protected_before_escape", "kill-protected"),
        Boundary::SinkReceived => ("T07.kill_after_sink_before_reply", "kill-sink"),
        _ => return Err("CRASH_PROTECTED_PHASE"),
    };
    case(name, || {
        kills::kill_at_native_boundary(boundary, &f.cases.join(component), context)?;
        let mut receiver = open_published(f, root, native.clone())?;
        before.matches(&mut receiver.wallet, command)?;
        let dispatch = Arc::new(Mutex::new(existing_sink(dispatch_path)?));
        let export = Arc::new(Mutex::new(existing_sink(export_path)?));
        let after = cases::sink_bytes(&dispatch)?;
        need(
            cases::sink_bytes(&export)? == before_export,
            "CRASH_EXPORT_UNCHANGED",
        )?;
        let mut decisions_after = native
            .lookup_escapes(command, obligation.candidate)
            .map_err(|_| "CRASH_AFTER_ESCAPE_LOOKUP")?
            .into_iter()
            .map(|d| d.bytes().to_vec())
            .collect::<Vec<_>>();
        decisions_after.sort();
        let count = decisions_after.len();
        if boundary == Boundary::Protected {
            need(
                after == before_sink && decisions_after == decisions_before,
                "CRASH_PROTECTED_ZERO_EGRESS_OR_DECISION",
            )?;
        } else {
            need(
                after.len() == before_sink.len() + exact.len()
                    && after.starts_with(before_sink.as_slice())
                    && after[before_sink.len()..] == exact[..]
                    // Exact retries reuse the authenticated durable decision;
                    // a new decision is not required for another exact write.
                    && decision_count > 0
                    && count == decision_count
                    && decisions_before == decisions_after,
                "CRASH_REAL_SINK_AND_AUTHENTIC_DURABLE_DECISION",
            )?;
            need(
                matches!(receiver.wallet.store.pndr_recovered_exposure(&command,&native),
                Ok(crate::wallet_store::pndr_send_store::ExposureObservation::AuthenticatedPossible{decisions}) if decisions==count),
                "CRASH_ORIGINAL_COMMAND_RECOVERS_POSSIBLE_EXPOSURE",
            )?;
        }
        let archive = archive.ok_or("CRASH_RETAINED_ARCHIVE")?;
        let source = protect::SocketProtectionSource::enrolled(
            provider.endpoint.clone(),
            enrollment,
            obligation.clone(),
            archive.clone(),
            provider.root.join("clock"),
            180,
        )
        .map_err(|_| "CRASH_RESTORED_REAL_SOURCE")?;
        Ok(Coordinator {
            wallet: receiver.wallet,
            view: receiver.view,
            crypto: self_checked_crypto()?,
            command,
            native: native.clone(),
            escape: Box::new(OwnedEscape(native)),
            protection: None,
            protection_source: Some(Box::new(source)),
            archive: Some(archive),
            dispatch,
            export,
            export_path: export_path.to_str().ok_or("CRASH_EXPORT_PATH")?.into(),
            successful_sinks,
        })
    })
}

fn authority(
    f: &Fixture,
    p: &ProtectedContext,
    boundary: Boundary,
) -> Check<Arc<cec_abci::pndr_publication::Authority>> {
    use cec_abci::pndr_publication::{Authority, Floor};
    let saved = read_private(&p.provider_root.join("enrollment"), 16384)?;
    need(
        saved.as_slice() == p.enrollment,
        "CRASH_ORIGINAL_ENROLLMENT_MATCH",
    )?;
    let pair = protect::enrollment_context(&saved)
        .map_err(|_| "CRASH_ORIGINAL_PAIR")?
        .0;
    let writer = read_private(&p.provider_root.join("writer-context"), 40)?;
    need(writer.len() == 40, "CRASH_ORIGINAL_WRITER")?;
    let generation = u64::from_be_bytes(
        writer[..8]
            .try_into()
            .map_err(|_| "CRASH_ORIGINAL_WRITER")?,
    );
    let session = writer[8..]
        .try_into()
        .map_err(|_| "CRASH_ORIGINAL_WRITER")?;
    let (path, hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let root = f.cases.join(match boundary {
        Boundary::Protected => "kill-verifier-protected",
        Boundary::SinkReceived => "kill-verifier-sink",
        _ => return Err("CRASH_PHASE"),
    });
    new_dir(&root)?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(&path, hash, &root, 60)
            .map_err(|_| "CRASH_VERIFIER_PIN")?,
    );
    let floor = Floor::genesis(&pair).map_err(|_| "CRASH_ORIGINAL_FLOOR")?;
    let transport = Arc::new(
        cec_abci::pndr_transport::UnixTransport::new(&p.provider_root.join("c.sock"))
            .map_err(|_| "CRASH_REAL_TRANSPORT")?,
    );
    Ok(Arc::new(
        Authority::connect(pair, generation, session, [floor; 2], transport, verifier)
            .map_err(|_| "CRASH_REAL_AUTHORITY")?,
    ))
}

pub(super) fn child() -> Check {
    use crate::runtime_actor::{
        Backend,
        pndr_send_actor::{Coordinator, PndrSendBackend},
    };
    use crate::runtime_ipc::{RuntimeRequest, TypedRuntimeCommand};
    let (boundary, path) = kills::inherited_context()?;
    let f = Fixture::load_existing_named("native-final")?;
    let data: ContextData = serde_json::from_slice(&read_private(&path, 1024 * 1024)?)
        .map_err(|_| "CRASH_CONTEXT_DECODE")?;
    need(
        data.schema == "cec-pndr-s17-crash-context-v1" && data.root == f.cases.join("alice"),
        "CRASH_CONTEXT_BINDING",
    )?;
    if boundary == Boundary::SignedPrivate {
        need(data.protected.is_none(), "CRASH_SIGNED_PHASE_CONTEXT")?;
        let (mut wallet, mut view) = pndr_import_history::reopen(
            &data.root.join("wallet"),
            &data.root.join("keyring"),
            &f.genesis,
            &data.root.join("public-pages"),
        )
        .map_err(|_| "CRASH_SIGNED_PRIVATE_REOPEN")?;
        wallet
            .store
            .audit_pndr_send()
            .map_err(|_| "CRASH_SIGNED_PRIVATE_AUDIT")?;
        let _retained = cases::NativeSnapshot::take(&mut wallet, data.command)?;
        need(
            matches!(
                wallet.pndr_inspect_inclusion(&mut view, &f.genesis.crypto(), data.command),
                Err(crate::WalletError::NotSynchronized)
            ),
            "CRASH_NO_AUTHENTIC_TERMINAL",
        )?;
        return kills::native_boundary(boundary);
    }
    let p = data.protected.ok_or("CRASH_PROTECTED_CONTEXT_REQUIRED")?;
    let scope = f
        .cases
        .parent()
        .and_then(Path::parent)
        .ok_or("CRASH_SCOPE")?;
    need(
        p.provider_root == scope.join("f")
            && p.backend == f.cases.join("sender-recovery/original-recovery-backend")
            && p.dispatch == scope.join("final-dispatch.bin")
            && p.export == scope.join("final-export.bin"),
        "CRASH_PROTECTED_PATH_BINDING",
    )?;
    let native = authority(&f, &p, boundary)?;
    let mut receiver = open_published(&f, &data.root, native.clone())?;
    let original = Original(
        p.original
            .as_slice()
            .try_into()
            .map_err(|_| "CRASH_ORIGINAL_KIT")?,
    );
    let enrolled = crate::wallet_store::pndr_recovery::joint_enrollment(&mut receiver.wallet.store)
        .map_err(|_| "CRASH_ORIGINAL_NATIVE_ENROLLMENT")?;
    need(enrolled.0 == original.0, "CRASH_ORIGINAL_NATIVE_KIT_MATCH")?;
    let (path, hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let worker = PinnedArchiveWorker::pin(&path, hash).map_err(|_| "CRASH_ARCHIVE_WORKER_PIN")?;
    let copies = protect::coordinator_request(&p.provider_root.join("c.sock"), 24, &[])
        .map_err(|_| "CRASH_NATIVE_COPIES")?;
    let mut r = PrivateCursor::new(&copies);
    let n = r.byte()? as usize;
    need(n > 0 && n <= 54, "CRASH_NATIVE_COPY_BOUND")?;
    let mut objects = Vec::new();
    for _ in 0..n {
        objects.push((r.byte()?, r.blob(65536)?.to_vec()));
    }
    r.end()?;
    let latest = objects
        .iter()
        .rposition(|(kind, _)| *kind == 0)
        .ok_or("CRASH_NATIVE_CAPSULE")?;
    let stream = objects
        .iter()
        .skip(latest + 1)
        .take_while(|(kind, _)| *kind == 1)
        .map(|(_, b)| b.clone())
        .collect::<Vec<_>>();
    let archive = worker
        .audit_existing_sender_archive(
            &mut receiver.wallet.store,
            &original,
            &p.backend,
            data.command,
            &objects[latest].1,
            &stream,
            &f.cases,
        )
        .map_err(|_| "CRASH_ACTUAL_ARCHIVE_REVERIFY")?;
    let mut nodes = Vec::new();
    for node in p.nodes {
        nodes.push(Dependency {
            scope: match node.scope {
                0 => OwnerScope::Recipient,
                1 => OwnerScope::Sender,
                _ => return Err("CRASH_SCOPE_ENCODING"),
            },
            role: match node.role {
                0 => Role::Note,
                1 => Role::FinalReference,
                2 => Role::RecoveryKey,
                3 => Role::FinancialArchive,
                4 => Role::OwnerCapsule,
                5 => Role::OwnerControl,
                _ => return Err("CRASH_ROLE_ENCODING"),
            },
            digest: node.digest,
            length: node.length,
            generation: node.generation,
            ancestors: node.ancestors,
        });
    }
    let obligation = Obligation {
        command: data.command,
        candidate: p.candidate,
        local_state: p.local_state,
        nodes,
    };
    obligation
        .identity()
        .map_err(|_| "CRASH_COMPLETE_OBLIGATION")?;
    need(
        archive.command() == data.command
            && archive.candidate() == obligation.candidate
            && archive.local_state() == obligation.local_state,
        "CRASH_ARCHIVE_EXACT_COMMAND_JOIN",
    )?;
    let source = protect::SocketProtectionSource::enrolled(
        p.provider_root.join("c.sock"),
        &p.enrollment,
        obligation,
        archive.clone(),
        p.provider_root.join("clock"),
        180,
    )
    .map_err(|_| "CRASH_REAL_PROTECTION_SOURCE")?;
    let local = receiver
        .wallet
        .pndr_local_command_id(data.command)
        .map_err(|_| "CRASH_LOCAL_COMMAND")?;
    let coordinator = Arc::new(Mutex::new(Coordinator {
        wallet: receiver.wallet,
        view: receiver.view,
        crypto: self_checked_crypto()?,
        command: data.command,
        native: native.clone(),
        escape: Box::new(OwnedEscape(native)),
        protection: None,
        protection_source: Some(Box::new(source)),
        archive: Some(archive),
        dispatch: Arc::new(Mutex::new(existing_sink(&p.dispatch)?)),
        export: Arc::new(Mutex::new(existing_sink(&p.export)?)),
        export_path: p.export.to_str().ok_or("CRASH_EXPORT_PATH")?.into(),
        successful_sinks: 0,
    }));
    let mut backend = PndrSendBackend::new(coordinator);
    // Exact same common backend dispatch method as RuntimeActor::execute. No
    // network/proof worker or caller-supplied release authority is substituted.
    let _response = backend
        .execute(RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Release { command_id: local },
        })
        .map_err(|_| "CRASH_ACTUAL_RELEASE")?;
    Err("CRASH_EXPECTED_BOUNDARY_NOT_REACHED")
}

/// Final-only bridge to the existing OFFLINE evaluator/native signer roles.
/// The manifest is readiness data only. Production replay and opaque inclusion,
/// rather than its contents or a supervisor exit, grant all monetary authority.
pub(super) fn terminal_reconciliation(
    f: &Fixture,
    mut c: crate::runtime_actor::pndr_send_actor::Coordinator,
    provider: &ProviderProcess,
    sender: &RecoveryEnrollment,
    recipient: &RecoveryEnrollment,
    worker: &PinnedArchiveWorker,
) -> Check {
    use cec_core::certificate::{Receipt, ReceiptProfile};
    use cec_crypto::{pndr_private, pndr_public as public};
    use std::time::{Duration, Instant};

    need(c.view.height() == 3, "TERMINAL_ORIGINAL_HISTORY_REQUIRED")?;
    let before = cases::NativeSnapshot::take(&mut c.wallet, c.command)?;
    let outbox = c
        .wallet
        .store
        .pndr_outbox(&c.command)
        .map_err(|_| "TERMINAL_OUTBOX")?
        .ok_or("TERMINAL_OUTBOX")?;
    let frames = c
        .wallet
        .store
        .pndr_frames(&c.command)
        .map_err(|_| "TERMINAL_FRAMES")?
        .ok_or("TERMINAL_FRAMES")?;
    need(
        frames.len() == 2 && outbox.packages.len() == 2,
        "TERMINAL_TWO_OUTPUTS",
    )?;
    let dispatched = cases::sink_bytes(&c.dispatch)?;
    need(
        !dispatched.is_empty()
            && dispatched.len() % public::T_LEN == 0
            && dispatched
                .chunks_exact(public::T_LEN)
                .all(|chunk| chunk == outbox.bytes.as_slice()),
        "TERMINAL_ACTUAL_EXACT_RELEASE_REQUIRED",
    )?;
    // These outputs belong to this fresh history, not a prior terminal run.
    for name in [
        "terminal-schedule.jsonl",
        "released-receipt.bin",
        "terminal-context.json",
        "terminal-blocks",
        "terminal-manifest.json",
    ] {
        match fs::symlink_metadata(f.source.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("TERMINAL_FRESH_SUFFIX_REQUIRED"),
        }
    }
    let mut prefix = Vec::new();
    for height in 1..=3 {
        for stem in ["block", "commit"] {
            let name = format!("{stem}-{height}.json");
            let bytes = read_private(&f.source.join("blocks").join(&name), 32 * 1024 * 1024)?;
            prefix.push((name, <crate::Id>::from(Sha256::digest(bytes.as_slice()))));
        }
    }
    let engine_before: crate::Id = Sha256::digest(
        read_private(&f.source.join("engine-genesis.json"), 32 * 1024 * 1024)?.as_slice(),
    )
    .into();
    // The parent observes this exclusive private artifact, then invokes ONLY
    // the pinned --finalize and native terminal-history roles under the existing
    // owned supervisor. It contains one chunk actually received by the sink.
    write_private_new(
        &f.source.join("terminal-candidate.bin"),
        &dispatched[..public::T_LEN],
    )?;
    let manifest = f.source.join("terminal-manifest.json");
    let deadline = Instant::now() + Duration::from_secs(420);
    loop {
        match fs::symlink_metadata(&manifest) {
            Ok(_) => {
                let bytes = read_private(&manifest, 1024 * 1024)?;
                // llwrWrite creates exclusively before writing. Wait for its
                // complete JSON rather than racing a partially written file.
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    need(
                        value["schema"].as_str()
                            == Some("cec-pndr-s17-terminal-signed-history-fixture-v1"),
                        "TERMINAL_MANIFEST_SCHEMA",
                    )?;
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("TERMINAL_MANIFEST_READINESS"),
        }
        need(Instant::now() < deadline, "TERMINAL_BRIDGE_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(50));
    }
    need(
        <crate::Id>::from(Sha256::digest(
            read_private(&f.source.join("engine-genesis.json"), 32 * 1024 * 1024)?.as_slice(),
        )) == engine_before,
        "TERMINAL_ORIGINAL_GENESIS_UNCHANGED",
    )?;
    for (name, expected) in prefix {
        let original = read_private(&f.source.join("blocks").join(&name), 32 * 1024 * 1024)?;
        let terminal = read_private(
            &f.source.join("terminal-blocks").join(&name),
            32 * 1024 * 1024,
        )?;
        need(
            <crate::Id>::from(Sha256::digest(original.as_slice())) == expected
                && original.as_slice() == terminal.as_slice(),
            "TERMINAL_ORIGINAL_SIGNED_PREFIX_UNCHANGED",
        )?;
    }
    before.matches(&mut c.wallet, c.command)?;
    let receipt_bytes = read_private(&f.source.join("released-receipt.bin"), 32768)?;
    let receipt = Receipt::decode_selected(
        &receipt_bytes,
        &c.view.context(),
        c.view.network_descriptor().roster(),
        public::T_LEN,
        ReceiptProfile::PndrPublic,
    )
    .map_err(|_| "TERMINAL_REAL_RECEIPT_CERTIFICATES")?;
    need(
        receipt.payment == outbox.bytes.as_slice(),
        "TERMINAL_EXACT_RELEASED_RECEIPT",
    )?;
    need(
        matches!(
            c.wallet
                .pndr_inspect_inclusion(&mut c.view, &c.crypto, c.command),
            Err(crate::WalletError::NotSynchronized)
        ),
        "TERMINAL_RECEIPT_IS_NOT_CHECKPOINT",
    )?;
    before.matches(&mut c.wallet, c.command)?;

    write_private_new(
        &f.cases.join("authenticated-terminal-receipt"),
        &receipt_bytes,
    )?;
    // Bob opens his ORIGINAL enrollment and original-provider discoveries only.
    // The sender does not receive this key or authenticate Bob's import for him.
    let discovered =
        provider.discover_original(true, &f.cases.join("terminal-recipient-original-discovery"))?;
    let expected_key = recipient.protected_key.ciphertext();
    for objects in &discovered {
        need(
            objects.len() == 3
                && [
                    expected_key,
                    frames[0].note.as_slice(),
                    frames[0].reference.as_slice(),
                ]
                .iter()
                .all(|expected| {
                    objects
                        .iter()
                        .filter(|(_, value)| value.as_slice() == *expected)
                        .count()
                        == 1
                }),
            "TERMINAL_RECIPIENT_TWO_ORIGINAL_COMPLETE_COPIES",
        )?;
    }
    let key_cipher = discovered[0]
        .iter()
        .find(|(_, value)| value.as_slice() == expected_key)
        .ok_or("TERMINAL_ORIGINAL_RECOVERY_KEY")?;
    let recovered = worker
        .recover_delivery_key(
            &recipient.original,
            &recipient.backend,
            &key_cipher.1,
            &f.cases,
        )
        .map_err(|_| "TERMINAL_ORIGINAL_DELIVERY_KEY_OPEN")?;
    need(
        recovered.delivery_public() == recipient.protected_key.delivery_public(),
        "TERMINAL_ORIGINAL_DELIVERY_PUBLIC_BINDING",
    )?;
    let root = f.cases.join("bob");
    let (wallet, view) = pndr_import_history::reopen(
        &root.join("wallet"),
        &root.join("keyring"),
        &f.genesis,
        &root.join("public-pages"),
    )
    .map_err(|_| "TERMINAL_ORIGINAL_RECIPIENT_REOPEN")?;
    let mut bob = Receiver { wallet, view, root };
    need(
        bob.view.height() == 3 && note_count(&mut bob)? == 0,
        "TERMINAL_RECIPIENT_PRECHECKPOINT_EMPTY",
    )?;
    let note_grant = recovered.grant(Purpose::Note);
    let reference_grant = recovered.grant(Purpose::LaterReference);
    for grant in [&note_grant, &reference_grant] {
        bob.wallet
            .pndr_enroll_delivery(&mut bob.view, grant)
            .map_err(|_| "TERMINAL_ORIGINAL_DELIVERY_ENROLLMENT")?;
    }
    let opened = crate::pndr_envelope::open(
        &f.worker,
        &note_grant,
        &frames[0].note,
        Duration::from_secs(30),
    )
    .map_err(|_| "TERMINAL_RECIPIENT_NOTE_OPEN")?;
    let package = opened.package().map_err(|_| "TERMINAL_RECIPIENT_PACKAGE")?;
    let candidate = public::parse(&outbox.bytes).map_err(|_| "TERMINAL_CANDIDATE_PARSE")?;
    let recipient_slot = package.slot;
    let slot = usize::from(recipient_slot);
    need(
        package.role == 1
            && slot < 2
            && package.eid == outbox.eid
            && opened.plaintext() == outbox.packages[0].as_slice(),
        "TERMINAL_RECIPIENT_EXACT_OUTPUT",
    )?;
    let seed = bob
        .wallet
        .store
        .seed_copy()
        .map_err(|_| "TERMINAL_RECIPIENT_RETAINED_SEED")?;
    let sk = cec_crypto::SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO)
        .map_err(|_| "TERMINAL_RECIPIENT_RETAINED_KEY")?;
    let fvk = crate::retained_viewing_key(&sk);
    drop(seed);
    let address = fvk.address_at(0u32, Scope::External);
    let action = &candidate.effects.actions[slot];
    let opening_action = pndr_private::public::Action {
        cv: action.cv,
        nf: action.nf,
        rk: action.rk,
        cmx: action.cmx,
    };
    let reconstructed = pndr_private::reconstruct(
        &package.opening,
        &opening_action,
        &pndr_private::OwnerExpectation {
            address,
            scope: Scope::External,
        },
        &fvk,
    )
    .map_err(|_| "TERMINAL_RECIPIENT_NATIVE_OWNERSHIP")?;
    let nf = reconstructed.future_nullifier();
    let delivery = bob
        .wallet
        .pndr_intake(
            &mut bob.view,
            b"s17-actual-released-candidate",
            &frames[0].note,
            Some(&frames[0].reference),
            &f.worker,
        )
        .map_err(|_| "TERMINAL_RECIPIENT_INTAKE")?;
    need(
        publish(f, &mut bob, delivery)? == ImportDisposition::Pending
            && note_count(&mut bob)? == 0
            && matches!(
                bob.wallet.pndr_eligible(&mut bob.view, nf),
                Err(crate::WalletError::Note)
            ),
        "TERMINAL_RECEIPT_ONLY_NOTE_NOT_SPENDABLE",
    )?;

    let engine = f.source.join("engine-genesis.json");
    let blocks = f.source.join("terminal-blocks");
    let pages = f.cases.join("normal-archive-restore/public-pages");
    if inclusion_fixture::is_crash(f)? {
        c = inclusion_fixture::crash(f, c, &pages)?;
    } else {
        let fault = inclusion_fixture::arm(f, &mut c.wallet, c.command)?;
        let advanced = pndr_import_history::advance(
            &mut c.wallet,
            &f.genesis,
            &HistoryPaths {
                helper: &f.helper,
                engine_genesis: &engine,
                blocks: &blocks,
                pages: &pages,
            },
            6,
        );
        if let Some(fault) = fault {
            c = inclusion_fixture::observe(f, fault, c, advanced, &pages)?;
        } else {
            c.view = advanced.map_err(|error| match error {
                crate::WalletError::History => "TERMINAL_SENDER_HISTORY_VERIFICATION",
                crate::WalletError::JournalRollback => "TERMINAL_SENDER_HISTORY_JOURNAL",
                crate::WalletError::RecoveryGuarded => "TERMINAL_SENDER_HISTORY_GUARDED",
                crate::WalletError::PersistenceUncertain => "TERMINAL_SENDER_HISTORY_PERSISTENCE",
                crate::WalletError::Limit => "TERMINAL_SENDER_HISTORY_CAPACITY",
                crate::WalletError::Io => "TERMINAL_SENDER_HISTORY_IO",
                crate::WalletError::Permissions => "TERMINAL_SENDER_HISTORY_PERMISSIONS",
                crate::WalletError::Artifact => "TERMINAL_SENDER_HISTORY_ARTIFACT",
                _ => "TERMINAL_GENUINE_SENDER_HISTORY",
            })?;
        }
    }
    need(
        c.view
            .applied(&outbox.tx)
            .map_err(|_| "TERMINAL_APPLIED_LOOKUP")?
            .is_some_and(|(height, _)| height == 4),
        "TERMINAL_ACTUAL_C_HEIGHT",
    )?;
    let sender_key = worker
        .recover_delivery_key(
            &sender.original,
            &sender.backend,
            sender.protected_key.ciphertext(),
            &f.cases,
        )
        .map_err(|_| "CLOSURE_SENDER_KEY_RECOVERY")?;
    need(
        sender_key.delivery_public() == sender.protected_key.delivery_public(),
        "CLOSURE_SENDER_KEY_BINDING",
    )?;
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        c.wallet
            .pndr_enroll_delivery(&mut c.view, &sender_key.grant(purpose))
            .map_err(|_| "CLOSURE_SENDER_DELIVERY_ENROLLMENT")?;
    }
    let active_before = c
        .wallet
        .store
        .metadata()
        .map_err(|_| "CLOSURE_METADATA")?
        .active_ordinary;
    let predecessor = c
        .wallet
        .store
        .pndr_progress()
        .map_err(|_| "CLOSURE_PROGRESS")?
        .delivered;
    let included = c
        .wallet
        .pndr_inspect_inclusion(&mut c.view, &c.crypto, c.command)
        .map_err(|_| "CLOSURE_INCLUSION")?;
    let (sequence, change_nf) = c
        .wallet
        .pndr_complete_sender_change_atomic(
            &mut c.view,
            included,
            c.command,
            b"s23-recovery-closure-change",
            predecessor,
            &f.worker,
            &c.crypto,
        )
        .map_err(|error| match error {
            crate::WalletError::Note => "CLOSURE_ATOMIC_NOTE",
            crate::WalletError::Artifact => "CLOSURE_ATOMIC_ARTIFACT",
            crate::WalletError::History => "CLOSURE_ATOMIC_HISTORY",
            crate::WalletError::Limit => "CLOSURE_ATOMIC_LIMIT",
            crate::WalletError::PersistenceUncertain => "CLOSURE_ATOMIC_PERSISTENCE",
            _ => "CLOSURE_ATOMIC_CHANGE",
        })?;
    let intent = c
        .wallet
        .store
        .intent_data(&c.command)
        .map_err(|_| "CLOSURE_INTENT")?;
    let note = c
        .wallet
        .store
        .note_data(&change_nf)
        .map_err(|_| "CLOSURE_CHANGE")?
        .ok_or("CLOSURE_CHANGE")?;
    need(
        note.internal
            && note.origin == outbox.tx
            && note.value == intent.change
            && c.wallet.pndr_eligible(&mut c.view, change_nf).is_ok()
            && c.wallet
                .store
                .metadata()
                .map_err(|_| "CLOSURE_METADATA")?
                .active_ordinary
                .checked_add(1)
                == Some(active_before)
            && c.wallet
                .store
                .state_data(&outbox.tx)
                .map_err(|_| "CLOSURE_STATE")?
                .is_some_and(|s| s.state == crate::wallet_store::CurrentState::Checkpointed)
            && c.wallet
                .store
                .pndr_delivery_state(sequence)
                .map_err(|_| "CLOSURE_DELIVERY")?
                .disposition
                == ImportDisposition::Imported,
        "CLOSURE_EXACT_CHANGE_AND_RETIREMENT",
    )?;
    for nf in &intent.inputs {
        need(
            c.wallet
                .store
                .lock_data(nf)
                .map_err(|_| "CLOSURE_LOCK")?
                .is_none(),
            "CLOSURE_RETIRED_LOCK",
        )?;
    }
    println!(
        "S23_TERMINAL receipt_saved=true atomic_change=true exact_change=true spendable=true pending_retired=true"
    );
    c.wallet
        .refresh_view(&mut c.view)
        .map_err(|_| "TERMINAL_SENDER_VIEW_REFRESH")?;
    let count = c
        .wallet
        .store
        .metadata()
        .map_err(|_| "TERMINAL_METADATA")?
        .active_ordinary;
    let generation = c.wallet.store.generation();
    let again = c
        .wallet
        .pndr_inspect_inclusion(&mut c.view, &c.crypto, c.command)
        .map_err(|_| "TERMINAL_DUPLICATE_CHECKED_INCLUSION")?;
    need(
        !c.wallet
            .apply_inclusion(again)
            .map_err(|_| "TERMINAL_DUPLICATE_RETIREMENT")?
            && c.wallet
                .store
                .metadata()
                .map_err(|_| "TERMINAL_METADATA")?
                .active_ordinary
                == count
            && c.wallet.store.generation() == generation,
        "TERMINAL_RETIREMENT_IDEMPOTENT",
    )?;
    let dispatched_before = cases::sink_bytes(&c.dispatch)?;
    let exported_before = cases::sink_bytes(&c.export)?;
    let protection = c
        .protection
        .as_ref()
        .ok_or("TERMINAL_RETAINED_CHECKED_PROTECTION")?;
    let archive = c
        .archive
        .as_ref()
        .ok_or("TERMINAL_RETAINED_CHECKED_ARCHIVE")?;
    let retry = {
        let mut sink = c.dispatch.lock().map_err(|_| "TERMINAL_SINK_LOCK")?;
        c.wallet.pndr_release_to(
            &mut c.view,
            &c.crypto,
            c.command,
            protection,
            archive,
            &c.native,
            &mut *c.escape,
            &mut *sink,
        )
    };
    need(
        matches!(retry, Err(crate::WalletError::TerminalOperation))
            && c.wallet.store.generation() == generation
            && cases::sink_bytes(&c.dispatch)? == dispatched_before
            && cases::sink_bytes(&c.export)? == exported_before,
        "TERMINAL_CHECKPOINTED_RETRY_IS_NOT_NEW_PAYMENT",
    )?;

    let identity = c
        .wallet
        .store
        .joint_head()
        .map_err(|_| "CLOSURE_HEAD")?
        .wallet_identity()
        .map_err(|_| "CLOSURE_IDENTITY")?;
    let completed_before = inclusion_fixture::completed_state(&mut c)?;
    let provider_before = inclusion_fixture::provider_snapshot(f, "completed-before")?;
    for _ in 0..2 {
        c = inclusion_fixture::reopen(f, c, &pages, identity)?;
        let saved = read_private(&f.cases.join("authenticated-terminal-receipt"), 32768)?;
        let verified = Receipt::decode_selected(
            &saved,
            &c.view.context(),
            c.view.network_descriptor().roster(),
            public::T_LEN,
            ReceiptProfile::PndrPublic,
        )
        .map_err(|_| "CLOSURE_SAVED_RECEIPT")?;
        need(
            verified.payment == outbox.bytes.as_slice(),
            "CLOSURE_SAVED_RECEIPT",
        )?;
        let included = c
            .wallet
            .pndr_inspect_inclusion(&mut c.view, &c.crypto, c.command)
            .map_err(|_| "CLOSURE_REENTRY_INCLUSION")?;
        let again = c
            .wallet
            .pndr_complete_sender_change_atomic(
                &mut c.view,
                included,
                c.command,
                b"s23-recovery-closure-change",
                predecessor,
                &f.worker,
                &c.crypto,
            )
            .map_err(|_| "CLOSURE_REENTRY_CHANGE")?;
        need(
            again == (sequence, change_nf)
                && inclusion_fixture::completed_state(&mut c)? == completed_before,
            "CLOSURE_REENTRY_FINANCIAL_UNCHANGED",
        )?;
    }
    need(
        inclusion_fixture::provider_snapshot(f, "completed-after")? == provider_before,
        "CLOSURE_REENTRY_PROVIDER_UNCHANGED",
    )?;
    println!(
        "S23_REENTRY reopened=2 financial_unchanged=true signing_unchanged=true outbox_unchanged=true generation_unchanged=true provider_database_unchanged=true"
    );

    let pages = bob.root.join("public-pages");
    bob.view = pndr_import_history::advance(
        &mut bob.wallet,
        &f.genesis,
        &HistoryPaths {
            helper: &f.helper,
            engine_genesis: &engine,
            blocks: &blocks,
            pages: &pages,
        },
        6,
    )
    .map_err(|_| "TERMINAL_GENUINE_RECIPIENT_HISTORY")?;
    need(
        publish(f, &mut bob, delivery)? == ImportDisposition::Imported,
        "TERMINAL_S16_ACTUAL_RELEASED_NOTE_IMPORTED",
    )?;
    let state = bob
        .wallet
        .store
        .pndr_delivery_state(delivery)
        .map_err(|_| "TERMINAL_RECIPIENT_STATE")?;
    let association = bob
        .wallet
        .store
        .pndr_association(&nf)
        .map_err(|_| "TERMINAL_RECIPIENT_ASSOCIATION")?
        .ok_or("TERMINAL_RECIPIENT_ASSOCIATION")?;
    let note = bob
        .wallet
        .store
        .note_data(&nf)
        .map_err(|_| "TERMINAL_RECIPIENT_NOTE")?
        .ok_or("TERMINAL_RECIPIENT_NOTE")?;
    need(
        note_count(&mut bob)? == 1
            && state.nullifier == Some(nf)
            && association.tid == outbox.tx
            && association.action == recipient_slot
            && association.accepted_height == 4
            && note.origin == outbox.tx
            && note.value == 500
            && bob.wallet.pndr_eligible(&mut bob.view, nf).is_ok(),
        "TERMINAL_S16_EXACT_NOTE_NATIVE_ELIGIBILITY",
    )?;
    let financial_before = encode_private(
        &bob.wallet
            .store
            .inspection_notes_and_locks()
            .map_err(|_| "TERMINAL_RECIPIENT_FINANCIAL_INSPECTION")?,
    )?;
    let duplicate = bob
        .wallet
        .pndr_intake(
            &mut bob.view,
            b"s17-released-candidate-redelivery",
            &frames[0].note,
            Some(&frames[0].reference),
            &f.worker,
        )
        .map_err(|_| "TERMINAL_RECIPIENT_REDELIVERY")?;
    need(
        publish(f, &mut bob, duplicate)? == ImportDisposition::Imported
            && bob
                .wallet
                .store
                .pndr_delivery_state(duplicate)
                .map_err(|_| "TERMINAL_DUPLICATE_STATE")?
                .nullifier
                == Some(nf)
            && bob
                .wallet
                .store
                .pndr_association(&nf)
                .map_err(|_| "TERMINAL_DUPLICATE_ASSOCIATION")?
                .as_ref()
                == Some(&association)
            && note_count(&mut bob)? == 1
            && encode_private(
                &bob.wallet
                    .store
                    .inspection_notes_and_locks()
                    .map_err(|_| "TERMINAL_RECIPIENT_FINANCIAL_INSPECTION")?,
            )? == financial_before
            && bob.wallet.pndr_eligible(&mut bob.view, nf).is_ok(),
        "TERMINAL_REDELIVERY_EXACTLY_ONE_NATIVE_CREDIT",
    )?;
    println!("S23_RECIPIENT exact_credit=true spendable=true redelivery_unchanged=true");
    Ok(())
}
