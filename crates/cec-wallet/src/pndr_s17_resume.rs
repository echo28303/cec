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
    let decision_count = c
        .native
        .lookup_escapes(c.command, obligation.candidate)
        .map_err(|_| "CRASH_BEFORE_ESCAPE_LOOKUP")?
        .len();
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
        let count = native
            .lookup_escapes(command, obligation.candidate)
            .map_err(|_| "CRASH_AFTER_ESCAPE_LOOKUP")?
            .len();
        if boundary == Boundary::Protected {
            need(
                after == before_sink && count == decision_count,
                "CRASH_PROTECTED_ZERO_EGRESS_OR_DECISION",
            )?;
        } else {
            need(
                after.len() == before_sink.len() + exact.len()
                    && after.starts_with(before_sink.as_slice())
                    && after[before_sink.len()..] == exact[..]
                    && count == decision_count + 1,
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
