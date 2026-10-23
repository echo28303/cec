//! Focused prospective private-publication interruptions on disposable offline
//! history. No new payment/proof, validator, original wallet or financial API.
use super::*;
use cec_abci::pndr_publication::{self as publication, Authority, Floor, Publication, Transport};
use cec_abci::pndr_transport::UnixTransport;
use cec_core::pndr_publication::{Capacity, NativeBinding};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const SCOPE: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23";

fn fixture(existing: bool) -> Check<Fixture> {
    let f = Fixture::load_mode_in_scope("private-resume", existing, Path::new(SCOPE))?;
    need(
        f.source
            .starts_with(Path::new(SCOPE).join("attempt-01/pre-native-repair-01")),
        "READINESS_OFFLINE_HISTORY_ONLY",
    )?;
    Ok(f)
}

struct LostReply {
    inner: UnixTransport,
    lose: bool,
}
impl Transport for LostReply {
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
    ) -> [publication::Result<publication::Observation>; 2] {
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
        let result = self.inner.publish(candidate, descriptor, archive)?;
        if self.lose {
            Err(publication::Error::UnknownDecision)
        } else {
            Ok(result)
        }
    }
}

pub(super) fn reconnect(f: &Fixture, provider: &Path, lose: bool) -> Check<Arc<Authority>> {
    let enrollment = read_private(&provider.join("enrollment"), 16384)?;
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment)
        .map_err(|_| "READINESS_ENROLLMENT")?;
    let writer = read_private(&provider.join("writer-context"), 40)?;
    need(writer.len() == 40, "READINESS_WRITER")?;
    let (path, digest) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(
            &path,
            digest,
            &f.cases.join("native-archive-verifier"),
            60,
        )
        .map_err(|_| "READINESS_VERIFIER")?,
    );
    let floor = Floor::genesis(&pair).map_err(|_| "READINESS_FLOOR")?;
    let transport = Arc::new(LostReply {
        inner: UnixTransport::new_for_capacity(&provider.join("c.sock"), Capacity::S18LabV1)
            .map_err(|_| "READINESS_TRANSPORT")?,
        lose,
    });
    Ok(Arc::new(
        Authority::connect(
            pair,
            u64::from_be_bytes(writer[..8].try_into().map_err(|_| "READINESS_WRITER")?),
            writer[8..].try_into().map_err(|_| "READINESS_WRITER")?,
            [floor; 2],
            transport,
            verifier,
        )
        .map_err(|_| "READINESS_AUTHORITY")?,
    ))
}

fn child(f: &Fixture, provider: &Path, phase: &str) -> Check {
    let authority = reconnect(f, provider, phase == "lost-reply")?;
    let mut alice = f.open_with_authority(f.cases.join("alice"), authority.clone())?;
    match phase {
        "upload" => {
            // Actual private policy admission is the ordinary transaction path.
            // Parent kills this process while the provider upload barrier waits.
            let pin = read_private(&f.cases.join("renewed-pin"), 65536)?;
            alice
                .wallet
                .store
                .private_transport_pin(Some(&pin))
                .map_err(|_| "READINESS_UPLOAD_INTERRUPTED")?;
            Err("READINESS_EXPECTED_INTERRUPTION")
        }
        "lost-reply" => {
            let result = alice
                .wallet
                .pndr_enroll_delivery(&mut alice.view, &f.grant(2, 1, Purpose::Note)?);
            need(result.is_err(), "READINESS_REPLY_LOSS_REQUIRED")?;
            // A genuine signed COMMIT has been returned to the transport, but
            // not the native caller. Kill after this injected reply loss.
            write_private_new(&f.cases.join("commit-reply-lost"), b"RETURN_DROPPED\n")?;
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            Err("READINESS_KILL_RETURNED")
        }
        "recover-upload" | "recover-commit" => {
            let selected = alice.view.selection_hash();
            let generation = alice.wallet.store.generation();
            let public = alice
                .wallet
                .store
                .joint_head()
                .map_err(|_| "READINESS_HEAD")?
                .public_record_hash()
                .map_err(|_| "READINESS_HEAD")?;
            need(
                public.as_slice() == read_private(&f.cases.join("initial-public"), 32)?.as_slice(),
                "READINESS_UNCHANGED_PUBLIC",
            )?;
            if phase == "recover-upload" {
                let pin = read_private(&f.cases.join("renewed-pin"), 65536)?;
                alice
                    .wallet
                    .store
                    .private_transport_pin(Some(&pin))
                    .map_err(|_| "READINESS_PIN_REENTRY")?;
            } else {
                alice
                    .wallet
                    .pndr_enroll_delivery(&mut alice.view, &f.grant(2, 1, Purpose::Note)?)
                    .map_err(|_| "READINESS_GRANT_REENTRY")?;
            }
            need(
                alice.wallet.store.generation() == generation
                    && alice.view.selection_hash() == selected,
                "READINESS_COMPLETED_REENTRY_NO_EFFECT",
            )?;
            authority
                .verify_existing(selected)
                .map_err(|_| "READINESS_CURRENT")?;
            drop(alice);
            let reopened =
                f.open_with_authority(f.cases.join("alice"), reconnect(f, provider, false)?)?;
            need(
                reopened.wallet.store.generation() == generation
                    && reopened.view.selection_hash() == selected,
                "READINESS_COMPLETED_REOPEN",
            )?;
            let mut result = Vec::new();
            result.extend(generation.to_be_bytes());
            result.extend(selected);
            write_private_new(&f.cases.join(format!("{phase}-result")), &result)?;
            Ok(())
        }
        _ => Err("READINESS_PHASE"),
    }
}

fn launch_child(f: &Fixture, provider: &Path, phase: &str) -> Check<pre_native::OwnedFixtureChild> {
    use std::{
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };
    let capture = f.cases.join(
        if let Ok(run) = std::env::var("CEC_PNDR_READINESS_RETAINED") {
            need(
                !run.is_empty() && run.len() <= 2 && run.bytes().all(|b| b.is_ascii_digit()),
                "READINESS_CAPTURE_INDEX",
            )?;
            format!("retained-{run}-{phase}")
        } else {
            phase.to_owned()
        },
    );
    new_dir(&capture)?;
    let mut command = Command::new(std::env::current_exe().map_err(|_| "READINESS_EXE")?);
    command
        .args([
            "pndr_s17_fixture::readiness::private_publication_resume",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_PNDR_READINESS_PHASE", phase)
        .env("CEC_PNDR_READINESS_PROVIDER", provider)
        .stdin(Stdio::null())
        .stdout(private_sink(&capture.join("stdout"))?)
        .stderr(private_sink(&capture.join("stderr"))?);
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(pre_native::OwnedFixtureChild {
        child: command.spawn().map_err(|_| "READINESS_SPAWN")?,
        capture: Some(capture),
    })
}

fn wait_child(child: &mut pre_native::OwnedFixtureChild, killed: bool) -> Check {
    use std::os::unix::process::ExitStatusExt;
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        if let Some(status) = child.child.try_wait().map_err(|_| "READINESS_WAIT")? {
            return need(
                if killed {
                    status.signal() == Some(libc::SIGKILL)
                } else {
                    status.success()
                },
                "READINESS_CHILD_RESULT",
            );
        }
        need(Instant::now() < deadline, "READINESS_CHILD_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub(super) fn exact_operation(root: &Path) -> Check<std::collections::BTreeMap<String, [u8; 32]>> {
    use sha2::{Digest, Sha256};
    let mut snapshot = std::collections::BTreeMap::new();
    for entry in fs::read_dir(root).map_err(|_| "READINESS_EXACT_DIRECTORY")? {
        let entry = entry.map_err(|_| "READINESS_EXACT_DIRECTORY")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "READINESS_EXACT_NAME")?;
        if matches!(
            name.as_str(),
            "native-binding"
                | "descriptor"
                | "archive"
                | "capsule"
                | "stream"
                | "control"
                | "intent"
                | "statement"
                | "publication-request"
                | "parent-committed"
                | "committed"
        ) || [
            "writer-",
            "request-",
            "admission-",
            "set-time-",
            "archive-slot-",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
        {
            let bytes = read_private(&entry.path(), 4 * 1024 * 1024)?;
            snapshot.insert(name, Sha256::digest(&bytes).into());
        }
    }
    for name in [
        "native-binding",
        "descriptor",
        "archive",
        "capsule",
        "stream",
        "control",
        "intent",
        "statement",
        "publication-request",
        "writer-0",
        "writer-1",
    ] {
        need(snapshot.contains_key(name), "READINESS_EXACT_REQUIRED")?;
    }
    Ok(snapshot)
}

pub(super) fn unchanged_operation(
    root: &Path,
    before: &std::collections::BTreeMap<String, [u8; 32]>,
) -> Check {
    let after = exact_operation(root)?;
    need(
        before
            .iter()
            .all(|(name, digest)| after.get(name) == Some(digest)),
        "READINESS_EXACT_REUSE",
    )
}

fn run() -> Check {
    let phase = std::env::var("CEC_PNDR_READINESS_PHASE").ok();
    let retained = std::env::var_os("CEC_PNDR_READINESS_RETAINED").is_some();
    let f = fixture(phase.is_some() || retained)?;
    if let Some(phase) = phase {
        let provider = PathBuf::from(
            std::env::var_os("CEC_PNDR_READINESS_PROVIDER").ok_or("READINESS_PROVIDER")?,
        );
        return child(&f, &provider, &phase);
    }
    if std::env::var_os("CEC_PNDR_READINESS_COMMIT_TAIL").is_some() {
        let provider_root = PathBuf::from(
            std::env::var_os("CEC_PNDR_READINESS_PROVIDER_ROOT")
                .ok_or("READINESS_PROVIDER_ROOT")?,
        );
        let original = read_private(&provider_root.join("alice-original"), 160)?;
        let backend = provider_root
            .with_extension("enrollment")
            .join("sender-recovery/original-recovery-backend");
        let upload = read_private(&f.cases.join("recover-upload-result"), 40)?;
        need(upload.len() == 40, "READINESS_UPLOAD_RESULT")?;
        let baseline = u64::from_be_bytes(
            upload[..8]
                .try_into()
                .map_err(|_| "READINESS_UPLOAD_RESULT")?,
        )
        .checked_sub(1)
        .ok_or("READINESS_UPLOAD_RESULT")?;
        finish_committed(
            &f,
            &provider_root,
            baseline,
            original
                .as_slice()
                .try_into()
                .map_err(|_| "READINESS_ORIGINAL")?,
            &backend,
        )?;
        println!(
            "S23_READINESS_COMMIT_TAIL PASS fresh_process_reopen=true exact_operation_reuse=true unchanged_public=true completed_reentry_no_effect=true cold_original_renewal=true new_publications=0"
        );
        return Ok(());
    }
    if retained {
        use cec_abci::joint_head::{Context as JointContext, OpenedJointHead};
        let provider_root = PathBuf::from(
            std::env::var_os("CEC_PNDR_READINESS_PROVIDER_ROOT")
                .ok_or("READINESS_PROVIDER_ROOT")?,
        );
        let wallet_root = f.cases.join("alice");
        let id = read_private(&wallet_root.join("keyring/llwr-wallet-id"), 32)?;
        let c = f.genesis.ledger().context();
        let head = OpenedJointHead::open_guarded(
            &wallet_root.join("keyring"),
            &wallet_root.join("wallet/indexed-objects-v2/objects"),
            JointContext {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: f.genesis.ledger().genesis_hash(),
            },
            id.as_slice().try_into().map_err(|_| "READINESS_ID")?,
        )
        .map_err(|_| "READINESS_RETAINED_HEAD")?;
        let initial_generation = head
            .generation()
            .map_err(|_| "READINESS_RETAINED_GENERATION")?;
        let pending = NativeBinding::parse(&read_private(
            &provider_root.join("send/native-2/native-binding"),
            201,
        )?)
        .map_err(|_| "READINESS_PENDING_BINDING")?;
        need(
            head.selection_hash()
                .map_err(|_| "READINESS_RETAINED_HEAD")?
                == pending.parent
                && !provider_root.join("send/native-2/committed").exists(),
            "READINESS_RETAINED_PENDING_ONLY",
        )?;
        drop(head);
        let original = read_private(&provider_root.join("alice-original"), 160)?;
        let backend = provider_root
            .with_extension("enrollment")
            .join("sender-recovery/original-recovery-backend");
        return exercise(
            &f,
            &provider_root,
            initial_generation,
            original
                .as_slice()
                .try_into()
                .map_err(|_| "READINESS_ORIGINAL")?,
            &backend,
        );
    }
    let mut alice = f.fresh_sender("alice")?;
    let renewal_root = f.cases.join("renewal");
    new_dir(&renewal_root)?;
    let selection = crate::private_network::readiness_selection(&f.genesis, &renewal_root)
        .map_err(|_| "READINESS_AUTHORITY_RENEWAL")?;
    write_private_new(&f.cases.join("renewed-pin"), selection.durable_pin())?;
    let mut bob = f.fresh("bob", 2, 3)?;
    let provider_root = PathBuf::from(
        std::env::var_os("CEC_PNDR_READINESS_PROVIDER_ROOT").ok_or("READINESS_PROVIDER_ROOT")?,
    );
    let enrollment_root = provider_root.with_extension("enrollment");
    new_dir(&enrollment_root)?;
    let (owner_path, owner_hash) = role_env("CEC_PNDR_S17_ARCHIVE_WORKER")?;
    let owner =
        crate::wallet_store::pndr_recovery::PinnedArchiveWorker::pin(&owner_path, owner_hash)
            .map_err(|_| "READINESS_OWNER")?;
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
    drop(bob);
    let (provider_path, provider_hash) = role_env("CEC_PNDR_S17_PROVIDER_WORKER")?;
    let provider = ProviderProcess::start_s19(
        &provider_root,
        &sender,
        &recipient,
        &provider_path,
        provider_hash,
        &owner_path,
        owner_hash,
    )?;
    let (verifier_path, verifier_hash) = role_env("CEC_PNDR_S17_ARCHIVE_VERIFIER")?;
    let native = f.bootstrap_native_publication_transport(
        &mut alice,
        &sender.original,
        &provider,
        &verifier_path,
        verifier_hash,
        Arc::new(
            UnixTransport::new_for_capacity(&provider.endpoint, Capacity::S18LabV1)
                .map_err(|_| "READINESS_TRANSPORT")?,
        ),
    )?;
    let initial_generation = alice.wallet.store.generation();
    let public = alice
        .wallet
        .store
        .joint_head()
        .map_err(|_| "READINESS_HEAD")?
        .public_record_hash()
        .map_err(|_| "READINESS_HEAD")?;
    write_private_new(&f.cases.join("initial-public"), &public)?;
    drop((alice, native));
    exercise(
        &f,
        &provider.root,
        initial_generation,
        &sender.original.0,
        &sender.backend,
    )
}

fn exercise(
    f: &Fixture,
    provider_root: &Path,
    initial_generation: u64,
    original: &[u8; 160],
    backend: &Path,
) -> Check {
    let signals = PathBuf::from(
        std::env::var_os("CEC_PNDR_READINESS_SIGNAL_DIR").ok_or("READINESS_SIGNAL_DIR")?,
    );
    let mut interrupted = launch_child(&f, provider_root, "upload")?;
    let deadline = Instant::now() + Duration::from_secs(180);
    while !signals.join("upload-reached").exists() {
        need(
            interrupted
                .child
                .try_wait()
                .map_err(|_| "READINESS_WAIT")?
                .is_none(),
            "READINESS_EARLY_EXIT",
        )?;
        need(Instant::now() < deadline, "READINESS_BARRIER_TIMEOUT")?;
        std::thread::sleep(Duration::from_millis(20));
    }
    let upload_before = exact_operation(&provider_root.join("send/native-2"))?;
    unsafe {
        libc::kill(-(interrupted.child.id() as i32), libc::SIGKILL);
    }
    wait_child(&mut interrupted, true)?;
    write_private_new(&signals.join("upload-release"), b"RELEASE\n")?;
    drop(interrupted);
    let mut recovered = launch_child(&f, provider_root, "recover-upload")?;
    wait_child(&mut recovered, false)?;
    drop(recovered);
    unchanged_operation(&provider_root.join("send/native-2"), &upload_before)?;
    let upload_result = read_private(&f.cases.join("recover-upload-result"), 40)?;
    need(
        u64::from_be_bytes(
            upload_result[..8]
                .try_into()
                .map_err(|_| "READINESS_RESULT")?,
        ) == initial_generation + 1,
        "READINESS_SINGLE_UPLOAD_COMMIT",
    )?;
    let mut lost = launch_child(&f, provider_root, "lost-reply")?;
    wait_child(&mut lost, true)?;
    drop(lost);
    finish_committed(f, provider_root, initial_generation, original, backend)?;
    println!(
        "S23_READINESS_PRIVATE_RESUME PASS partial_upload_sigkill=true committed_reply_injection_then_sigkill=true fresh_process_reopen=true exact_operation_reuse=true unchanged_public=true completed_reentry_no_effect=true cold_original_renewal=true publications=2"
    );
    Ok(())
}
fn finish_committed(
    f: &Fixture,
    provider_root: &Path,
    initial_generation: u64,
    original: &[u8; 160],
    backend: &Path,
) -> Check {
    let commit_before = exact_operation(&provider_root.join("send/native-3"))?;
    need(
        commit_before.contains_key("committed"),
        "READINESS_DURABLE_COMMIT",
    )?;
    let mut recovered = launch_child(&f, provider_root, "recover-commit")?;
    wait_child(&mut recovered, false)?;
    drop(recovered);
    unchanged_operation(&provider_root.join("send/native-3"), &commit_before)?;
    let commit_result = read_private(&f.cases.join("recover-commit-result"), 40)?;
    need(
        u64::from_be_bytes(
            commit_result[..8]
                .try_into()
                .map_err(|_| "READINESS_RESULT")?,
        ) == initial_generation + 2,
        "READINESS_SINGLE_REPLY_COMMIT",
    )?;
    let cold_root = PathBuf::from(
        std::env::var_os("CEC_PNDR_READINESS_COLD_ROOT").ok_or("READINESS_COLD_ROOT")?,
    );
    let (enrollment_path, enrollment_hash) = role_env("CEC_PNDR_READINESS_ENROLLMENT_WORKER")?;
    crate::pndr_s23_transport::readiness_cold_original_loader(
        &f.genesis,
        &cold_root,
        &provider_root.join("original-recovery-kit"),
        original,
        backend,
        &enrollment_path,
        enrollment_hash,
    )?;
    Ok(())
}

#[test]
#[ignore = "explicit disposable offline history, optimized provider and bounded process barriers required"]
fn private_publication_resume() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_READINESS FAIL PANIC")));
    let result = run();
    if let Err(class) = result {
        eprintln!("S23_READINESS FAIL {class}");
    }
    assert!(result.is_ok(), "S23_READINESS_FAILED");
}
