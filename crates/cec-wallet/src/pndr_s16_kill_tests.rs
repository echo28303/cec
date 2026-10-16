//! Actual owned-process death at the native encrypted import selection boundary.
//! Parent and child reopen the same identity and state; no restore/reset route.
use crate::{
    indexed_store::{Failpoint, IndexedStore},
    pndr_import_history,
    pndr_s16_fixture::{Check, Fixture, Receiver, case, need, read_private},
    wallet_store::pndr_import::ImportDisposition,
};
use cec_core::Id;
use cec_crypto::pndr_nd1::Purpose;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CHILD_TEST: &str = "pndr_s16_kill_tests::native_import_sigkill_child";
const MODE_ENV: &str = "CEC_PNDR_S16_KILL_MODE";
const GROUP_ENV: &str = "CEC_PNDR_S16_KILL_GROUP";
const RECEIPT_ENV: &str = "CEC_PNDR_S16_KILL_RECEIPT_FD";

#[derive(Clone, Copy)]
enum Boundary {
    Before,
    After,
}
impl Boundary {
    fn name(self) -> &'static str {
        match self {
            Self::Before => "kill-before-selection",
            Self::After => "kill-after-selection",
        }
    }
    fn marker(self) -> &'static [u8] {
        match self {
            Self::Before => b"LLWR_KILL_MANIFEST_DURABLE\n",
            Self::After => b"LLWR_KILL_HEAD_DURABLE\n",
        }
    }
    fn point(self) -> Failpoint {
        match self {
            Self::Before => Failpoint::KillManifestDurable,
            Self::After => Failpoint::KillHeadDurable,
        }
    }
}

fn private_new(path: &Path) -> Check<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "KILL_CAPTURE_CREATE")
}
fn persist(path: &Path, bytes: &[u8]) -> Check {
    let mut file = private_new(path)?;
    file.write_all(bytes).map_err(|_| "KILL_CAPTURE_WRITE")?;
    file.sync_all().map_err(|_| "KILL_CAPTURE_SYNC")
}

/// Companion evidence for the typed observer's EOF refusal. An EOF before the
/// next JSON row cannot by itself identify a normal native signature rejection;
/// these private captures retain the actual same-verifier exits and stages.
pub(crate) fn audit_native_signature_refusal(
    fixture: &Fixture,
    bad_blocks: &Path,
    capture_root: &Path,
) -> Check {
    crate::pndr_s16_fixture::new_dir(capture_root)?;
    crate::pndr_s16_fixture::private_dir(bad_blocks)?;
    let lock: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../artifacts/abci-observer-lock.json"))
            .map_err(|_| "NATIVE_AUDIT_LOCK_CODEC")?;
    need(
        lock["schema"] == "cec-native-observer-build-v0"
            && lock["status"] == "VERIFIED_LOCAL_BUILD"
            && lock["engine_lock_sha256"]
                == hex::encode(Sha256::digest(include_bytes!(
                    "../../../artifacts/abci-engine-lock.json"
                ))),
        "NATIVE_AUDIT_SOURCE_LOCK",
    )?;
    let mut executable = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&fixture.helper)
        .map_err(|_| "NATIVE_AUDIT_EXECUTABLE_OPEN")?;
    let metadata = executable
        .metadata()
        .map_err(|_| "NATIVE_AUDIT_EXECUTABLE_METADATA")?;
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o222 == 0
            && metadata.mode() & 0o111 != 0
            && metadata.len() > 0
            && metadata.len() <= 256 * 1024 * 1024,
        "NATIVE_AUDIT_EXECUTABLE_METADATA",
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = executable
            .read(&mut buffer)
            .map_err(|_| "NATIVE_AUDIT_EXECUTABLE_READ")?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    need(
        lock["binary_sha256"] == hex::encode(hash.finalize()),
        "NATIVE_AUDIT_EXECUTABLE_PIN",
    )?;
    let actual_path = format!("/proc/self/fd/{}", executable.as_raw_fd());
    for (name, blocks, expected_exit) in [
        ("unchanged", fixture.source.join("blocks"), 0),
        ("altered", bad_blocks.to_path_buf(), 1),
    ] {
        let stdout_path = capture_root.join(format!("{name}.stdout"));
        let stderr_path = capture_root.join(format!("{name}.stderr"));
        let stdout = private_new(&stdout_path)?;
        let stderr = private_new(&stderr_path)?;
        let mut command = Command::new(&actual_path);
        command
            .arg("--genesis")
            .arg(fixture.source.join("engine-genesis.json"))
            .arg("--genesis-sha256")
            .arg(hex::encode(fixture.genesis.engine_sha256()))
            .arg("--blocks")
            .arg(blocks)
            .args(["--height", "4", "--stream-v1"])
            .env("GOMAXPROCS", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().map_err(|_| "NATIVE_AUDIT_CHILD_SPAWN")?;
        let group = i32::try_from(child.id()).map_err(|_| "NATIVE_AUDIT_CHILD_OWNERSHIP")?;
        let mut child = OwnedChild {
            child,
            group,
            running: true,
        };
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut timed_out = false;
        let status = loop {
            if let Some(status) = child
                .child
                .try_wait()
                .map_err(|_| "NATIVE_AUDIT_CHILD_WAIT")?
            {
                break status;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                unsafe {
                    libc::kill(-child.group, libc::SIGKILL);
                }
                child.child.kill().map_err(|_| "NATIVE_AUDIT_CHILD_KILL")?;
                break child.child.wait().map_err(|_| "NATIVE_AUDIT_CHILD_WAIT")?;
            }
            thread::sleep(Duration::from_millis(25));
        };
        child.running = false;
        persist(
            &capture_root.join(format!("{name}.status.json")),
            &serde_json::to_vec(&serde_json::json!({
                "schema":"cec-pndr-s16-native-signature-audit-v1",
                "expected_exit":expected_exit,"actual_exit":status.code(),
                "signal":status.signal(),"timed_out":timed_out
            }))
            .map_err(|_| "NATIVE_AUDIT_STATUS_CODEC")?,
        )?;
        need(
            !timed_out && status.signal().is_none() && status.code() == Some(expected_exit),
            "NATIVE_AUDIT_ACTUAL_NORMAL_EXIT",
        )?;
        let stdout = read_private(&stdout_path, 16 * 1024 * 1024)?;
        let stderr = read_private(&stderr_path, 1024 * 1024)?;
        let lines = stdout
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                serde_json::from_slice::<serde_json::Value>(line)
                    .map_err(|_| "NATIVE_AUDIT_STREAM_ENCODING")
            })
            .collect::<Check<Vec<_>>>()?;
        let blocks = if expected_exit == 0 { 4 } else { 1 };
        need(
            lines.len() == blocks + if expected_exit == 0 { 2 } else { 1 },
            "NATIVE_AUDIT_STREAM_COUNT",
        )?;
        need(
            lines[0]["schema"] == "cec-native-observer-start-v1" && lines[0]["end_height"] == 4,
            "NATIVE_AUDIT_STREAM_START",
        )?;
        for height in 1..=blocks {
            need(
                lines[height]["schema"] == "cec-native-observer-block-v1"
                    && lines[height]["height"] == height as u64,
                "NATIVE_AUDIT_STREAM_HEIGHT",
            )?;
        }
        if expected_exit == 0 {
            need(
                lines[5]["schema"] == "cec-native-observer-complete-v1"
                    && lines[5]["verified_height"] == 4
                    && stderr.is_empty(),
                "NATIVE_AUDIT_POSITIVE_COMPLETE",
            )?;
        } else {
            need(
                std::str::from_utf8(&stderr).is_ok()
                    && stderr.starts_with(b"native observer failed: height 2 native commit: "),
                "NATIVE_AUDIT_SIGNATURE_STAGE_REFUSAL",
            )?;
        }
    }
    println!("S16_MEASUREMENT NATIVE_SIGNATURE_POSITIVE_EXIT 0");
    println!("S16_MEASUREMENT NATIVE_SIGNATURE_REFUSAL_EXIT 1");
    Ok(())
}

struct OwnedChild {
    child: Child,
    group: i32,
    running: bool,
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        // Only the newly-created owned session is signalled. Child helpers are
        // included in timeout cleanup; no user or prior fixture job is targeted.
        if self.running {
            unsafe {
                libc::kill(-self.group, libc::SIGKILL);
            }
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn kill_child(fixture: &Fixture, root: &Path, boundary: Boundary) -> Check {
    let group = fixture
        .cases
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("KILL_GROUP")?;
    need(
        !group.is_empty()
            && group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "KILL_GROUP",
    )?;
    let stdout = private_new(&root.join("child.stdout"))?;
    let stderr = private_new(&root.join("child.stderr"))?;
    let mut fds = [-1; 2];
    need(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "KILL_RECEIPT_PIPE",
    )?;
    let mut input = unsafe { File::from_raw_fd(fds[0]) };
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    let fd = writer.as_raw_fd();
    let executable = std::env::current_exe().map_err(|_| "KILL_CURRENT_EXECUTABLE")?;
    let mut command = Command::new(executable);
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--test-threads=1"])
        .env(MODE_ENV, boundary.name())
        .env(GROUP_ENV, group)
        .env(RECEIPT_ENV, fd.to_string())
        .env("RUST_BACKTRACE", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().map_err(|_| "KILL_CHILD_SPAWN")?;
    let group = i32::try_from(child.id()).map_err(|_| "KILL_CHILD_OWNERSHIP")?;
    let mut child = OwnedChild {
        child,
        group,
        running: true,
    };
    drop(writer);
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.child.try_wait().map_err(|_| "KILL_CHILD_WAIT")? {
            break status;
        }
        need(Instant::now() < deadline, "KILL_CHILD_TIMEOUT")?;
        thread::sleep(Duration::from_millis(25));
    };
    child.running = false;
    // Persist the observed status even if it fails the expected boundary.
    let status_bytes = serde_json::to_vec(&serde_json::json!({
        "schema":"cec-pndr-s16-native-kill-status-v1",
        "signal":status.signal(),"exit_code":status.code()
    }))
    .map_err(|_| "KILL_STATUS_CODEC")?;
    persist(&root.join("child-status.json"), &status_bytes)?;
    let mut receipt = Vec::new();
    Read::by_ref(&mut input)
        .take(129)
        .read_to_end(&mut receipt)
        .map_err(|_| "KILL_RECEIPT_READ")?;
    persist(&root.join("child-boundary.receipt"), &receipt)?;
    need(
        status.signal() == Some(libc::SIGKILL),
        "KILL_ACTUAL_SIGNAL_9_REQUIRED",
    )?;
    need(
        receipt.as_slice() == boundary.marker(),
        "KILL_ACTUAL_NATIVE_BOUNDARY_REQUIRED",
    )?;
    println!("S16_MEASUREMENT OWNED_CHILD_SIGNAL 9");
    Ok(())
}

fn selected_counts(receiver: &mut Receiver, nf: &Id, expected: u64) -> Check {
    let store = &mut receiver.wallet.store;
    let progress = store.pndr_progress().map_err(|_| "KILL_NATIVE_PROGRESS")?;
    let events = store
        .metadata()
        .map_err(|_| "KILL_NATIVE_METADATA")?
        .event_count;
    let note = store.note_data(nf).map_err(|_| "KILL_NATIVE_NOTE")?;
    let association = store
        .pndr_association(nf)
        .map_err(|_| "KILL_NATIVE_ASSOCIATION")?;
    let (notes, locks) = store
        .inspection_notes_and_locks()
        .map_err(|_| "KILL_NATIVE_INSPECTION")?;
    let available = store
        .note_candidates(None, 32)
        .map_err(|_| "KILL_NATIVE_AVAILABILITY")?;
    need(
        progress.delivered == 1
            && progress.completed == expected
            && progress.reconciled == expected
            && events == expected
            && notes.len() as u64 == expected
            && locks.is_empty()
            && note.is_some() == (expected == 1)
            && association.is_some() == (expected == 1)
            && available.next.is_none()
            && available.rows.len() as u64 == expected,
        "KILL_ATOMIC_NOTE_PROGRESS_AND_CREDIT",
    )?;
    let state = store
        .pndr_delivery_state(1)
        .map_err(|_| "KILL_NATIVE_DELIVERY_STATE")?;
    need(
        state.disposition
            == if expected == 1 {
                ImportDisposition::Imported
            } else {
                ImportDisposition::Pending
            },
        "KILL_ATOMIC_DELIVERY_DISPOSITION",
    )?;
    if expected == 1 {
        let note = note.ok_or("KILL_NATIVE_NOTE")?;
        let association = association.ok_or("KILL_NATIVE_ASSOCIATION")?;
        need(
            note.nullifier == *nf
                && note.value == 199
                && note.position == Some(association.position)
                && association.nullifier == *nf
                && note.origin == association.tid,
            "KILL_NATIVE_IDENTITY_PRESERVED",
        )?;
        receiver
            .wallet
            .pndr_eligible(&mut receiver.view, *nf)
            .map_err(|_| "KILL_NATIVE_REOPEN_ELIGIBILITY")?;
    }
    Ok(())
}

fn runtime_case(fixture: &Fixture, boundary: Boundary) -> Check {
    let mut receiver = fixture.fresh(boundary.name(), 1, 4)?;
    for purpose in [Purpose::Note, Purpose::LaterReference] {
        let grant = fixture.grant(2, 1, purpose)?;
        receiver
            .wallet
            .pndr_enroll_delivery(&mut receiver.view, &grant)
            .map_err(|_| "KILL_NATIVE_ENROLL")?;
    }
    let frame = fixture.raw("package-1-1-frame.bin")?;
    let reference = fixture.raw("package-1-1-reference-frame.bin")?;
    let sequence = receiver
        .wallet
        .pndr_intake(
            &mut receiver.view,
            b"kill-fixture-delivery",
            &frame,
            Some(&reference),
            &fixture.worker,
        )
        .map_err(|_| "KILL_NATIVE_INTAKE")?;
    need(sequence == 1, "KILL_FIRST_NATIVE_DELIVERY")?;
    let nf = fixture.expected_nf(1, 1, 1)?;
    selected_counts(&mut receiver, &nf, 0)?;
    let original_head = read_private(&receiver.root.join("keyring/current-head"), 4096)?;
    let original_identity = read_private(&receiver.root.join("keyring/llwr-wallet-id"), 32)?;
    let original_public = receiver.view.public_record_hash();
    let original_scan = receiver
        .wallet
        .store
        .metadata()
        .map_err(|_| "KILL_NATIVE_METADATA")?
        .public_scan_count;
    let Receiver { wallet, view, root } = receiver;
    drop((view, wallet));
    kill_child(fixture, &root, boundary)?;
    let (wallet, view) = pndr_import_history::reopen(
        &root.join("wallet"),
        &root.join("keyring"),
        &fixture.genesis,
        &root.join("public-pages"),
    )
    .map_err(|_| "KILL_SAME_NATIVE_STATE_REOPEN")?;
    let mut receiver = Receiver { wallet, view, root };
    let selected_head = read_private(&receiver.root.join("keyring/current-head"), 4096)?;
    let identity = read_private(&receiver.root.join("keyring/llwr-wallet-id"), 32)?;
    need(
        identity.as_slice() == original_identity.as_slice()
            && receiver.view.public_record_hash() == original_public
            && receiver
                .wallet
                .store
                .metadata()
                .map_err(|_| "KILL_NATIVE_METADATA")?
                .public_scan_count
                == original_scan,
        "KILL_IDENTITY_AND_PUBLIC_PROGRESS_UNCHANGED",
    )?;
    let expected = match boundary {
        Boundary::Before => {
            need(
                selected_head.as_slice() == original_head.as_slice(),
                "KILL_PRESELECTION_RETAINS_ORIGINAL_HEAD",
            )?;
            0
        }
        Boundary::After => {
            need(
                selected_head.as_slice() != original_head.as_slice(),
                "KILL_POSTSELECTION_DURABLE_HEAD",
            )?;
            1
        }
    };
    selected_counts(&mut receiver, &nf, expected)?;
    // Repeating the actual actor import after either uncertainty outcome must
    // produce one financial note/event; no state or signing history is reset.
    for _ in 0..2 {
        let plan = receiver
            .wallet
            .pndr_prepare(
                &mut receiver.view,
                sequence,
                &fixture.worker,
                &fixture.genesis.crypto(),
            )
            .map_err(|_| "KILL_NATIVE_RETRY_PREPARE")?;
        let result = receiver
            .wallet
            .pndr_commit(plan)
            .map_err(|_| "KILL_NATIVE_RETRY_COMMIT")?;
        need(
            result == ImportDisposition::Imported,
            "KILL_NATIVE_RETRY_IMPORTED",
        )?;
        receiver
            .wallet
            .refresh_view(&mut receiver.view)
            .map_err(|_| "KILL_NATIVE_RETRY_REFRESH")?;
        selected_counts(&mut receiver, &nf, 1)?;
    }
    let mut receiver = fixture.reopen(receiver)?;
    selected_counts(&mut receiver, &nf, 1)?;
    Ok(())
}

pub(crate) fn run_cases(fixture: &Fixture) -> Check {
    case("T06.kill_before_import_selection", || {
        runtime_case(fixture, Boundary::Before)
    })?;
    case("T06.kill_after_import_selection", || {
        runtime_case(fixture, Boundary::After)
    })
}

fn child_run() -> Check {
    let boundary = match std::env::var(MODE_ENV)
        .map_err(|_| "KILL_PARENT_MODE_REQUIRED")?
        .as_str()
    {
        "kill-before-selection" => Boundary::Before,
        "kill-after-selection" => Boundary::After,
        _ => return Err("KILL_PARENT_MODE_REFUSED"),
    };
    let group = std::env::var(GROUP_ENV).map_err(|_| "KILL_PARENT_GROUP_REQUIRED")?;
    need(
        !group.is_empty()
            && group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "KILL_PARENT_GROUP_REFUSED",
    )?;
    let fd: i32 = std::env::var(RECEIPT_ENV)
        .map_err(|_| "KILL_PARENT_RECEIPT_REQUIRED")?
        .parse()
        .map_err(|_| "KILL_PARENT_RECEIPT_CODEC")?;
    need(fd >= 3, "KILL_PARENT_RECEIPT_REQUIRED")?;
    let writer = unsafe { File::from_raw_fd(fd) };
    let m = writer
        .metadata()
        .map_err(|_| "KILL_PARENT_RECEIPT_METADATA")?;
    need(
        m.mode() & libc::S_IFMT == libc::S_IFIFO && m.uid() == unsafe { libc::geteuid() },
        "KILL_PARENT_OWNED_PIPE_REQUIRED",
    )?;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "KILL_PARENT_RECEIPT_FLAGS",
    )?;
    let fixture = Fixture::load_existing_named(&group)?;
    let root = fixture.cases.join(boundary.name());
    let (mut wallet, mut view) = pndr_import_history::reopen(
        &root.join("wallet"),
        &root.join("keyring"),
        &fixture.genesis,
        &root.join("public-pages"),
    )
    .map_err(|_| "KILL_CHILD_NATIVE_REOPEN")?;
    let plan = wallet
        .pndr_prepare(&mut view, 1, &fixture.worker, &fixture.genesis.crypto())
        .map_err(|_| "KILL_CHILD_NATIVE_PREPARE")?;
    need(
        plan.disposition() == ImportDisposition::Imported,
        "KILL_CHILD_VALIDATED_NATIVE_IMPORT",
    )?;
    IndexedStore::set_crash_receipt(writer);
    wallet.store.fail_once(boundary.point());
    let _ = wallet.pndr_commit(plan);
    Err("KILL_EXPECTED_PROCESS_DEATH_DID_NOT_OCCUR")
}

#[test]
#[ignore = "S16 parent-owned native import SIGKILL child only"]
fn native_import_sigkill_child() {
    if let Err(class) = child_run() {
        panic!("{class}");
    }
}
