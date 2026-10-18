//! Finite S13 native-consumer schedules. Every restored owner discovers through
//! its original kit; no latest pair/root/proof or producer native hash is passed
//! to the native child. All child outcomes are retained before assertions.
use super::*;
use pndr_mailbox::{migration::wire as w, migration_client as mc};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    os::unix::{
        net::{UnixListener, UnixStream},
        process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, Stdio},
};

fn checked<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn mkdir(path: &Path) -> Result<()> {
    inside(path)?;
    need(!path.exists())?;
    std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)
}
fn json(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c <= '\u{1f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn path_json(path: &Path) -> Result<String> {
    Ok(json(path.to_str().ok_or(Error::Invalid)?))
}
fn id_json(value: &[u8; 32]) -> String {
    format!(
        "[{}]",
        value
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn immutable(input: &Executable) -> Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&input.path)
        .map_err(|_| Error::StorageUnavailable)?;
    let before = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o500
            && before.len() > 0
            && before.len() <= 1024 * 1024 * 1024,
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|_| Error::StorageUnavailable)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let after = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && <[u8; 32]>::from(hash.finalize()) == input.sha256,
    )?;
    Ok(file)
}
fn capture(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)
}
fn fresh_work(ctx: &ColdContext, cold: bool) -> Result<PathBuf> {
    let parent = if cold {
        ctx.native_work.clone()
    } else {
        ctx.work.clone()
    };
    for index in 0..32 {
        let path = parent.join(format!("n{index}"));
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                mkdir(&path)?;
                return Ok(path);
            }
            Ok(_) => (),
            _ => return Err(Error::StorageUnavailable),
        }
    }
    Err(Error::Busy)
}
struct NativeChild {
    child: Option<Child>,
    work: PathBuf,
    started: Instant,
    label: &'static [u8],
}
impl NativeChild {
    fn start(
        rt: &Runtime,
        endpoint: &Path,
        expectation: &'static str,
        pause: Option<&Path>,
    ) -> Result<Self> {
        Self::start_context(&ColdContext::from_runtime(rt), endpoint, expectation, pause)
    }
    fn start_context(
        ctx: &ColdContext,
        endpoint: &Path,
        expectation: &'static str,
        pause: Option<&Path>,
    ) -> Result<Self> {
        let cold = expectation == "s21_note_import";
        let work = fresh_work(ctx, cold)?;
        let owner = work.join("o");
        let verifier = work.join("v");
        mkdir(&owner)?;
        mkdir(&verifier)?;
        let pause = match pause {
            Some(path) => path_json(path)?,
            None => "null".to_owned(),
        };
        let command_id = l::random()?[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let nd1_worker = match &ctx.config.native.nd1_worker {
            Some(worker) => format!(
                "{{\"path\":{},\"sha256\":{}}}",
                path_json(&worker.path)?,
                id_json(&worker.sha256),
            ),
            None => "null".to_owned(),
        };
        let pin_json = |worker: &Executable| -> Result<String> {
            Ok(format!(
                "{{\"path\":{},\"sha256\":{}}}",
                path_json(&worker.path)?,
                id_json(&worker.sha256)
            ))
        };
        let s21 = if let Some(rotation) = &ctx.config.native.rotation {
            if expectation == "s21_rotate_delivery" {
                format!(
                    "{{\"contact_worker\":{},\"fixture_worker\":{},\"seal_worker\":{},\"issuer_file\":{},\"rotation_until\":1000}}",
                    pin_json(&rotation.contact_worker)?,
                    pin_json(&rotation.fixture_worker)?,
                    pin_json(&rotation.seal_worker)?,
                    path_json(&rotation.issuer_file)?
                )
            } else {
                format!(
                    "{{\"contact_worker\":{}}}",
                    pin_json(&rotation.contact_worker)?
                )
            }
        } else {
            "null".to_owned()
        };
        let raw = zeroize::Zeroizing::new(format!(concat!(
            "{{\"schema\":\"cec-pndr-s13-native-plan-v1\",\"deadline_seconds\":1800,",
            "\"public\":{{\"trust_request\":{},\"blocks\":{}}},",
            "\"owner\":{{\"helper_file\":{},\"helper_sha256\":{},\"original_file\":{},\"backend_file\":{},\"kit_file\":{},\"output_directory\":{}}},",
            "\"directory_floor\":{},\"directory_floor_out\":{},\"clock_file\":{},\"quarantine\":{},\"public_directory\":{},",
            "\"verifier_file\":{},\"verifier_sha256\":{},\"verifier_private_root\":{},\"verifier_seconds\":600,",
            "\"coordinator_endpoint\":{},\"command_id\":{},\"expectation\":{},\"pause_before_command\":{},\"nd1_worker\":{},\"s21\":{}}}"),
            path_json(&ctx.config.native.trust_request)?, path_json(&ctx.config.native.history)?,
            path_json(&ctx.config.bootstrap.helper)?, id_json(&ctx.config.bootstrap.helper_hash),
            path_json(&ctx.config.bootstrap.original)?, path_json(&ctx.config.bootstrap.backend)?,
            path_json(&ctx.envelope)?, path_json(&owner)?, path_json(&ctx.work.join("roster"))?,
            path_json(&work.join("directory-floor"))?, path_json(&ctx.clock)?,
            path_json(&work.join("q"))?, path_json(&work.join("p"))?,
            path_json(&ctx.config.native.verifier.path)?, id_json(&ctx.config.native.verifier.sha256), path_json(&verifier)?,
            path_json(endpoint)?, json(&command_id), json(expectation), pause, nd1_worker, s21,
        ).into_bytes());
        need(raw.len() <= 65536)?;
        write(&work.join("plan"), &raw)?;
        let executable = immutable(&ctx.config.native.driver)?;
        use std::os::fd::AsRawFd;
        let started = Instant::now();
        let arguments = [
            "--exact",
            "pndr_s13_integration::native_successor_driver",
            "--ignored",
            "--nocapture",
        ]
        .map(std::ffi::OsString::from);
        let mut command = if cold {
            isolation::cold_native_context(ctx, &work, endpoint)?
                .command(&ctx.config.native.driver.path, &arguments)?
        } else {
            let mut command = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
            command.args(&arguments);
            command
        };
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("RUST_BACKTRACE", "0")
            .stdin(Stdio::piped())
            .stdout(capture(&work.join("stdout"))?)
            .stderr(capture(&work.join("stderr"))?)
            .process_group(0);
        if expectation == "s21_rotate_delivery" {
            let rotation = ctx.config.native.rotation.as_ref().ok_or(Error::Invalid)?;
            let envelope = ctx
                .config
                .native
                .nd1_worker
                .as_ref()
                .ok_or(Error::Invalid)?;
            // Old-device construction inputs are given only to this authorized
            // rotation child, never the fresh original-input-only restorer.
            let _helper_pin = immutable(&rotation.history_helper)?;
            let digest = |v: &[u8; 32]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
            command
                .env(
                    "CEC_PNDR_S17_FIXTURE_DIRECTORY",
                    &rotation.fixture_directory,
                )
                .env("CEC_PNDR_S17_CASE_DIRECTORY", &rotation.case_directory)
                .env("CEC_PNDR_S17_HISTORY_HELPER", &rotation.history_helper.path)
                .env("CEC_PNDR_S17_ENVELOPE_WORKER", &envelope.path)
                .env(
                    "CEC_PNDR_S17_ENVELOPE_WORKER_SHA256",
                    digest(&envelope.sha256),
                );
        }
        let child = command.spawn().map_err(|_| Error::StorageUnavailable)?;
        let mut child = Self {
            child: Some(child),
            work,
            started,
            label: match expectation {
                "initialized" => b"S13_NATIVE_INITIALIZED=true",
                "current" => b"S13_NATIVE_CURRENT_MUTATION_REOPEN=true",
                "s21_rotate_delivery" => b"S21_NATIVE_ROTATION_REOPEN=true",
                "s21_note_import" => b"S21_NATIVE_ND1_IMPORT_REOPEN=true",
                "s20_note_import" => b"S20_NATIVE_ND1_IMPORT_REOPEN=true",
                _ => b"S13_NATIVE_EXPECTED_BOUNDARY_REFUSAL=true",
            },
        };
        let mut stdin = child
            .child
            .as_mut()
            .and_then(|c| c.stdin.take())
            .ok_or(Error::StorageUnavailable)?;
        stdin
            .write_all(&raw)
            .map_err(|_| Error::StorageUnavailable)?;
        drop(stdin);
        Ok(child)
    }
    fn retain(&self, status: std::process::ExitStatus, timed_out: bool) -> Result<bool> {
        let success = status.success();
        let mut raw = b"PNDRS13-NATIVE-CHILD-EXIT\x01".to_vec();
        raw.extend(status.into_raw().to_be_bytes());
        raw.extend(
            u64::try_from(self.started.elapsed().as_millis())
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
        raw.push(u8::from(timed_out));
        write(&self.work.join("exit"), &raw)?;
        Ok(success)
    }
    fn finish(mut self) -> Result<()> {
        let deadline = self.started + Duration::from_secs(1830);
        let (status, timed_out) = loop {
            let child = self.child.as_mut().ok_or(Error::Invalid)?;
            if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                break (status, false);
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                break (child.wait().map_err(|_| Error::StorageUnavailable)?, true);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let retained = self.retain(status, timed_out);
        self.child = None;
        need(retained? && !timed_out)?;
        let stdout = read(&self.work.join("stdout"), 65536)?;
        need(stdout.split(|b| *b == b'\n').any(|line| line == self.label))
    }
}
impl Drop for NativeChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            if let Ok(status) = child.wait() {
                let _ = self.retain(status, true);
            }
        }
    }
}
fn observation(
    layer: &'static str,
    positive: u64,
    refused: u64,
    interruptions: u64,
    mutations: u64,
    reopens: u64,
) -> Observation {
    Observation {
        scope: "I",
        status: "PASS",
        refusal_layer: layer,
        positive_controls: Some(positive),
        intended_refusals: Some(refused),
        service_calls: None,
        child_interruptions: Some(interruptions),
        native_mutations: Some(mutations),
        native_reopens: Some(reopens),
    }
}
pub fn initialize(rt: &mut Runtime) -> Result<()> {
    let child = NativeChild::start(rt, rt.coordinator.endpoint(), "initialized", None)?;
    let work = child.work.clone();
    child.finish()?;
    if rt.config.native.nd1_worker.is_some() {
        let readback = read(&work.join("o/s20-note-readback"), 16384)?;
        write(&rt.work.join("s20-original-note-readback"), &readback)?;
    }
    Ok(())
}
/// The cold native process receives only the original recovery inputs and its
/// authenticated coordinator. Expected content is compared by this controller
/// only after its normal note import and reopen have completed.
pub fn s21_rotate_delivery(rt: &Runtime) -> Result<()> {
    need(rt.config.native.rotation.is_some())?;
    NativeChild::start(rt, rt.coordinator.endpoint(), "s21_rotate_delivery", None)?.finish()
}
pub fn s21_note_import(rt: &Runtime, endpoint: &Path) -> Result<Observation> {
    s21_note_import_context(&ColdContext::from_runtime(rt), endpoint)
}
/// Same-state cold continuation carries no old native wallet or actor handle.
/// Its context selects fresh output roots; expected plaintext is used only by
/// this parent after the independently isolated native import has succeeded.
pub fn s21_note_import_context(ctx: &ColdContext, endpoint: &Path) -> Result<Observation> {
    need(ctx.config.native.rotation.is_some())?;
    note_import_context(ctx, endpoint, "s21_note_import")
}
pub fn s20_note_import(rt: &Runtime, endpoint: &Path) -> Result<Observation> {
    note_import(rt, endpoint, "s20_note_import")
}
fn note_import(rt: &Runtime, endpoint: &Path, expectation: &'static str) -> Result<Observation> {
    note_import_context(&ColdContext::from_runtime(rt), endpoint, expectation)
}
fn note_import_context(
    ctx: &ColdContext,
    endpoint: &Path,
    expectation: &'static str,
) -> Result<Observation> {
    need(ctx.config.native.nd1_worker.is_some())?;
    let child = NativeChild::start_context(ctx, endpoint, expectation, None)?;
    let work = child.work.clone();
    child.finish()?;
    need(
        read(&work.join("o/s20-note-readback"), 16384)?
            == read(&ctx.work.join("s20-original-note-readback"), 16384)?,
    )?;
    Ok(observation("native.nd1_import_reopen", 1, 0, 0, 1, 1))
}
pub fn positive_control(rt: &mut Runtime) -> Result<Observation> {
    NativeChild::start(rt, rt.coordinator.endpoint(), "current", None)?.finish()?;
    Ok(observation(
        "native.successor_current_writer",
        1,
        0,
        0,
        1,
        1,
    ))
}
pub fn unknown_decision_current_refusal(rt: &mut Runtime) -> Result<()> {
    let restorer = fresh_actor(rt, "u")?;
    NativeChild::start(rt, restorer.endpoint(), "refused_unknown_decision", None)?.finish()
}
fn fresh_actor(rt: &Runtime, label: &str) -> Result<actor::Actor> {
    let work = rt.work.join(label);
    need(work.join("c.sock").as_os_str().len() <= 100)?;
    actor::Actor::spawn(actor::Inputs {
        executable: rt.config.coordinator.clone(),
        enrollment_helper: Executable {
            path: rt.config.bootstrap.helper.clone(),
            sha256: rt.config.bootstrap.helper_hash,
        },
        owner_transport: rt.config.owner_transport.clone(),
        work,
        original: rt.config.bootstrap.original.clone(),
        backend: rt.config.bootstrap.backend.clone(),
        kit: rt.fixture.envelope.clone(),
        baseline: None,
        clock: rt.fixture.clock.clone(),
        roster: rt.work.join("roster"),
        pause: None,
        pause_mask: 0,
    })
}
fn replace(rt: &Runtime, proof: &w::AnchorProof, survivor: u8) -> Result<mc::Transition> {
    let now = u64::from_be_bytes(
        read(&rt.fixture.clock, 8)?
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let maximum = m::native_quiescent_import_maximum();
    let required = mc::native_quiescent_requirements(
        rt.fixture
            .enrollment
            .retention_until
            .checked_sub(now)
            .ok_or(Error::Busy)?,
    );
    let mut trust = directory(d::DirectoryTrust::new(
        rt.fixture.enrollment.network,
        rt.fixture.enrollment.directory_key,
    ))?;
    let anchor = checked(proof.verify(&rt.fixture.enrollment, &mut trust, now))?;
    let discovery = rt.discovery_clients();
    let source = discovery.get(survivor as usize).ok_or(Error::Denied)?;
    let audit = m::Audit13::parse(&source.call(m::AUDIT, &[])?)?;
    mc::native_quiescent_preflight(&audit, anchor.arrangement_identity())?;
    let directory = directory(trust.verify(&proof.directory, now))?;
    let clients = rt.maintenance_clients();
    mc::replace(
        &rt.fixture.enrollment,
        directory,
        proof,
        survivor,
        &clients,
        maximum,
        &required,
        now,
        l::random()?,
        |stage, intent, reservation| {
            if stage == mc::Progress::Reserved {
                let mut raw = b"PNDRS13-NATIVE-TRANSITION\x01".to_vec();
                let encoded = checked(intent.encode())?;
                l::blob(&mut raw, &encoded)?;
                l::blob(&mut raw, reservation.bytes())?;
                write(
                    &rt.work
                        .join(format!("native-migration-{}", intent.new.generation)),
                    &raw,
                )?;
            }
            Ok(())
        },
    )
}
fn loss(rt: &mut Runtime, absent: usize) -> Result<Observation> {
    // Close the original owner session before the outage; its retained A5
    // cannot act as a hidden recovery oracle for either fresh kit-only actor.
    let owner_exit = rt.coordinator.stop(false)?;
    need(owner_exit == 0)?;
    let exit = rt.services.stop(absent, false)?;
    need(exit == 0)?;
    // Do not pass a pre-outage A settlement from the old coordinator's cache.
    // A distinct original-kit reader discovers the surviving actual service
    // history only after the named original service is permanently absent.
    let mut reader = fresh_actor(rt, "s")?;
    let proof = reader.discover()?;
    let latest = proof
        .epochs
        .last()
        .and_then(|e| e.history.last())
        .ok_or(Error::Invalid)?;
    if absent == 0 {
        need(latest.records.len() == 4)?;
        let pair = checked(
            checked(w::Arrangement::genesis(&rt.fixture.enrollment))?.pair(&rt.fixture.enrollment),
        )?;
        let last = pndr_mailbox::publication::wire::Record::parse(&latest.records[3], &pair)
            .map_err(|_| Error::Denied)?;
        need(last.fields().phase == pndr_mailbox::publication::wire::RESOLVED_COMMIT)?;
    }
    replace(rt, &proof, (1 - absent) as u8)?;
    // A new owner process receives original kit/backend and public trust only.
    let mut restorer = fresh_actor(rt, "r")?;
    NativeChild::start(rt, restorer.endpoint(), "current", None)?.finish()?;
    let observed = restorer.discover()?;
    need(observed.epochs.len() == 2)?;
    Ok(observation(
        "native.original_kit_successor_reopen",
        1,
        0,
        2,
        1,
        1,
    ))
}
fn two_migrations(rt: &mut Runtime, bounds: bool) -> Result<Observation> {
    let initial = rt.current_proof()?;
    let owner_exit = rt.coordinator.stop(false)?;
    need(owner_exit == 0)?;
    let exit = rt.services.stop(0, false)?;
    need(exit == 0)?;
    let first = replace(rt, &initial, 1)?;
    need(first.selected_slot == 2)?;
    let first_proof = first.proof.clone();
    // No owner writer is required for the second ciphertext-only maintenance
    // transition; the exact inherited native effect and obligations persist.
    let exit = rt.services.stop(1, false)?;
    need(exit == 0)?;
    let second = replace(rt, &first.proof, 2)?;
    need(second.selected_slot == 3)?;
    let mut restorer = fresh_actor(rt, "r")?;
    let mut refusals = 0;
    if bounds {
        let clients = rt.maintenance_clients();
        let valid = second.proof.clone();
        let mut cycle = valid.clone();
        cycle.epochs[1].transition = cycle.epochs[0].transition.clone();
        // Each repeated edge is independently authentic and canonically
        // encoded. Its predecessor is incompatible with the preceding edge.
        checked(w::AnchorProof::parse(&checked(cycle.encode())?))?;
        need(matches!(clients[2].activate(&cycle), Err(Error::Denied)))?;
        refusals += 1;
        let mut unauthorized = valid.clone();
        let edge = unauthorized.epochs[1]
            .transition
            .as_mut()
            .ok_or(Error::Invalid)?;
        edge.intent.target = 0;
        edge.intent.new.slots = [2, 0];
        checked(w::AnchorProof::parse(&checked(unauthorized.encode())?))?;
        need(matches!(
            clients[2].activate(&unauthorized),
            Err(Error::Denied)
        ))?;
        refusals += 1;
        need(matches!(
            clients[2].activate(&first_proof),
            Err(Error::Stale)
        ))?;
        refusals += 1;
        // Fork prevention is exercised by the actual signed contenders and
        // common-survivor CAS in T04.common_survivor_winner. This schedule's
        // authentic old first-link proof tests independently known staleness;
        // no valid competing full certificate is fabricated here.
        // The authenticated current generation is already the advertised
        // horizon. This typed policy refusal occurs before target enumeration.
        need(matches!(replace(rt, &valid, 2), Err(Error::Denied)))?;
        refusals += 1;
        clients[2].activate(&valid)?;
        clients[3].activate(&valid)?;
    }
    NativeChild::start(rt, restorer.endpoint(), "current", None)?.finish()?;
    need(restorer.discover()?.epochs.len() == 3)?;
    Ok(observation(
        if bounds {
            "arrangement.successor_ancestry_bound"
        } else {
            "recovery.original_bootstrap_two_links"
        },
        1,
        refusals,
        3,
        1,
        1,
    ))
}
struct Pause {
    listener: UnixListener,
    path: PathBuf,
}
struct Held {
    stream: UnixStream,
    id: [u8; 32],
}
impl Pause {
    fn new(path: PathBuf) -> Result<Self> {
        inside(&path)?;
        need(path.as_os_str().len() <= 100 && !path.exists())?;
        let listener = UnixListener::bind(&path).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(Self { listener, path })
    }
    fn wait(&self, child: &mut NativeChild, stage: Option<u8>) -> Result<Held> {
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(_) => return Err(Error::StorageUnavailable),
            }
            if let Some(status) = child
                .child
                .as_mut()
                .ok_or(Error::Invalid)?
                .try_wait()
                .map_err(|_| Error::StorageUnavailable)?
            {
                let retained = child.retain(status, false);
                child.child = None;
                retained?;
                return Err(Error::StorageUnavailable);
            }
            if Instant::now() >= deadline {
                return Err(Error::Busy);
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(30))))
            .map_err(|_| Error::StorageUnavailable)?;
        let tag: &[u8] = if stage.is_some() {
            b"PNDR-NATIVE-INTEGRATION-BARRIER-v1\n"
        } else {
            b"PNDR-S13-NATIVE-BARRIER-v1\n"
        };
        let mut raw = vec![0; tag.len() + if stage.is_some() { 33 } else { 0 }];
        stream
            .read_exact(&mut raw)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut tail = [0];
        need(
            stream
                .read(&mut tail)
                .map_err(|_| Error::StorageUnavailable)?
                == 0,
        )?;
        write(&self.path.with_extension("observed"), &raw)?;
        need(raw.starts_with(tag))?;
        let id = if let Some(stage) = stage {
            need(raw[tag.len()] == stage)?;
            raw[tag.len() + 1..]
                .try_into()
                .map_err(|_| Error::Invalid)?
        } else {
            [0; 32]
        };
        Ok(Held { stream, id })
    }
}
impl Drop for Pause {
    fn drop(&mut self) {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o777 == 0o600
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}
impl Held {
    fn release(mut self) -> Result<()> {
        self.stream
            .write_all(&[0])
            .and_then(|_| self.stream.shutdown(std::net::Shutdown::Write))
            .map_err(|_| Error::StorageUnavailable)
    }
}
fn returning_domain_controls(
    rt: &Runtime,
    slot: usize,
    proof: &w::AnchorProof,
    transition: &mc::Transition,
) -> Result<()> {
    use pndr_mailbox::{admission as a, protocol as p, publication as v};
    let now = u64::from_be_bytes(
        read(&rt.fixture.clock, 8)?
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let mut trust = directory(d::DirectoryTrust::new(
        rt.fixture.enrollment.network,
        rt.fixture.enrollment.directory_key,
    ))?;
    let anchor = checked(proof.verify(&rt.fixture.enrollment, &mut trust, now))?;
    let history = proof
        .epochs
        .last()
        .and_then(|epoch| epoch.history.last())
        .ok_or(Error::Invalid)?;
    let statement = v::wire::Statement::parse(&history.statement).map_err(|_| Error::Denied)?;
    stage(
        "RETURNING_OLD_FENCE",
        need(statement.kind == v::wire::FENCE && history.records.len() == 5),
    )?;
    let committed = v::wire::Committed::verify(
        anchor.pair(),
        statement,
        std::array::from_fn(|i| history.records[i].as_slice()),
    )
    .map_err(|_| Error::Denied)?;
    let domain = &rt.fixture.domains[slot];
    let local = anchor
        .pair()
        .domains
        .iter()
        .position(|member| member.service == rt.fixture.enrollment.domains[slot].service)
        .ok_or(Error::Invalid)?;
    let object = committed.statement().closure[local]
        .members
        .first()
        .ok_or(Error::MissingObject)?[..32]
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let client = &rt.discovery_clients()[slot];
    let fetch = || -> Result<(Vec<u8>, Vec<u8>)> {
        let query = l::random()?;
        let frame = p::request(2, domain.catalog.read(), query, object, &[])?;
        let raw = client.exchange(&frame)?;
        let (receipt, bytes) = p::verify_get(
            &raw,
            &query,
            domain.catalog.namespace(),
            &object,
            domain.catalog.pin(),
            &Metrics::default(),
        )?;
        Ok((receipt.bytes().to_vec(), bytes))
    };
    let retained = stage("RETURNING_GET_BEFORE", fetch())?;
    let audit = || m::Audit13::parse(&client.call(m::AUDIT, &[])?);

    // The original ACTIVE marker already bars raw legacy admission. A returned
    // actor has not yet learned its removal from the selected arrangement.
    let before = audit()?;
    let stage_id = domain.puts.first().ok_or(Error::Invalid)?.grant().id;
    let reserve = domain
        .permissions
        .iter()
        .find(|cap| cap.fields().right == 1 && cap.fields().stage == stage_id)
        .ok_or(Error::Invalid)?;
    let request = l::random()?;
    let body = a::reserve_body(
        l::random()?,
        u32::try_from(retained.1.len()).map_err(|_| Error::Invalid)?,
        p::hash(&retained.1, &Metrics::default()),
        now.checked_add(30).ok_or(Error::Invalid)?,
    );
    let frame = a::request(1, reserve, request, &body)?;
    let raw = client.exchange(&frame)?;
    // The legacy S10 parser deliberately accepts status codes 1..8 only.
    // Check the complete actual Stale response instead of accepting its
    // generic Invalid decoding: exact framing, operation, query and no body.
    let mut expected = 43u32.to_be_bytes().to_vec();
    expected.extend(b"PNDRS10R\x01");
    expected.push(1);
    expected.push(Error::Stale as u8);
    expected.extend(request);
    stage(
        "RETURNING_LEGACY_STALE",
        need(raw.as_slice() == expected.as_slice()),
    )?;
    let after = stage("RETURNING_LEGACY_AUDIT_RPC", audit())?;
    stage("RETURNING_LEGACY_AUDIT", need(before == after))?;

    // Deliver the real transition through authenticated maintenance. Only this
    // actor's durable DRAIN revokes its local versioned writer issuance; global
    // currentness was already protected by the common survivor and native pair.
    let mut body = Vec::new();
    l::blob(&mut body, &checked(transition.package.intent.encode())?)?;
    l::blob(&mut body, &checked(proof.encode())?)?;
    let raw = stage(
        "RETURNING_DRAIN_RPC",
        rt.maintenance_clients()[slot].call(m::DRAIN, &body),
    )?;
    let view = stage(
        "RETURNING_DRAIN_VIEW",
        m::RetirementView::parse(&raw, &rt.fixture.enrollment),
    )?;
    stage(
        "RETURNING_DRAIN_CONTEXT",
        need(
            checked(view.intent.identity())? == checked(transition.package.intent.identity())?
                && view.inventory.source as usize == slot
                && view
                    .inventory
                    .items
                    .iter()
                    .any(|entry| entry.kind == w::OBJECT && entry.key == object),
        ),
    )?;
    let drained = stage("RETURNING_DRAIN_AUDIT", audit())?;
    let query = l::random()?;
    let frame = v::request(
        v::WRITER,
        &domain.credentials.recovery,
        query,
        &v::writer_body(&committed)?,
    )?;
    let raw = client.exchange(&frame)?;
    stage(
        "RETURNING_OLD_WRITER_STALE",
        need(matches!(
            v::response_body(&raw, v::WRITER, &query),
            Err(Error::Stale)
        )),
    )?;
    let after = stage("RETURNING_OLD_WRITER_AUDIT_RPC", audit())?;
    stage("RETURNING_OLD_WRITER_AUDIT", need(drained == after))?;
    let after = stage("RETURNING_GET_AFTER", fetch())?;
    stage("RETURNING_RETAINED_GET", need(retained == after))
}
fn prechecked(rt: &mut Runtime, returning: Option<usize>) -> Result<Observation> {
    let pause = Pause::new(rt.work.join("p.sock"))?;
    let mut old = NativeChild::start(
        rt,
        rt.coordinator.endpoint(),
        "refused_current",
        Some(&pause.path),
    )?;
    let held = pause.wait(&mut old, None)?;
    // Runtime creation and genuine native currentness checks already completed.
    // This precheck cannot survive the later provider mutation barrier.
    let proof = rt.current_proof()?;
    let survivor = match returning {
        Some(slot) => {
            let exit = rt.services.stop(slot, false)?;
            need(exit == 0)?;
            (1 - slot) as u8
        }
        None => 1,
    };
    let transition = replace(rt, &proof, survivor)?;
    let restorer = fresh_actor(rt, "r")?;
    NativeChild::start(rt, restorer.endpoint(), "current", None)?.finish()?;
    if let Some(slot) = returning {
        rt.services.restart(slot, &rt.fixture.clock)?;
        returning_domain_controls(rt, slot, &proof, &transition)?;
    }
    held.release()?;
    old.finish()?;
    Ok(observation(
        if returning.is_some() {
            "native.stale_arrangement_writer"
        } else {
            "native.publication_materialization_barrier"
        },
        1,
        if returning.is_some() { 3 } else { 1 },
        u64::from(returning.is_some()),
        1,
        1,
    ))
}
fn boundary_race(rt: &mut Runtime, committed: bool) -> Result<Observation> {
    let pause = Pause::new(rt.work.join("p.sock"))?;
    rt.coordinator
        .set_pause(Some(pause.path.clone()), if committed { 1 } else { 2 })?;
    let mut old = NativeChild::start(
        rt,
        rt.coordinator.endpoint(),
        if committed {
            "historical_after_materialize"
        } else {
            "refused_publish"
        },
        None,
    )?;
    let held = stage(
        "WAIT_BARRIER",
        pause.wait(&mut old, Some(if committed { 4 } else { 5 })),
    )?;
    let mut recovery = fresh_actor(rt, "r")?;
    if !committed {
        // A real owner RECOVERY request resolves exactly this genuine pending
        // A/B preparation. No timeout, directory generation, fixture state or
        // survivor vote supplies the absent issuer's decision.
        let response = stage("OWNER_ABORT", recovery.call(16, &held.id))?;
        let proof = stage("DISCOVER_ABORT", recovery.discover())?;
        let pair = proof
            .epochs
            .last()
            .and_then(|e| e.history.last())
            .ok_or(Error::Invalid)?;
        let statement = pndr_mailbox::publication::wire::Statement::parse(&pair.statement)
            .map_err(|_| Error::Denied)?;
        need(statement.identity().map_err(|_| Error::Denied)? == held.id && !response.is_empty())?;
        let original_pair = checked(
            checked(w::Arrangement::genesis(&rt.fixture.enrollment))?.pair(&rt.fixture.enrollment),
        )?;
        let phases = pair
            .records
            .iter()
            .map(|raw| {
                pndr_mailbox::publication::wire::Record::parse(raw, &original_pair)
                    .map_err(|_| Error::Denied)
            })
            .collect::<Result<Vec<_>>>()?;
        need(
            phases
                .iter()
                .any(|r| r.fields().phase == pndr_mailbox::publication::wire::SETTLED_ABORT),
        )?;
    }
    let proof = stage("DISCOVER_BEFORE_REPLACE", recovery.discover())?;
    stage("REPLACE", replace(rt, &proof, 1))?;
    // Release promptly after durable selection; a historical COMMIT is locally
    // materialized once, whereas undecided prepared work cannot become COMMIT.
    stage("RELEASE", held.release())?;
    stage("FINISH_OLD", old.finish())?;
    // The retained prepared/committed candidate already consumes the second
    // finite packed version. Genuine recovery + current owner FENCE + protected
    // reopen is the positive control; do not invent a third packed mutation.
    stage(
        "RECOVERY_POSITIVE",
        (|| NativeChild::start(rt, recovery.endpoint(), "initialized", None)?.finish())(),
    )?;
    Ok(observation(
        "native.publication_materialization_barrier",
        if committed { 2 } else { 1 },
        1,
        0,
        if committed { 1 } else { 0 },
        1,
    ))
}
pub fn run(schedule: &str, rt: &mut Runtime) -> Result<Observation> {
    match schedule {
        "T06.original_kit_A_absent/main" => loss(rt, 0),
        "T06.original_kit_B_absent/main" => loss(rt, 1),
        "T06.two_migrations/main" => two_migrations(rt, false),
        "T06.link_bounds_and_rollback/main" => two_migrations(rt, true),
        "T08.returning_old_domain/old_A_returns" => prechecked(rt, Some(0)),
        "T08.returning_old_domain/old_B_returns" => prechecked(rt, Some(1)),
        "T08.native_publication_races/precheck_before_freeze" => prechecked(rt, None),
        "T08.native_publication_races/prepared_at_barrier" => boundary_race(rt, false),
        "T08.native_publication_races/committed_before_cutover" => boundary_race(rt, true),
        _ => Err(Error::Denied),
    }
}
