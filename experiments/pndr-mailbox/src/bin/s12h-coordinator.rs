//! Durable owner-local coordinator. Plan PNDRS12C\x01, socket, pair, workdir,
//! original native160, original backend, original kit, owner executable,
//! owner-state, local-backend(optional empty blob), writer carrier(optional),
//! logical clock. All paths are u32BE UTF8 blobs. Recovery leaves both optional
//! paths empty and uses only newly recovered owner-state, original scopes.
//! Optional tail PNDRS12O\x01: native-worker executable blob, pause-endpoint
//! optional path blob, pause-mask:u8: bits0..3 stages4..7 respectively:
//! before-materialize hook, bothPREPARE, Adecision, Asettle/before reply.
//! Stages6/7 are v2 publication effects, never legacy P3 SELECT evidence.
use pndr_mailbox::{
    Error, Metrics, Result, admission as a, catalog as c, journal as j, laboratory as l,
    protocol as p, publication as v,
};
use std::{
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use v::wire as w;
use zeroize::Zeroizing;
const QUERY: &[u8] = b"PNDR-NATIVE-COORD-v1\n";
const RESPONSE: &[u8] = b"PNDR-NATIVE-COORD-RESULT-v1\n";
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
fn checked<T>(r: w::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Invalid)
}
fn hex_id(id: &p::Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}
fn immutable_executable_hash(path: &Path) -> Result<p::Id> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let metadata = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    l::need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o222 == 0
            && metadata.len() <= 1073741824,
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|_| Error::StorageUnavailable)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finalize().into())
}
// Retain actual wait status before callers interpret success or parse output.
fn child_exit_success(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDR-CHILD-EXIT-v1\n")?;
    let status = i32::from_be_bytes(r.array()?);
    let _elapsed_ms = u64::from_be_bytes(r.array()?);
    let timed_out = r.byte()?;
    r.end()?;
    l::need(status == 0 && timed_out == 0)
}
fn bounded_child(
    command: &mut std::process::Command,
    seconds: u64,
    receipt: &Path,
) -> Result<Vec<u8>> {
    use std::os::unix::process::ExitStatusExt;
    let started = std::time::Instant::now();
    let mut child = command.spawn().map_err(|_| Error::StorageUnavailable)?;
    let deadline = started + std::time::Duration::from_secs(seconds);
    let (status, timed_out) = loop {
        match child.try_wait().map_err(|_| Error::StorageUnavailable)? {
            Some(status) => break (status, false),
            None if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25))
            }
            None => {
                child.kill().map_err(|_| Error::StorageUnavailable)?;
                break (child.wait().map_err(|_| Error::StorageUnavailable)?, true);
            }
        }
    };
    let mut raw = b"PNDR-CHILD-EXIT-v1\n".to_vec();
    raw.extend(status.into_raw().to_be_bytes());
    raw.extend(
        u64::try_from(started.elapsed().as_millis())
            .map_err(|_| Error::Busy)?
            .to_be_bytes(),
    );
    raw.push(u8::from(timed_out));
    l::write(receipt, &raw)?;
    if timed_out {
        return Err(Error::Busy);
    }
    child_exit_success(&raw)?;
    Ok(raw)
}
struct Service {
    endpoint: PathBuf,
    enrollment: j::Enrollment,
    catalog: c::Enrollment,
    read: j::Capability12,
    recovery: j::Capability12,
    writer: Option<j::Capability12>,
    puts: Vec<p::Capability>,
    funded: Vec<a::Permission>,
}
struct Coordinator {
    pair: w::Pair,
    services: [Service; 2],
    work: PathBuf,
    original: PathBuf,
    backend: PathBuf,
    kit: PathBuf,
    owner: PathBuf,
    state: PathBuf,
    local: Option<PathBuf>,
    clock: PathBuf,
    m: Metrics,
    serial: u64,
    native_worker: Option<PathBuf>,
    pause_endpoint: Option<PathBuf>,
    pause_mask: u8,
}
impl Coordinator {
    fn projected_controls(&self, dir: &Path, plain_bound: usize) -> Result<Vec<u64>> {
        let mut latest = None;
        for slot in 0..6 {
            let path = self.work.join(format!("control-log-{slot}"));
            if path.exists() {
                latest = Some(path);
            } else {
                break;
            }
        }
        let mut lengths = Vec::new();
        if let Some(path) = latest {
            let raw = l::read(&path, 400000)?;
            let mut r = l::Cursor::new(&raw);
            r.tag(b"PNDRS12T\x02")?;
            l::need(r.array::<160>()? == self.pair.original)?;
            let n = r.byte()?;
            l::need(n <= 6)?;
            for _ in 0..n {
                let cipher = r.blob(38980)?;
                l::need(!cipher.is_empty())?;
                lengths.push(cipher.len() as u64);
            }
            r.end()?;
        }
        let existing = dir.join("control-slot");
        if existing.exists() {
            let raw = l::read(&existing, 1)?;
            if let Some(slot) = raw.first() {
                if usize::from(*slot) < lengths.len() {
                    return Ok(lengths);
                }
            }
        }
        l::need(lengths.len() < 6 && plain_bound > 0 && plain_bound <= w::MAX_STATEMENT)?;
        lengths.push((17 + plain_bound + plain_bound.div_ceil(7000) * 1239) as u64);
        Ok(lengths)
    }
    fn audit_child(&self, plan: &Path, record: &Path) -> Result<()> {
        let plan_bytes = l::read(plan, 65536)?;
        l::inside(record)?;
        let executable = self.native_worker.as_ref().ok_or(Error::Denied)?;
        let worker_hash = immutable_executable_hash(executable)?;
        let recovered = self.work.join("recovered");
        let mut binding = b"PNDR-NATIVE-AUDIT-INVOCATION-v1\n".to_vec();
        binding.extend(self.pair.original);
        binding.extend(worker_hash);
        binding.extend(p::hash(&plan_bytes, &self.m));
        path_blob(&mut binding, record)?;
        for name in ["native-archive", "native-descriptor"] {
            binding.extend(p::hash(
                &l::read(&recovered.join(name), 4 * 1024 * 1024)?,
                &self.m,
            ));
        }
        let binding_id = p::hash(&binding, &self.m);
        let label = hex_id(&binding_id);
        let binding_path = self.work.join(format!("native-audit-binding-{label}"));
        let completion = self.work.join(format!("native-audit-exit-{label}"));
        let exit_receipt = self.work.join(format!("native-audit-process-{label}.exit"));
        if record.exists() {
            child_exit_success(&l::read(&exit_receipt, 64)?)?;
            l::need(l::read(&binding_path, 4096)?.as_slice() == binding)?;
            let mut expected = binding_id.to_vec();
            expected.extend(p::hash(&l::read(record, 1024)?, &self.m));
            l::need(l::read(&completion, 64)?.as_slice() == expected)?;
            return Ok(());
        }
        self.stable(&binding_path, &binding)?;
        use std::os::unix::fs::OpenOptionsExt;
        let ordinal = (0..16)
            .find(|n| !self.work.join(format!("native-audit-{n}.stdout")).exists())
            .ok_or(Error::Busy)?;
        let stdout = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.work.join(format!("native-audit-{ordinal}.stdout")))
            .map_err(|_| Error::StorageUnavailable)?;
        let stderr = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.work.join(format!("native-audit-{ordinal}.stderr")))
            .map_err(|_| Error::StorageUnavailable)?;
        let mut command = std::process::Command::new(executable);
        command
            .args([
                "pndr_integration::native_lifecycle_driver",
                "--exact",
                "--ignored",
                "--test-threads=1",
            ])
            .env("PNDR_S12H_INTEGRATION_PLAN", plan)
            .env("PNDR_S12H_AUDIT_ONLY", "1")
            .stdin(std::process::Stdio::null())
            .stdout(stdout)
            .stderr(stderr);
        bounded_child(&mut command, 600, &exit_receipt)?;
        l::need(immutable_executable_hash(executable)? == worker_hash)?;
        let mut completed = binding_id.to_vec();
        completed.extend(p::hash(&l::read(record, 1024)?, &self.m));
        self.stable(&completion, &completed)?;
        Ok(())
    }
    fn adopt_prepared(&mut self, audit_plan: &Path, audit_record: &Path) -> Result<v::Transaction> {
        l::need(self.local.is_none())?;
        let dir = self.work.join("recovered");
        let current = v::Transaction::parse(
            &l::read(&dir.join("current-transaction"), 32768)?,
            &self.pair,
        )?;
        certificate(&self.pair, &current)?;
        self.audit_child(audit_plan, audit_record)?;
        let raw = l::read(audit_record, 1024)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(b"PNDR-NATIVE-PREPARED-AUDITED-v1\n")?;
        l::need(
            r.array::<160>()? == self.pair.original
                && r.array::<32>()? == checked(self.pair.identity())?,
        )?;
        let current_descriptor = r.array::<32>()?;
        let current_archive = r.array::<32>()?;
        let candidate_descriptor = r.array::<32>()?;
        let candidate_archive = r.array::<32>()?;
        let current_head = r.array::<32>()?;
        let candidate_head = r.array::<32>()?;
        let current_private = r.array::<32>()?;
        let candidate_private = r.array::<32>()?;
        let current_generation = u64::from_be_bytes(r.array()?);
        let candidate_generation = u64::from_be_bytes(r.array()?);
        let current_height = u64::from_be_bytes(r.array()?);
        let candidate_height = u64::from_be_bytes(r.array()?);
        r.end()?;
        l::need(
            current_archive
                == p::hash(
                    &l::read(&dir.join("native-archive"), 4 * 1024 * 1024)?,
                    &self.m,
                )
                && current_descriptor
                    == p::hash(&l::read(&dir.join("native-descriptor"), 24576)?, &self.m)
                && current_archive == current.statement.native.archive_digest
                && current_head == current.statement.native.head
                && current_private == current.statement.native.private_manifest
                && current_generation.checked_add(1) == Some(candidate_generation)
                && current_height == candidate_height,
        )?;
        let mut statements = Vec::new();
        let mut selected = None;
        for ordinal in 0..6 {
            let candidate_dir = dir.join(format!("retained-{ordinal}"));
            let path = candidate_dir.join("statement");
            if !path.exists() {
                continue;
            }
            let statement = checked(w::Statement::parse(&l::read(&path, w::MAX_STATEMENT)?))?;
            l::need(statement.pair == checked(self.pair.identity())?)?;
            let already_committed = match self.get(0, checked(statement.identity())?) {
                Ok(tx) => tx.records.iter().any(|r| r.fields().phase == w::COMMIT),
                Err(Error::MissingObject) => false,
                Err(e) => return Err(e),
            };
            let differs = statement.native.archive_digest
                != current.statement.native.archive_digest
                || statement.closure[0].root != current.statement.closure[0].root;
            if !already_committed && differs {
                l::need(
                    selected.is_none()
                        && statement.native.archive_digest == candidate_archive
                        && statement.native.head == candidate_head
                        && statement.native.private_manifest == candidate_private
                        && statement.native.parent == current_head
                        && statement.native.public_record == current.statement.native.public_record
                        && p::hash(
                            &l::read(&candidate_dir.join("native-archive"), 4 * 1024 * 1024)?,
                            &self.m,
                        ) == candidate_archive
                        && p::hash(
                            &l::read(&candidate_dir.join("native-descriptor"), 24576)?,
                            &self.m,
                        ) == candidate_descriptor,
                )?;
                selected = Some((statement.clone(), candidate_dir));
            }
            statements.push(statement);
        }
        let (candidate, candidate_dir) = selected.ok_or(Error::Denied)?;
        let owner_record = dir.join("owner-adoption-audit");
        let owner_hash = immutable_executable_hash(&self.owner)?;
        let mut owner_binding = self.pair.original.to_vec();
        owner_binding.extend(owner_hash);
        owner_binding.extend(p::hash(&l::read(&dir.join("owner-data"), 100000)?, &self.m));
        owner_binding.extend(p::hash(
            &l::read(&candidate_dir.join("owner-data"), 100000)?,
            &self.m,
        ));
        self.stable(&dir.join("owner-adoption-binding"), &owner_binding)?;
        let mut fields = Vec::new();
        for path in [
            &self.backend,
            &self.kit,
            &dir.join("owner-data"),
            &candidate_dir.join("owner-data"),
            &owner_record,
        ] {
            path_blob(&mut fields, path)?;
        }
        if owner_record.exists() {
            let mut expected = p::hash(&owner_binding, &self.m).to_vec();
            expected.extend(p::hash(&l::read(&owner_record, 379)?, &self.m));
            child_exit_success(&l::read(&dir.join("owner-adoption-process.exit"), 64)?)?;
            l::need(l::read(&dir.join("owner-adoption-exit"), 64)?.as_slice() == expected)?;
        } else {
            let exit = self.owner(14, &fields)?;
            self.stable(&dir.join("owner-adoption-process.exit"), &exit)?;
            l::need(immutable_executable_hash(&self.owner)? == owner_hash)?;
            let mut completed = p::hash(&owner_binding, &self.m).to_vec();
            completed.extend(p::hash(&l::read(&owner_record, 379)?, &self.m));
            self.stable(&dir.join("owner-adoption-exit"), &completed)?;
        }
        let raw = l::read(&owner_record, 379)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(b"PNDRS12A\x01")?;
        l::need(
            r.array::<160>()? == self.pair.original
                && r.array::<32>()? == p::hash(&l::read(&dir.join("owner-data"), 100000)?, &self.m)
                && r.array::<32>()?
                    == p::hash(
                        &l::read(&candidate_dir.join("owner-data"), 100000)?,
                        &self.m,
                    )
                && r.array::<32>()? == current_descriptor
                && r.array::<32>()? == candidate_descriptor
                && r.array::<32>()? == current_archive
                && r.array::<32>()? == candidate_archive,
        )?;
        let a = u64::from_be_bytes(r.array()?);
        let b = u64::from_be_bytes(r.array()?);
        let ac = r.byte()?;
        let bc = r.byte()?;
        r.end()?;
        l::need(a > 0 && b >= a && ac > 0 && bc >= ac)?;
        self.stable(
            &dir.join("native-adoption-audit"),
            &l::read(audit_record, 1024)?,
        )?;
        let adopted = self.work.join("adopted-publication/statement");
        if adopted.exists() {
            let saved = checked(w::Statement::parse(&l::read(&adopted, w::MAX_STATEMENT)?))?;
            l::need(saved.native == candidate.native)?;
            let fence_statement = checked(w::Statement::parse(&l::read(
                &self.work.join("recovery-fence/statement"),
                w::MAX_STATEMENT,
            )?))?;
            let fence = self.get(0, checked(fence_statement.identity())?)?;
            let proof = certificate(&self.pair, &fence)?;
            self.install_writer(&proof)?;
            self.state = candidate_dir.join("owner-data");
            let tx = self.reconcile(&saved, false)?;
            certificate(&self.pair, &tx)?;
            return Ok(tx);
        }
        // Only these exact worker-audited objects may survive an abort. No
        // undecided obligation is discarded to revive an older native state.
        for statement in &statements {
            match self.get(0, checked(statement.identity())?) {
                Ok(tx) if !tx.records.iter().any(|r| r.fields().phase == w::COMMIT) => {
                    self.reconcile(statement, true)?;
                }
                Ok(_) => (),
                Err(Error::MissingObject) => (),
                Err(e) => return Err(e),
            }
        }
        let refreshed = self.current()?;
        certificate(&self.pair, &refreshed)?;
        l::need(
            refreshed.statement.native.head == current_head
                || refreshed.statement.native.head == candidate_head,
        )?;
        let union = union_closure(&refreshed.statement, &statements)?;
        let fenced = self.fence(&refreshed, Some(&union))?;
        self.state = candidate_dir.join("owner-data");
        if fenced.statement.native.head == candidate_head {
            return Ok(fenced);
        }
        self.publish_adopted(&candidate, &fenced)
    }
    fn publish_adopted(
        &mut self,
        candidate: &w::Statement,
        fenced: &v::Transaction,
    ) -> Result<v::Transaction> {
        let dir = self.work.join("adopted-publication");
        if !dir.exists() {
            std::fs::create_dir(&dir).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let saved = dir.join("statement");
        if saved.exists() {
            let statement = checked(w::Statement::parse(&l::read(&saved, w::MAX_STATEMENT)?))?;
            l::need(statement.native == candidate.native)?;
            let tx = self.reconcile(&statement, false)?;
            certificate(&self.pair, &tx)?;
            return Ok(tx);
        }
        let mut closure = fenced.statement.closure.clone();
        for i in 0..2 {
            closure[i].root = candidate.closure[i].root;
            let prefix = self.catalog(i)?;
            let mut control_length = 38980;
            if dir.join("control-slot").exists() {
                let raw = l::read(&dir.join("control-slot"), 1)?;
                let slot = *raw.first().ok_or(Error::Invalid)?;
                let cipher = dir.join(format!("control-{slot}.cipher"));
                if cipher.exists() {
                    control_length = l::read(&cipher, 38980)?.len() as u32;
                }
            }
            let planned = self.proposed_set(&dir, i, 0, 2, vec![control_length])?;
            l::schedule_preflight(&prefix, std::slice::from_ref(&planned), 1)?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&planned.0);
            reference[32..].copy_from_slice(&planned.1);
            closure[i].sets.push(reference);
        }
        let writer = self.services[0]
            .writer
            .as_ref()
            .ok_or(Error::Denied)?
            .fields();
        let mut statement = w::Statement {
            pair: checked(self.pair.identity())?,
            request: self.id(&dir.join("publication-request"))?,
            kind: w::PUBLISH,
            generation: writer.generation,
            session: writer.session,
            native: candidate.native.clone(),
            intents: [[0; 140]; 2],
            closure,
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let preimage = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
        let slot_path = dir.join("control-slot");
        if !slot_path.exists() {
            let slot = (0..6)
                .find(|s| !self.work.join(format!("control-log-{s}")).exists())
                .ok_or(Error::Busy)?;
            l::write(&slot_path, &[slot])?;
        }
        let raw = l::read(&slot_path, 1)?;
        let slot = *raw.first().ok_or(Error::Invalid)?;
        let cipher = self.control(&dir, slot, &preimage)?;
        let bytes = l::read(&cipher, 38980)?;
        for i in 0..2 {
            let association = self.deposit(&dir, i, 0, 2, &bytes)?;
            let reference = self.protect(&dir, i, 0, 2, std::slice::from_ref(&association))?;
            l::need(statement.closure[i].sets.last() == Some(&reference))?;
            statement.intents[i] = encode_association(&association);
            statement.closure[i].members.push(statement.intents[i]);
        }
        self.stable(&saved, &checked(statement.encode())?)?;
        let tx = self.reconcile(&statement, false)?;
        certificate(&self.pair, &tx)?;
        self.stable(&dir.join("committed"), &tx.encode()?)?;
        Ok(tx)
    }
    fn emit_scope(&self, name: &str, floors: [(u64, p::Id); 2]) -> Result<()> {
        let writers = self
            .services
            .iter()
            .map(|s| s.writer.as_ref().ok_or(Error::Denied))
            .collect::<Result<Vec<_>>>()?;
        let a = writers[0].fields();
        let b = writers[1].fields();
        l::need(
            a.right == j::WRITER
                && b.right == j::WRITER
                && a.generation == b.generation
                && a.session == b.session,
        )?;
        let mut raw = b"PNDR-S12H-WRITER-SCOPE-v1\n".to_vec();
        raw.extend(checked(self.pair.identity())?);
        raw.extend(a.generation.to_be_bytes());
        raw.extend(a.session);
        for (revision, cut) in floors {
            raw.extend(revision.to_be_bytes());
            raw.extend(cut);
        }
        self.stable(&self.work.join(name), &raw)?;
        self.stable(
            &self.work.join(format!("writer-scope-{}", a.generation)),
            &raw,
        )
    }
    fn proposed_set(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        lengths: Vec<u32>,
    ) -> Result<(p::Id, p::Id, Vec<u32>)> {
        let service = &self.services[i];
        let sponsor = service
            .funded
            .iter()
            .find(|c| c.fields().right == 2 && c.fields().stage == service.puts[slot].grant().id)
            .ok_or(Error::Denied)?;
        Ok((
            sponsor.fields().grant,
            self.id(&dir.join(format!("set-{i}-{batch}")))?,
            lengths,
        ))
    }
    fn pause(&self, stage: u8, id: p::Id, bootstrap: bool) -> Result<()> {
        let bit = match stage {
            4 => 1,
            5 => 2,
            6 => 4,
            7 => 8,
            _ => return Err(Error::Invalid),
        };
        if bootstrap || self.pause_mask & bit == 0 {
            return Ok(());
        }
        let done = self.work.join(format!("pause-{stage}.done"));
        if done.exists() {
            return Ok(());
        }
        let endpoint = self.pause_endpoint.as_ref().ok_or(Error::Invalid)?;
        l::inside(endpoint)?;
        pndr_mailbox::private_root(endpoint.parent().ok_or(Error::Denied)?)?;
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(endpoint).map_err(|_| Error::StorageUnavailable)?;
        l::need(
            meta.file_type().is_socket()
                && meta.uid() == unsafe { libc::geteuid() }
                && meta.mode() & 0o777 == 0o600,
        )?;
        let mut stream = UnixStream::connect(endpoint).map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(120)))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(120)))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .write_all(b"PNDR-NATIVE-INTEGRATION-BARRIER-v1\n")
            .and_then(|_| stream.write_all(&[stage]))
            .and_then(|_| stream.write_all(&id))
            .map_err(|_| Error::PersistenceUncertain)?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| Error::PersistenceUncertain)?;
        let mut ack = [1];
        let mut tail = [0];
        stream
            .read_exact(&mut ack)
            .map_err(|_| Error::PersistenceUncertain)?;
        l::need(
            ack == [0]
                && stream
                    .read(&mut tail)
                    .map_err(|_| Error::PersistenceUncertain)?
                    == 0,
        )?;
        self.stable(&done, &id)
    }
    /// One authenticated original domain can recover DATA while its peer is
    /// absent. This path never resolves, fences, mints or installs a writer.
    fn survivor(&mut self, provider: usize) -> Result<Vec<u8>> {
        l::need(
            provider < 2
                && self.local.is_none()
                && self.services.iter().all(|s| s.writer.is_none()),
        )?;
        let dir = self.work.join(format!("survivor-{provider}"));
        if !dir.exists() {
            std::fs::create_dir(&dir).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let challenge = l::random()?;
        let raw = self.call(
            provider,
            v::OBSERVE,
            &self.services[provider].read,
            challenge,
            &v::observe_body(0, checked(self.pair.identity())?),
        )?;
        let observation = v::Observation::parse(&raw, &self.pair)?;
        checked(w::Snapshot::verify(
            &observation.snapshot,
            &self.pair,
            challenge,
            provider as u8,
        ))?;
        let catalog = self.catalog(provider)?;
        let mut fetched = Vec::new();
        for (n, receipt) in catalog.objects().iter().enumerate() {
            let bytes = self.fetch(provider, receipt)?;
            self.stable(&dir.join(format!("object-{n:03}")), &bytes)?;
            fetched.push(bytes);
        }
        let mut slots = std::collections::BTreeSet::new();
        let mut restored = Vec::new();
        for (n, bytes) in fetched.iter().enumerate() {
            if !bytes.starts_with(b"PNDRS12V\x02") {
                continue;
            }
            l::need(bytes.len() >= 17 && bytes[10] == 4 && bytes[11] < 6)?;
            let slot = bytes[11];
            l::need(slots.insert(slot))?;
            let plain = dir.join(format!("intent-{slot}.plain"));
            if !plain.exists() {
                let mut fields = Vec::new();
                path_blob(&mut fields, &self.backend)?;
                fields.push(slot);
                path_blob(&mut fields, &dir.join(format!("object-{n:03}")))?;
                path_blob(&mut fields, &plain)?;
                self.owner(10, &fields)?;
            }
            let intent = checked(w::Intent::parse(&l::read(&plain, 32768)?))?;
            let statement = intent.template();
            l::need(statement.pair == checked(self.pair.identity())?)?;
            for member in &statement.closure[provider].members {
                let index = catalog
                    .objects()
                    .iter()
                    .position(|r| encode_association(&a::Association::from_receipt(r)) == *member)
                    .ok_or(Error::Denied)?;
                catalog.objects()[index].verify_bytes(&fetched[index], &self.m)?;
            }
            let candidate = dir.join(format!("candidate-{slot}"));
            self.restore_candidate(&candidate, statement, provider, &catalog, &fetched)?;
            restored.push((slot, statement.native.clone(), candidate));
        }
        l::need(!restored.is_empty())?;
        let mut result = b"PNDR-SURVIVOR-DATA-v1\n".to_vec();
        result.push(provider as u8);
        l::blob(&mut result, &raw)?;
        result.push(restored.len() as u8);
        for (slot, native, path) in restored {
            result.push(slot);
            result.extend(native.encode());
            path_blob(&mut result, &path)?;
        }
        self.stable(&dir.join("guarded-data"), b"ORIGINAL_SURVIVOR_DATA_ONLY\n")?;
        Ok(result)
    }
    fn fence(
        &mut self,
        current: &v::Transaction,
        retained: Option<&[w::Closure; 2]>,
    ) -> Result<v::Transaction> {
        let old = &current.statement;
        let dir = self.work.join("recovery-fence");
        if !dir.exists() {
            std::fs::create_dir(&dir).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let statement_path = dir.join("statement");
        if statement_path.exists() {
            let statement = checked(w::Statement::parse(&l::read(
                &statement_path,
                w::MAX_STATEMENT,
            )?))?;
            let tx = self.reconcile(&statement, false)?;
            let proof = certificate(&self.pair, &tx)?;
            self.install_writer(&proof)?;
            return Ok(tx);
        }
        certificate(&self.pair, current)?;
        let mut closure = retained.cloned().unwrap_or_else(|| old.closure.clone());
        let mut intent_batches = [0usize; 2];
        let mut expected = [[0; 112]; 2];
        let mut snapshots = Vec::new();
        let challenge = l::random()?;
        for i in 0..2 {
            let service = &self.services[i];
            let request = j::request(j::OBSERVE, &service.read, challenge, &[])?;
            let response = l::exchange(&service.endpoint, &request, j::MAX_WIRE)?;
            let raw = j::response_body(&response, j::OBSERVE, &challenge)?;
            let observation =
                j::Observation::verify(raw, &service.enrollment, &challenge, None, &self.m)?;
            let e = observation.expected();
            let mut bytes = e.revision.to_be_bytes().to_vec();
            bytes.extend(e.cut);
            bytes.extend(e.selected);
            bytes.extend(e.generation.to_be_bytes());
            bytes.extend(e.session);
            expected[i] = bytes.try_into().map_err(|_| Error::Invalid)?;
            let raw = self.call(
                i,
                v::OBSERVE,
                &service.read,
                challenge,
                &v::observe_body(0, checked(self.pair.identity())?),
            )?;
            let o = v::Observation::parse(&raw, &self.pair)?;
            snapshots.push(checked(w::Snapshot::verify(
                &o.snapshot,
                &self.pair,
                challenge,
                i as u8,
            ))?);
            let prefix = self.catalog(i)?;
            let now = self.now()?;
            let mut references = Vec::new();
            let mut covered = std::collections::BTreeSet::new();
            // Reuse exact currently valid original sets; expiry never erases
            // their lifetime charge or membership from the authenticated prefix.
            for reference in &closure[i].sets {
                if let Some(protected) = prefix.retained_sets().iter().find(|p| {
                    p.fields().original_grant == reference[..32]
                        && p.fields().original_request == reference[32..]
                        && p.current_at(now).is_ok()
                }) {
                    references.push(*reference);
                    for member in &protected.fields().members {
                        covered.insert(encode_association(member));
                    }
                }
            }
            let mut groups = std::collections::BTreeMap::<usize, Vec<a::Association>>::new();
            for member in &closure[i].members {
                if covered.contains(member) {
                    continue;
                }
                let association = decode_association(member)?;
                let slot = service
                    .puts
                    .iter()
                    .position(|cap| cap.grant().id == association.grant)
                    .ok_or(Error::Denied)?;
                groups.entry(slot).or_default().push(association);
            }
            let mut planned = Vec::new();
            let mut batches = Vec::new();
            let mut batch = 0;
            for (slot, members) in groups {
                for members in members.chunks(8) {
                    let proposal = self.proposed_set(
                        &dir,
                        i,
                        batch,
                        slot,
                        members.iter().map(|m| m.length).collect(),
                    )?;
                    planned.push(proposal);
                    batches.push((batch, slot, members.to_vec()));
                    batch += 1;
                }
            }
            let mut intent_length = 38980;
            let slot_file = dir.join("control-slot");
            if slot_file.exists() {
                let raw = l::read(&slot_file, 1)?;
                let slot = *raw.first().ok_or(Error::Invalid)?;
                let cipher = dir.join(format!("control-{slot}.cipher"));
                if cipher.exists() {
                    intent_length = l::read(&cipher, 38980)?.len() as u32;
                }
            }
            let intent = self.proposed_set(&dir, i, batch, 2, vec![intent_length])?;
            planned.push(intent.clone());
            l::need(references.len() + planned.len() <= w::MAX_SETS)?;
            l::schedule_preflight(&prefix, &planned, 1)?;
            for (batch, slot, members) in batches {
                references.push(self.protect(&dir, i, batch, slot, &members)?);
            }
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&intent.0);
            reference[32..].copy_from_slice(&intent.1);
            references.push(reference);
            intent_batches[i] = batch;
            closure[i].sets = references;
        }
        let snapshot = snapshots[0].fields();
        l::need(
            snapshot.head == old.native.head
                && snapshots[1].fields().head == snapshot.head
                && snapshots[1].fields().generation == snapshot.generation
                && snapshots[1].fields().session == snapshot.session,
        )?;
        let request = self.id(&dir.join("publication-request"))?;
        let next_session = self.id(&dir.join("next-session"))?;
        let next_grants = [
            self.id(&dir.join("next-grant-0"))?,
            self.id(&dir.join("next-grant-1"))?,
        ];
        let mut native = old.native.clone();
        native.parent = native.head;
        let mut statement = w::Statement {
            pair: checked(self.pair.identity())?,
            request,
            kind: w::FENCE,
            generation: snapshot.generation,
            session: snapshot.session,
            native,
            intents: [[0; 140]; 2],
            closure,
            expected,
            next_session,
            next_grants,
        };
        let preimage = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
        let slot_path = dir.join("control-slot");
        if !slot_path.exists() {
            let slot = (0..6)
                .find(|slot| !self.work.join(format!("control-log-{slot}")).exists())
                .ok_or(Error::Busy)?;
            l::write(&slot_path, &[slot])?;
        }
        let slot = l::read(&slot_path, 1)?;
        let slot = *slot.first().ok_or(Error::Invalid)?;
        let cipher = self.control(&dir, slot, &preimage)?;
        let bytes = l::read(&cipher, 38980)?;
        for i in 0..2 {
            let intent = self.deposit(&dir, i, 0, 2, &bytes)?;
            let batch = intent_batches[i];
            let reference = self.protect(&dir, i, batch, 2, std::slice::from_ref(&intent))?;
            l::need(statement.closure[i].sets.last() == Some(&reference))?;
            statement.intents[i] = encode_association(&intent);
            statement.closure[i].members.push(statement.intents[i]);
        }
        self.stable(&statement_path, &checked(statement.encode())?)?;
        let tx = self.reconcile(&statement, false)?;
        let proof = certificate(&self.pair, &tx)?;
        self.stable(&dir.join("committed"), &tx.encode()?)?;
        self.install_writer(&proof)?;
        Ok(tx)
    }
    fn install_writer(&mut self, proof: &w::Committed) -> Result<()> {
        // A writer credential is minted only after both exact FENCE effects
        // and Asettle. Neither a recovery capability nor a data capsule is one.
        for i in 0..2 {
            let saved = self.work.join(format!("recovered-writer-{i}"));
            let raw = if saved.exists() {
                l::read(&saved, j::CAP_LEN12)?.to_vec()
            } else {
                self.call(
                    i,
                    v::WRITER,
                    &self.services[i].recovery,
                    l::random()?,
                    &v::writer_body(proof)?,
                )?
            };
            let writer = j::Capability12::parse(&raw, &self.services[i].enrollment.pin, &self.m)?;
            l::need(
                *writer.fields()
                    == cap_fields(
                        &self.services[i].enrollment,
                        j::WRITER,
                        proof
                            .statement()
                            .generation
                            .checked_add(1)
                            .ok_or(Error::Invalid)?,
                        proof.statement().next_session,
                        proof.statement().next_grants[i],
                    ),
            )?;
            self.stable(&self.work.join(format!("recovered-writer-{i}")), &raw)?;
            self.services[i].writer = Some(writer);
        }
        let mut floors = [(0, [0; 32]); 2];
        for record in proof.records() {
            let i = record.fields().domain as usize;
            if record.fields().revision > floors[i].0 {
                floors[i] = (record.fields().revision, record.identity());
            }
        }
        let generation = self.services[0]
            .writer
            .as_ref()
            .ok_or(Error::Denied)?
            .fields()
            .generation;
        self.emit_scope(&format!("recovered-writer-scope-{generation}"), floors)?;
        Ok(())
    }
    fn catalog(&self, i: usize) -> Result<c::VerifiedCatalogPrefix> {
        let service = &self.services[i];
        let e = &service.catalog;
        let challenge = l::random()?;
        let request = c::request(1, e.discover(), challenge, &[])?;
        let response = l::exchange(&service.endpoint, &request, c::MAX_RESPONSE11)?;
        let raw = c::response_body(&response, 1, &challenge)?;
        let head = c::Head::verify(raw, e, &challenge, &self.m)?;
        let mut verifier = c::Verifier::begin(e.clone(), raw, challenge, None, &self.m)
            .map_err(|_| Error::Denied)?;
        let mut offset = 0;
        while offset < head.count() {
            let query = l::random()?;
            let limit = e.discover().max_page();
            let request = c::request(2, e.discover(), query, &c::page_body(&head, offset, limit))?;
            let response = l::exchange(&service.endpoint, &request, c::MAX_RESPONSE11)?;
            let raw = c::response_body(&response, 2, &query)?;
            verifier
                .accept(raw, query, limit, &self.m)
                .map_err(|_| Error::Denied)?;
            offset = (offset + u64::from(limit)).min(head.count());
        }
        verifier.finish().map_err(|_| Error::Denied)
    }
    fn fetch(&self, i: usize, receipt: &p::Receipt) -> Result<Vec<u8>> {
        let service = &self.services[i];
        let query = l::random()?;
        let request = p::request(
            2,
            service.catalog.read(),
            query,
            receipt.fields().object,
            &[],
        )?;
        let response = l::exchange(&service.endpoint, &request, p::MAX_RESPONSE)?;
        let (actual, bytes) = p::verify_get(
            &response,
            &query,
            service.catalog.namespace(),
            &receipt.fields().object,
            service.catalog.pin(),
            &self.m,
        )?;
        l::need(actual.bytes() == receipt.bytes())?;
        Ok(bytes)
    }
    /// Fresh recovery consults both complete original-kit catalogs. It opens
    /// every retained owner-authenticated intent before resolving or fencing.
    fn recover(&mut self) -> Result<v::Transaction> {
        l::need(self.local.is_none() && self.services.iter().all(|s| s.writer.is_none()))?;
        let dir = self.work.join("recovered");
        if !dir.exists() {
            std::fs::create_dir(&dir).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let catalogs = [self.catalog(0)?, self.catalog(1)?];
        let mut fetched: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
        for i in 0..2 {
            for (n, receipt) in catalogs[i].objects().iter().enumerate() {
                let bytes = self.fetch(i, receipt)?;
                self.stable(&dir.join(format!("object-{i}-{n:03}")), &bytes)?;
                fetched[i].push(bytes);
            }
        }
        let mut controls = std::collections::BTreeMap::new();
        let mut retained = Vec::new();
        for (n, bytes) in fetched[0].iter().enumerate() {
            if !bytes.starts_with(b"PNDRS12V\x02") {
                continue;
            }
            l::need(bytes.len() >= 17 && bytes[10] == 4 && bytes[11] < 6)?;
            let slot = bytes[11];
            l::need(controls.insert(slot, bytes.clone()).is_none())?;
            let cipher = dir.join(format!("object-0-{n:03}"));
            let plain = dir.join(format!("intent-{slot}.plain"));
            if !plain.exists() {
                let mut fields = Vec::new();
                path_blob(&mut fields, &self.backend)?;
                fields.push(slot);
                path_blob(&mut fields, &cipher)?;
                path_blob(&mut fields, &plain)?;
                self.owner(10, &fields)?;
            }
            let intent = checked(w::Intent::parse(&l::read(&plain, 32768)?))?;
            let digest = p::hash(bytes, &self.m);
            let mut associations = [[0; 140]; 2];
            for i in 0..2 {
                let matching = catalogs[i]
                    .objects()
                    .iter()
                    .filter(|r| {
                        r.fields().digest == digest && r.fields().length == bytes.len() as u32
                    })
                    .collect::<Vec<_>>();
                l::need(matching.len() == 1)?;
                associations[i] = encode_association(&a::Association::from_receipt(matching[0]));
            }
            let statement = checked(intent.finish(associations))?;
            l::need(statement.pair == checked(self.pair.identity())?)?;
            // Validate the full intent's exact object closure against actual
            // catalog associations and fetched ciphertext bytes in each domain.
            for i in 0..2 {
                for member in &statement.closure[i].members {
                    let matching = catalogs[i]
                        .objects()
                        .iter()
                        .enumerate()
                        .find(|(_, r)| {
                            encode_association(&a::Association::from_receipt(r)) == *member
                        })
                        .ok_or(Error::Denied)?;
                    matching.1.verify_bytes(&fetched[i][matching.0], &self.m)?;
                }
            }
            let id = checked(statement.identity())?;
            match self.get(0, id) {
                Ok(tx) => {
                    l::need(checked(tx.statement.encode())? == checked(statement.encode())?)?;
                    // A signed decision can be completed exactly. An undecided
                    // native candidate remains an obligation until native
                    // semantic preservation and ancestry have been proved.
                    if tx
                        .records
                        .iter()
                        .any(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT))
                    {
                        self.reconcile(&statement, true)?;
                    }
                    let selected = tx.records.iter().any(|r| r.fields().phase == w::COMMIT);
                    retained.push((statement, selected));
                }
                Err(Error::MissingObject) => retained.push((statement, false)),
                Err(e) => return Err(e),
            }
        }
        // Reconstruct the actual authenticated log needed for additive slots;
        // no retained source-device state or pointer supplies these bytes.
        let mut log = b"PNDRS12T\x02".to_vec();
        log.extend(self.pair.original);
        log.push(0);
        for slot in 0..controls.len() {
            let cipher = controls.get(&(slot as u8)).ok_or(Error::Denied)?;
            l::blob(&mut log, cipher)?;
            log[169] = (slot + 1) as u8;
            self.stable(&self.work.join(format!("control-log-{slot}")), &log)?;
        }
        let current = self.current()?;
        certificate(&self.pair, &current)?;
        self.stable(&dir.join("current-transaction"), &current.encode()?)?;
        let (_, _, owner_data) =
            self.restore_candidate(&dir, &current.statement, 0, &catalogs[0], &fetched[0])?;
        let mut unknown = false;
        for (ordinal, (statement, selected)) in retained.iter().enumerate() {
            let candidate_dir = dir.join(format!("retained-{ordinal}"));
            self.restore_candidate(&candidate_dir, statement, 0, &catalogs[0], &fetched[0])?;
            self.stable(
                &candidate_dir.join("statement"),
                &checked(statement.encode())?,
            )?;
            if !selected
                && (statement.native.archive_digest != current.statement.native.archive_digest
                    || statement.native.archive_length != current.statement.native.archive_length
                    || statement.closure[0].root != current.statement.closure[0].root)
            {
                unknown = true;
            }
        }
        if unknown {
            self.stable(
                &dir.join("unresolved-native-obligations"),
                b"NATIVE_SEMANTIC_ADOPTION_REQUIRED\n",
            )?;
            return Err(Error::Busy);
        }
        let statements = retained.iter().map(|(s, _)| s.clone()).collect::<Vec<_>>();
        for (statement, selected) in &retained {
            if !selected {
                match self.get(0, checked(statement.identity())?) {
                    Ok(_) => {
                        self.reconcile(statement, true)?;
                    }
                    Err(Error::MissingObject) => (),
                    Err(e) => return Err(e),
                }
            }
        }
        self.state = owner_data;
        let union = union_closure(&current.statement, &statements)?;
        self.fence(&current, Some(&union))
    }
    fn restore_candidate(
        &mut self,
        dir: &Path,
        s: &w::Statement,
        provider: usize,
        catalog: &c::VerifiedCatalogPrefix,
        fetched: &[Vec<u8>],
    ) -> Result<(PathBuf, PathBuf, PathBuf)> {
        if !dir.exists() {
            std::fs::create_dir(dir).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let start = s.closure[provider]
            .members
            .iter()
            .position(|m| *m == s.closure[provider].root)
            .ok_or(Error::Denied)?
            .checked_sub(23)
            .ok_or(Error::Denied)?;
        let content = dir.join("content");
        if !content.exists() {
            std::fs::create_dir(&content).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&content, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let mut associations = b"PNDRS12Y\x01".to_vec();
        associations.push(if start == 0 { 0 } else { 1 });
        for n in 0..23 {
            for i in 0..2 {
                let member = *s.closure[i].members.get(start + n).ok_or(Error::Denied)?;
                associations.extend(member);
                if i == provider {
                    let index = catalog
                        .objects()
                        .iter()
                        .position(|r| {
                            encode_association(&a::Association::from_receipt(r)) == member
                        })
                        .ok_or(Error::Denied)?;
                    self.stable(&content.join(format!("content-{n:02}")), &fetched[index])?;
                }
            }
        }
        self.stable(&dir.join("associations"), &associations)?;
        let root = s.closure[provider].root;
        let index = catalog
            .objects()
            .iter()
            .position(|r| encode_association(&a::Association::from_receipt(r)) == root)
            .ok_or(Error::Denied)?;
        self.stable(&dir.join("root"), &fetched[index])?;
        let archive = dir.join("native-archive");
        let descriptor = dir.join("native-descriptor");
        let owner_data = dir.join("owner-data");
        if !owner_data.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.backend,
                &self.kit,
                &dir.join("root"),
                &content,
                &dir.join("associations"),
            ] {
                path_blob(&mut fields, path)?;
            }
            fields.push(provider as u8);
            for path in [&archive, &descriptor, &owner_data] {
                path_blob(&mut fields, path)?;
            }
            self.owner(5, &fields)?;
        }
        l::need(
            l::read(&archive, 4 * 1024 * 1024)?.len() as u64 == s.native.archive_length
                && p::hash(&l::read(&archive, 4 * 1024 * 1024)?, &self.m)
                    == s.native.archive_digest,
        )?;
        Ok((archive, descriptor, owner_data))
    }
    fn stable(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        if !path.exists() {
            l::write(path, bytes)?;
        }
        l::need(l::read(path, 6 * 1024 * 1024)?.as_slice() == bytes)
    }
    fn id(&self, path: &Path) -> Result<p::Id> {
        if !path.exists() {
            l::write(path, &l::random()?)?;
        }
        l::read(path, 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)
    }
    fn now(&self) -> Result<u64> {
        let raw = l::read(&self.clock, 8)?;
        Ok(u64::from_be_bytes(
            raw.as_slice().try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn ten(&self, i: usize, op: u8, cap: &a::Permission, q: p::Id, body: &[u8]) -> Result<Vec<u8>> {
        let request = a::request(op, cap, q, body)?;
        let response = l::exchange(&self.services[i].endpoint, &request, 65536)?;
        Ok(a::response_body(&response, op, &q)?.to_vec())
    }
    fn deposit(
        &self,
        dir: &Path,
        i: usize,
        ordinal: usize,
        slot: usize,
        bytes: &[u8],
    ) -> Result<a::Association> {
        let receipt_path = dir.join(format!("receipt-{i}-{ordinal:02}"));
        let q = self.id(&dir.join(format!("request-{i}-{ordinal:02}")))?;
        let service = &self.services[i];
        let stage = service
            .funded
            .iter()
            .find(|c| c.fields().right == 1 && c.fields().grant == service.puts[slot].grant().id)
            .ok_or(Error::Denied)?;
        let receipt = if receipt_path.exists() {
            l::read(&receipt_path, p::RECEIPT_LEN)?.to_vec()
        } else {
            let time_path = dir.join(format!("admission-{i}-{ordinal:02}"));
            if !time_path.exists() {
                l::write(&time_path, &self.now()?.to_be_bytes())?;
            }
            let raw = l::read(&time_path, 8)?;
            let now = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
            let expiry = now.checked_add(40).ok_or(Error::Invalid)?;
            let digest = p::hash(bytes, &self.m);
            let fields = a::TicketFields {
                namespace: service.enrollment.namespace,
                account: service.enrollment.account,
                policy: service.enrollment.policy,
                stage: stage.fields().grant,
                request: q,
                object: q,
                digest,
                generation: 1,
                length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
                admitted_at: now,
                expires: expiry,
            };
            let ticket = a::Ticket::verify(
                &self.ten(
                    i,
                    1,
                    stage,
                    q,
                    &a::reserve_body(q, fields.length, digest, expiry),
                )?,
                &service.enrollment.pin,
                &fields,
                &self.m,
            )?;
            let mut body = ticket.bytes().to_vec();
            body.extend(bytes);
            let receipt = self.ten(i, 2, stage, q, &body)?;
            let verified = p::Receipt::verify(
                &receipt,
                &service.enrollment.pin,
                &service.enrollment.namespace,
                &q,
                &self.m,
            )?;
            verified.verify_bytes(bytes, &self.m)?;
            l::write(&receipt_path, &receipt)?;
            receipt
        };
        let verified = p::Receipt::verify(
            &receipt,
            &service.enrollment.pin,
            &service.enrollment.namespace,
            &q,
            &self.m,
        )?;
        verified.verify_bytes(bytes, &self.m)?;
        l::need(verified.fields().put_grant == service.puts[slot].grant().id)?;
        Ok(a::Association::from_receipt(&verified))
    }
    fn protect(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        members: &[a::Association],
    ) -> Result<[u8; 64]> {
        let service = &self.services[i];
        let sponsor = service
            .funded
            .iter()
            .find(|c| c.fields().right == 2 && c.fields().stage == service.puts[slot].grant().id)
            .ok_or(Error::Denied)?;
        let q = self.id(&dir.join(format!("set-{i}-{batch}")))?;
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&sponsor.fields().grant);
        reference[32..].copy_from_slice(&q);
        let time = dir.join(format!("set-time-{i}-{batch}"));
        if !time.exists() {
            l::write(&time, &self.now()?.to_be_bytes())?;
        }
        let raw = l::read(&time, 8)?;
        let now = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
        let mut members = members.to_vec();
        members.sort_by_key(|m| m.object);
        let units = a::set_units(&members)?;
        let until = now
            .checked_add(80)
            .filter(|until| *until <= 1000)
            .ok_or(Error::Invalid)?;
        let fields = a::ProtectedFields {
            namespace: service.enrollment.namespace,
            account: service.enrollment.account,
            policy: service.enrollment.policy,
            original_grant: sponsor.fields().grant,
            original_request: q,
            operation_grant: sponsor.fields().grant,
            operation_request: q,
            previous: [0; 32],
            generation: 1,
            admitted_at: now,
            recorded_at: now,
            until,
            charge: a::cost(units, now, until)?,
            units,
            step: 0,
            members,
        };
        let prefix = self.catalog(i)?;
        l::schedule_preflight(
            &prefix,
            &[(
                sponsor.fields().grant,
                q,
                fields.members.iter().map(|m| m.length).collect(),
            )],
            0,
        )?;
        let response = self.ten(i, 3, sponsor, q, &a::protect_body(until, &fields.members)?)?;
        a::Protected::verify(&response, &service.enrollment.pin, &fields, &self.m)?;
        self.stable(&dir.join(format!("protected-{i}-{batch}")), &response)?;
        Ok(reference)
    }
    fn control(&mut self, dir: &Path, slot: u8, preimage: &[u8]) -> Result<PathBuf> {
        let plain = dir.join(format!("control-{slot}.plain"));
        let cipher = dir.join(format!("control-{slot}.cipher"));
        self.stable(&plain, preimage)?;
        if !cipher.exists() {
            let mut fields = Vec::new();
            path_blob(&mut fields, &self.backend)?;
            fields.push(slot);
            path_blob(&mut fields, &plain)?;
            let previous = if slot == 0 {
                None
            } else {
                Some(self.work.join(format!("control-log-{}", slot - 1)))
            };
            if let Some(previous) = previous {
                path_blob(&mut fields, &previous)?;
            } else {
                l::blob(&mut fields, &[])?;
            }
            path_blob(&mut fields, &self.work.join(format!("control-log-{slot}")))?;
            path_blob(&mut fields, &cipher)?;
            self.owner(9, &fields)?;
        }
        Ok(cipher)
    }
    fn publish(
        &mut self,
        binding: w::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<v::Transaction> {
        if self.services.iter().any(|service| service.writer.is_none()) {
            return Err(Error::Denied);
        }
        l::need(
            binding.archive_length == archive.len() as u64
                && binding.archive_digest == p::hash(archive, &self.m),
        )?;
        let mut version = None;
        for n in if self.local.is_some() { 0..2 } else { 1..2 } {
            let d = self.work.join(format!("version-{n}"));
            let marker = d.join("native-binding");
            if marker.exists() && l::read(&marker, 201)?.as_slice() == binding.encode() {
                version = Some(n);
                break;
            }
            if !d.exists() {
                version = Some(n);
                break;
            }
        }
        let version = version.ok_or(Error::Busy)?;
        let dir = self.work.join(format!("version-{version}"));
        if !dir.exists() {
            std::fs::create_dir(&dir).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        self.stable(&dir.join("native-binding"), &binding.encode())?;
        self.stable(&dir.join("native-descriptor"), descriptor)?;
        self.stable(&dir.join("native-archive"), archive)?;
        let statement_path = dir.join("statement");
        if statement_path.exists() {
            let statement = checked(w::Statement::parse(&l::read(
                &statement_path,
                w::MAX_STATEMENT,
            )?))?;
            l::need(statement.native == binding)?;
            let tx = self.reconcile(&statement, false)?;
            certificate(&self.pair, &tx)?;
            return Ok(tx);
        }
        let owner_state = if version == 0 && self.local.is_some() {
            self.state.clone()
        } else {
            let next = dir.join("owner-state");
            if !next.exists() {
                let mut fields = Vec::new();
                path_blob(&mut fields, &self.backend)?;
                if let Some(local) = &self.local {
                    path_blob(&mut fields, local)?;
                    path_blob(&mut fields, &self.state)?;
                    path_blob(&mut fields, &dir.join("native-descriptor"))?;
                    fields.push(1);
                    path_blob(&mut fields, &next)?;
                    self.owner(2, &fields)?;
                } else {
                    path_blob(&mut fields, &self.kit)?;
                    path_blob(&mut fields, &self.state)?;
                    path_blob(&mut fields, &dir.join("native-descriptor"))?;
                    path_blob(&mut fields, &next)?;
                    self.owner(11, &fields)?;
                }
            }
            next
        };
        let content = dir.join("content");
        if !content.exists() {
            std::fs::create_dir(&content).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(&content, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        let draft = dir.join("draft");
        if !draft.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.backend,
                &self.kit,
                &owner_state,
                &dir.join("native-descriptor"),
                &dir.join("native-archive"),
                &dir.join("native-binding"),
                &content,
                &draft,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.owner(3, &fields)?;
        }
        let mut lengths = Vec::new();
        for n in 0..version {
            let old = self.work.join(format!("version-{n}"));
            let mut row = Vec::new();
            if old.join("footprint").exists() {
                let raw = l::read(&old.join("footprint"), 192)?;
                let mut r = l::Cursor::new(&raw);
                for _ in 0..24 {
                    row.push(u64::from_be_bytes(r.array()?));
                }
                r.end()?;
            } else {
                l::need(self.local.is_none() && n == 0)?;
                let tx = self.current()?;
                certificate(&self.pair, &tx)?;
                let root = tx.statement.closure[0]
                    .members
                    .iter()
                    .position(|m| *m == tx.statement.closure[0].root)
                    .ok_or(Error::Denied)?;
                l::need(root == 23)?;
                for member in &tx.statement.closure[0].members[..24] {
                    row.push(u64::from(decode_association(member)?.length));
                }
            }
            lengths.push(row);
        }
        let mut row = Vec::new();
        for n in 0..23 {
            row.push(l::read(&content.join(format!("content-{n:02}")), 65536)?.len() as u64);
        }
        row.push(if dir.join("root").exists() {
            l::read(&dir.join("root"), 65536)?.len() as u64
        } else {
            65536
        });
        lengths.push(row);
        // Root sizes use their checked65536 upper bound before the first new
        // reservation. Every future large control slot is included now.
        let (previous_members, previous_sets) = if version == 0 {
            ([0usize; 2], [0usize; 2])
        } else {
            let tx = self.current()?;
            certificate(&self.pair, &tx)?;
            (
                [
                    tx.statement.closure[0].members.len(),
                    tx.statement.closure[1].members.len(),
                ],
                [
                    tx.statement.closure[0].sets.len(),
                    tx.statement.closure[1].sets.len(),
                ],
            )
        };
        let control_plain = intent_bound(
            [previous_members[0] + 24, previous_members[1] + 24],
            [previous_sets[0] + 4, previous_sets[1] + 4],
        )?;
        let control_lengths = self.projected_controls(&dir, control_plain)?;
        l::cumulative_preflight(&lengths, &control_lengths)?;
        let mut rows: [Vec<a::Association>; 2] = [Vec::new(), Vec::new()];
        let mut sets: [Vec<[u8; 64]>; 2] = [Vec::new(), Vec::new()];
        let batches: Vec<Vec<usize>> = if version == 0 {
            vec![
                (0..8).collect(),
                (15..23).collect(),
                (8..15).chain(std::iter::once(23)).collect(),
            ]
        } else {
            vec![(0..8).collect(), (8..16).collect(), (16..24).collect()]
        };
        for i in 0..2 {
            let prefix = self.catalog(i)?;
            let mut planned = Vec::new();
            for (batch, ordinals) in batches.iter().enumerate() {
                planned.push(
                    self.proposed_set(
                        &dir,
                        i,
                        batch,
                        grant_slot(version, ordinals[0]),
                        ordinals
                            .iter()
                            .map(|n| lengths[version][*n] as u32)
                            .collect(),
                    )?,
                );
            }
            let mut intent_length = 38980;
            let slot_file = dir.join("control-slot");
            if slot_file.exists() {
                let raw = l::read(&slot_file, 1)?;
                let slot = *raw.first().ok_or(Error::Invalid)?;
                let cipher = dir.join(format!("control-{slot}.cipher"));
                if cipher.exists() {
                    intent_length = l::read(&cipher, 38980)?.len() as u32;
                }
            }
            planned.push(self.proposed_set(&dir, i, 3, 2, vec![intent_length])?);
            let mut reservations = 0;
            for ordinal in 0..25 {
                let object = self.id(&dir.join(format!("request-{i}-{ordinal:02}")))?;
                if !prefix.objects().iter().any(|r| r.fields().object == object) {
                    reservations += 1;
                }
            }
            l::schedule_preflight(&prefix, &planned, reservations)?;
        }
        for i in 0..2 {
            let order: Vec<usize> = if version == 0 {
                (0..8).chain(15..23).chain(8..15).collect()
            } else {
                (0..23).collect()
            };
            let mut pending = vec![None; 23];
            for n in order {
                let bytes = l::read(&content.join(format!("content-{n:02}")), 65536)?;
                pending[n] = Some(self.deposit(&dir, i, n, grant_slot(version, n), &bytes)?);
                // Complete a full content batch as soon as it is materialized,
                // releasing the finite eight-object staging allowance.
                for (batch, ordinals) in batches[..2].iter().enumerate() {
                    if ordinals.last() == Some(&n) {
                        let members = ordinals
                            .iter()
                            .map(|n| pending[*n].clone().ok_or(Error::IntegrityFailure))
                            .collect::<Result<Vec<_>>>()?;
                        sets[i].push(self.protect(
                            &dir,
                            i,
                            batch,
                            grant_slot(version, n),
                            &members,
                        )?);
                    }
                }
            }
            rows[i] = pending
                .into_iter()
                .map(|r| r.ok_or(Error::IntegrityFailure))
                .collect::<Result<Vec<_>>>()?;
        }
        let assoc_path = dir.join("associations");
        let mut assoc = b"PNDRS12Y\x01".to_vec();
        assoc.push(version as u8);
        for n in 0..23 {
            for service in &rows {
                service[n].encode(&mut assoc);
            }
        }
        self.stable(&assoc_path, &assoc)?;
        let root = dir.join("root");
        if !root.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.backend,
                &self.kit,
                &draft,
                &content,
                &assoc_path,
                &root,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.owner(4, &fields)?;
        }
        let root_bytes = l::read(&root, 65536)?;
        lengths[version][23] = root_bytes.len() as u64;
        l::cumulative_preflight(&lengths, &control_lengths)?;
        let mut footprint = Vec::new();
        for n in &lengths[version] {
            footprint.extend(n.to_be_bytes());
        }
        self.stable(&dir.join("footprint"), &footprint)?;
        for i in 0..2 {
            rows[i].push(self.deposit(&dir, i, 23, grant_slot(version, 23), &root_bytes)?);
            let members = batches[2]
                .iter()
                .map(|n| rows[i][*n].clone())
                .collect::<Vec<_>>();
            sets[i].push(self.protect(&dir, i, 2, grant_slot(version, 23), &members)?);
        }
        let challenge = l::random()?;
        let floor = checked(self.pair.identity())?;
        let mut snapshots = Vec::new();
        for i in 0..2 {
            let raw = self.call(
                i,
                v::OBSERVE,
                &self.services[i].read,
                challenge,
                &v::observe_body(0, floor),
            )?;
            let o = v::Observation::parse(&raw, &self.pair)?;
            snapshots.push(checked(w::Snapshot::verify(
                &o.snapshot,
                &self.pair,
                challenge,
                i as u8,
            ))?);
        }
        let current = snapshots[0].fields();
        l::need(
            current.head == binding.parent
                && snapshots[1].fields().head == current.head
                && snapshots[1].fields().generation == current.generation
                && snapshots[1].fields().session == current.session,
        )?;
        let request = self.id(&dir.join("publication-request"))?;
        for i in 0..2 {
            let sponsor = self.services[i]
                .funded
                .iter()
                .find(|c| {
                    c.fields().right == 2 && c.fields().stage == self.services[i].puts[2].grant().id
                })
                .ok_or(Error::Denied)?;
            let q = self.id(&dir.join(format!("set-{i}-3")))?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&sponsor.fields().grant);
            reference[32..].copy_from_slice(&q);
            sets[i].push(reference);
        }
        let mut closures = Vec::new();
        for i in 0..2 {
            let mut members = Vec::new();
            let mut references = Vec::new();
            if version > 0 {
                let tx = self.current()?;
                certificate(&self.pair, &tx)?;
                members.extend(tx.statement.closure[i].members.iter().copied());
                references.extend(tx.statement.closure[i].sets.iter().copied());
            }
            members.extend(rows[i].iter().map(encode_association));
            references.extend(sets[i].clone());
            closures.push(w::Closure {
                root: encode_association(&rows[i][23]),
                members,
                sets: references,
            });
        }
        let mut statement = w::Statement {
            pair: checked(self.pair.identity())?,
            request,
            kind: w::PUBLISH,
            generation: current.generation,
            session: current.session,
            native: binding,
            intents: [[0; 140]; 2],
            closure: closures.try_into().map_err(|_| Error::Invalid)?,
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let preimage = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
        let slot_path = dir.join("control-slot");
        if !slot_path.exists() {
            let slot = (0..6)
                .find(|slot| !self.work.join(format!("control-log-{slot}")).exists())
                .ok_or(Error::Busy)?;
            l::write(&slot_path, &[slot])?;
        }
        let raw = l::read(&slot_path, 1)?;
        let slot = *raw.first().ok_or(Error::Invalid)?;
        l::need(slot < 6)?;
        let cipher = self.control(&dir, slot, &preimage)?;
        let bytes = l::read(&cipher, 38980)?;
        for i in 0..2 {
            let intent = self.deposit(&dir, i, 24, 2, &bytes)?;
            statement.intents[i] = encode_association(&intent);
            statement.closure[i].members.push(statement.intents[i]);
            rows[i].push(intent);
            self.protect(&dir, i, 3, 2, &rows[i][24..])?;
        }
        // Exact complete owner-authenticated intent and immutable statement are
        // durable before the first shared publication phase is dispatched.
        self.stable(&statement_path, &checked(statement.encode())?)?;
        let tx = self.reconcile(&statement, false)?;
        certificate(&self.pair, &tx)?;
        self.stable(&dir.join("committed"), &tx.encode()?)?;
        self.state = owner_state;
        Ok(tx)
    }
    fn owner(&mut self, role: u8, fields: &[u8]) -> Result<Vec<u8>> {
        let id = self.serial;
        self.serial = self.serial.checked_add(1).ok_or(Error::Busy)?;
        let plan = self.work.join(format!("owner-{id:04}.plan"));
        let mut raw = Zeroizing::new(b"PNDRS12X\x01".to_vec());
        raw.push(role);
        l::blob(
            &mut raw,
            self.original.to_str().ok_or(Error::Invalid)?.as_bytes(),
        )?;
        raw.extend(fields);
        l::write(&plan, &raw)?;
        use std::os::unix::fs::OpenOptionsExt;
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.work.join(format!("owner-{id:04}.stdout")))
            .map_err(|_| Error::StorageUnavailable)?;
        let err = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.work.join(format!("owner-{id:04}.stderr")))
            .map_err(|_| Error::StorageUnavailable)?;
        bounded_child(
            std::process::Command::new(&self.owner)
                .arg(plan)
                .stdin(std::process::Stdio::null())
                .stdout(out)
                .stderr(err),
            120,
            &self.work.join(format!("owner-{id:04}.exit")),
        )
    }
    fn call(
        &self,
        i: usize,
        op: u8,
        cap: &j::Capability12,
        q: p::Id,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let request = v::request(op, cap, q, body)?;
        let response = l::exchange(&self.services[i].endpoint, &request, v::MAX_WIRE)?;
        Ok(v::response_body(&response, op, &q)?.to_vec())
    }
    fn get(&self, i: usize, id: p::Id) -> Result<v::Transaction> {
        v::Transaction::parse(
            &self.call(i, v::GET, &self.services[i].read, id, &id)?,
            &self.pair,
        )
    }
    fn current(&self) -> Result<v::Transaction> {
        v::Transaction::parse(
            &self.call(0, v::CURRENT, &self.services[0].read, l::random()?, &[])?,
            &self.pair,
        )
    }
    fn observe(&self, challenge: p::Id, floors: [(u64, p::Id); 2]) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..2 {
            let result = self
                .call(
                    i,
                    v::OBSERVE,
                    &self.services[i].read,
                    challenge,
                    &v::observe_body(floors[i].0, floors[i].1),
                )
                .and_then(|raw| {
                    let observation = v::Observation::parse(&raw, &self.pair)?;
                    checked(w::Snapshot::verify(
                        &observation.snapshot,
                        &self.pair,
                        challenge,
                        i as u8,
                    ))?;
                    Ok(raw)
                });
            match result {
                Ok(raw) => {
                    out.push(0);
                    let _ = l::blob(&mut out, &raw);
                }
                Err(e) => {
                    out.push(status(e));
                    let _ = l::blob(&mut out, &[]);
                }
            }
        }
        out
    }
    fn barrier(&self, native: &w::NativeBinding) -> Result<()> {
        // Instrumentation only. The maintained native commit path already
        // obtained its permit and must perform its own final authority check.
        self.pause(4, native.command, native.command_kind == 3)
    }
    /// Every phase is retried only as the exact same retained statement. A lost
    /// response is reconciled from signed records rather than elapsed time.
    fn reconcile(&self, s: &w::Statement, abort: bool) -> Result<v::Transaction> {
        let id = checked(s.identity())?;
        let cap = |i: usize| -> Result<&j::Capability12> {
            if s.kind == w::FENCE {
                Ok(&self.services[i].recovery)
            } else {
                self.services[i].writer.as_ref().ok_or(Error::Denied)
            }
        };
        let record = |raw: Vec<u8>| checked(w::Record::parse(&raw, &self.pair));
        let a = match self.get(0, id) {
            Ok(tx) => tx
                .records
                .into_iter()
                .find(|r| r.fields().phase == w::PREPARED_A)
                .ok_or(Error::IntegrityFailure)?,
            Err(Error::MissingObject) => record(self.call(
                0,
                v::PREPARE,
                cap(0)?,
                s.request,
                &v::prepare_body(s, None)?,
            )?)?,
            Err(e) => return Err(e),
        };
        let retained = self.get(0, id)?;
        let new_decision = !retained
            .records
            .iter()
            .any(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT));
        let already_settled = retained
            .records
            .iter()
            .any(|r| matches!(r.fields().phase, w::SETTLED_COMMIT | w::SETTLED_ABORT));
        let decision = if let Some(d) = retained
            .records
            .into_iter()
            .find(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT))
        {
            d
        } else if abort {
            record(self.call(
                0,
                v::ABORT,
                &self.services[0].recovery,
                id,
                &v::decide_body(id, None),
            )?)?
        } else {
            let b = match self.get(1, id) {
                Ok(tx) => tx
                    .records
                    .into_iter()
                    .find(|r| r.fields().phase == w::PREPARED_B)
                    .ok_or(Error::ImmutableConflict)?,
                Err(Error::MissingObject) => record(self.call(
                    1,
                    v::PREPARE,
                    cap(1)?,
                    s.request,
                    &v::prepare_body(s, Some(&a))?,
                )?)?,
                Err(e) => return Err(e),
            };
            self.pause(5, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
            record(self.call(0, v::COMMIT, cap(0)?, id, &v::decide_body(id, Some(&b)))?)?
        };
        // Actual signed A decision is durable before this instrumentation.
        if new_decision {
            self.pause(6, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
        }
        let resolved = record(self.call(
            1,
            v::RESOLVE,
            &self.services[1].recovery,
            id,
            &v::resolve_body(s, &a, &decision)?,
        )?)?;
        self.call(
            0,
            v::SETTLE,
            &self.services[0].recovery,
            id,
            &v::settle_body(id, &resolved),
        )?;
        // Actual Bresolve and Asettle completed; only the coordinator reply is
        // withheld. Restart reconciliation reads the retained signed effects.
        if !already_settled {
            self.pause(7, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
        }
        self.get(0, id)
    }
}
fn certificate(pair: &w::Pair, tx: &v::Transaction) -> Result<w::Committed> {
    let phases = [
        w::PREPARED_A,
        w::PREPARED_B,
        w::COMMIT,
        w::RESOLVED_COMMIT,
        w::SETTLED_COMMIT,
    ];
    let mut records = Vec::new();
    for phase in phases {
        records.push(
            tx.records
                .iter()
                .find(|r| r.fields().phase == phase)
                .ok_or(Error::Denied)?
                .bytes(),
        );
    }
    checked(w::Committed::verify(
        pair,
        tx.statement.clone(),
        records.try_into().map_err(|_| Error::Invalid)?,
    ))
}
fn retrieval(raw: &[u8], selected: usize, pair: &w::Pair, m: &Metrics) -> Result<c::Enrollment> {
    let mut r = l::Cursor::new(raw);
    l::need(r.byte()? == 2)?;
    let mut chosen = None;
    for i in 0..2 {
        let n = u16::from_be_bytes(r.array()?) as usize;
        let _endpoint = r.take(n)?;
        let network = r.array()?;
        let key = r.array()?;
        let namespace = r.array()?;
        let catalog = r.array()?;
        let config = r.array()?;
        let max = u64::from_be_bytes(r.array()?);
        let account = r.array()?;
        let policy = r.array()?;
        let generation = u64::from_be_bytes(r.array()?);
        l::need(network == pair.original[..32] && key == pair.domains[i].key)?;
        let pin = p::Pin::new(network, key, m)?;
        let discover = c::Discover::parse(r.take(243)?, &pin, m)?;
        let read = p::Capability::parse(r.take(226)?, &pin, m)?;
        let e = c::Enrollment::new(
            pin, namespace, catalog, config, max, account, policy, generation, discover, read, m,
        )?;
        if i == selected {
            chosen = Some(e);
        }
    }
    r.end()?;
    chosen.ok_or(Error::Invalid)
}
fn path_blob(out: &mut Vec<u8>, p: &Path) -> Result<()> {
    l::blob(out, p.to_str().ok_or(Error::Invalid)?.as_bytes())
}
fn grant_slot(version: usize, ordinal: usize) -> usize {
    if version == 0 {
        if ordinal < 15 || ordinal == 23 { 0 } else { 1 }
    } else if ordinal < 8 {
        1
    } else {
        2
    }
}
fn encode_association(a: &a::Association) -> [u8; 140] {
    let mut raw = Vec::new();
    a.encode(&mut raw);
    let mut bytes = [0; 140];
    bytes.copy_from_slice(&raw);
    bytes
}
fn decode_association(raw: &[u8; 140]) -> Result<a::Association> {
    let mut r = l::Cursor::new(raw);
    let a = a::Association {
        object: r.array()?,
        length: u32::from_be_bytes(r.array()?),
        digest: r.array()?,
        grant: r.array()?,
        generation: u64::from_be_bytes(r.array()?),
        request: r.array()?,
    };
    r.end()?;
    l::need(a.length > 0 && a.length <= 65536 && a.generation > 0)?;
    Ok(a)
}
fn cap_fields(
    e: &j::Enrollment,
    right: u8,
    generation: u64,
    session: p::Id,
    grant: p::Id,
) -> j::CapabilityFields {
    j::CapabilityFields {
        namespace: e.namespace,
        account: e.account,
        policy: e.policy,
        lane: e.lane.lane,
        config: e.lane.config,
        grant,
        session,
        generation,
        right,
    }
}
fn intent_bound(members: [usize; 2], sets: [usize; 2]) -> Result<usize> {
    l::need(members.iter().all(|n| *n < w::MAX_MEMBERS) && sets.iter().all(|n| *n <= w::MAX_SETS))?;
    let n = 919usize
        .checked_add(140 * (members[0] + members[1]))
        .and_then(|n| n.checked_add(64 * (sets[0] + sets[1])))
        .ok_or(Error::Invalid)?;
    l::need(n <= w::MAX_STATEMENT)?;
    Ok(n)
}
fn union_closure(current: &w::Statement, retained: &[w::Statement]) -> Result<[w::Closure; 2]> {
    let mut closure = current.closure.clone();
    for i in 0..2 {
        for statement in retained {
            for member in &statement.closure[i].members {
                if let Some(old) = closure[i]
                    .members
                    .iter()
                    .find(|old| old[..32] == member[..32])
                {
                    l::need(old == member)?;
                } else {
                    closure[i].members.push(*member);
                }
            }
            for reference in &statement.closure[i].sets {
                if !closure[i].sets.contains(reference) {
                    closure[i].sets.push(*reference);
                }
            }
        }
        l::need(closure[i].members.len() < w::MAX_MEMBERS)?;
    }
    Ok(closure)
}
fn status(e: Error) -> u8 {
    match e {
        Error::Denied => 6,
        Error::Invalid => 5,
        Error::ImmutableConflict => 4,
        Error::Busy => 2,
        Error::MissingObject => 1,
        Error::IntegrityFailure => 4,
        Error::StorageUnavailable => 7,
        Error::PersistenceUncertain => 8,
        Error::Stale => 3,
    }
}
fn optional(r: &mut l::Cursor<'_>) -> Result<Option<PathBuf>> {
    let raw = r.blob(1000)?;
    if raw.is_empty() {
        Ok(None)
    } else {
        let p = PathBuf::from(std::str::from_utf8(raw).map_err(|_| Error::Invalid)?);
        l::inside(&p)?;
        Ok(Some(p))
    }
}
fn load(plan: &Path) -> Result<(Coordinator, PathBuf)> {
    let raw = l::read(plan, 32768)?;
    let mut r = l::Cursor::new(&raw);
    r.tag(b"PNDRS12C\x01")?;
    let socket = r.path()?;
    let pairpath = r.path()?;
    let work = r.path()?;
    let original = r.path()?;
    let backend = r.path()?;
    let kit = r.path()?;
    // Reviewed artifact path may live outside W; its plan is private and pinning
    // is enforced by the owning controller before this daemon starts.
    let owner = PathBuf::from(std::str::from_utf8(r.blob(4096)?).map_err(|_| Error::Invalid)?);
    let state = r.path()?;
    let local = optional(&mut r)?;
    let writers = optional(&mut r)?;
    let clock = r.path()?;
    let (native_worker, pause_endpoint, pause_mask) = if r.end().is_ok() {
        (None, None, 0)
    } else {
        r.tag(b"PNDRS12O\x01")?;
        let raw = r.blob(4096)?;
        let worker = if raw.is_empty() {
            None
        } else {
            let p = PathBuf::from(std::str::from_utf8(raw).map_err(|_| Error::Invalid)?);
            l::need(p.is_absolute())?;
            Some(p)
        };
        let endpoint = optional(&mut r)?;
        let mask = r.byte()?;
        l::need(mask & !15 == 0 && (mask == 0 || endpoint.is_some()))?;
        (worker, endpoint, mask)
    };
    r.end()?;
    pndr_mailbox::private_root(&work)?;
    let pair = checked(w::Pair::parse(&l::read(&pairpath, 2048)?))?;
    l::need(l::read(&original, 160)?.as_slice() == pair.original)?;
    let m = Metrics::default();
    let mut services = Vec::new();
    // Export and parse only the original restricted scopes in a distinct owner
    // process. Existing immutable exports may be reused on daemon restart.
    for i in 0..2 {
        let mut files = Vec::new();
        for kind in [1, 2, 3, 4] {
            let path = work.join(format!("original-{i}-{kind}.bin"));
            files.push(path.clone());
            if !path.exists() {
                let mut fields = Vec::new();
                path_blob(&mut fields, &backend)?;
                path_blob(&mut fields, &kit)?;
                fields.extend([i as u8, kind]);
                path_blob(&mut fields, &path)?;
                let plan = work.join(format!("export-{i}-{kind}.plan"));
                let mut b = Zeroizing::new(b"PNDRS12X\x01".to_vec());
                b.push(8);
                path_blob(&mut b, &original)?;
                b.extend(fields);
                l::write(&plan, &b)?;
                use std::os::unix::fs::OpenOptionsExt;
                let stdout = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(work.join(format!("export-{i}-{kind}.stdout")))
                    .map_err(|_| Error::StorageUnavailable)?;
                let stderr = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(work.join(format!("export-{i}-{kind}.stderr")))
                    .map_err(|_| Error::StorageUnavailable)?;
                bounded_child(
                    std::process::Command::new(&owner)
                        .arg(plan)
                        .stdin(std::process::Stdio::null())
                        .stdout(stdout)
                        .stderr(stderr),
                    120,
                    &work.join(format!("export-{i}-{kind}.exit")),
                )?;
            } else {
                child_exit_success(&l::read(&work.join(format!("export-{i}-{kind}.exit")), 64)?)?;
            }
        }
        let raw = l::read(&files[1], 4096)?;
        let mut q = l::Cursor::new(&raw);
        q.tag(b"PNDRS12G\x01")?;
        let endpoint_len = u16::from_be_bytes(q.array()?) as usize;
        let endpoint =
            PathBuf::from(std::str::from_utf8(q.take(endpoint_len)?).map_err(|_| Error::Invalid)?);
        let enrollment_raw = q.take(444)?;
        let pin = p::Pin::new(
            enrollment_raw[9..41]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            enrollment_raw[73..105]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            &m,
        )?;
        let enrollment = j::Enrollment::parse(enrollment_raw, &pin, &m)?;
        l::need(
            pair.domains[i].service == *pin.service()
                && pair.domains[i].key == *pin.public_key()
                && pair.domains[i].enrollment == enrollment.identity(&m)
                && pair.original[..32] == *pin.network(),
        )?;
        let read = j::Capability12::parse(q.take(370)?, &pin, &m)?;
        l::need(
            *read.fields()
                == cap_fields(&enrollment, j::READ, 0, [0; 32], enrollment.lane.read_grant),
        )?;
        q.end()?;
        let raw = l::read(&files[2], 4096)?;
        let mut q = l::Cursor::new(&raw);
        q.tag(b"PNDRS12G\x01")?;
        let n = u16::from_be_bytes(q.array()?) as usize;
        l::need(q.take(n)? == endpoint.to_str().ok_or(Error::Invalid)?.as_bytes())?;
        l::need(q.take(444)? == enrollment.encode())?;
        let recovery = j::Capability12::parse(q.take(370)?, &pin, &m)?;
        l::need(
            *recovery.fields()
                == cap_fields(
                    &enrollment,
                    j::RECOVERY,
                    0,
                    [0; 32],
                    enrollment.lane.recovery_grant,
                ),
        )?;
        q.end()?;
        let raw = l::read(&files[3], 8192)?;
        let mut q = l::Cursor::new(&raw);
        q.tag(b"PNDRS12H\x01")?;
        l::need(q.array::<32>()? == pair.domains[i].service)?;
        let count = q.byte()?;
        let mut puts = Vec::new();
        for _ in 0..count {
            puts.push(p::Capability::parse(q.take(226)?, &pin, &m)?);
        }
        let count = q.byte()?;
        let mut funded = Vec::new();
        for _ in 0..count {
            funded.push(a::Permission::verify(q.take(338)?, &pin, &m)?);
        }
        q.end()?;
        let catalog = retrieval(&l::read(&files[0], 8192)?, i, &pair, &m)?;
        l::need(catalog.pin().service() == enrollment.pin.service())?;
        services.push(Service {
            catalog,
            endpoint,
            enrollment,
            read,
            recovery,
            writer: None,
            puts,
            funded,
        });
    }
    if let Some(path) = writers {
        let raw = l::read(&path, 8192)?;
        let mut q = l::Cursor::new(&raw);
        q.tag(b"PNDRS12W\x01")?;
        for service in &mut services {
            l::need(q.blob(100)? == service.endpoint.to_str().ok_or(Error::Invalid)?.as_bytes())?;
            l::need(q.blob(444)? == service.enrollment.encode())?;
            let writer = j::Capability12::parse(q.blob(370)?, &service.enrollment.pin, &m)?;
            l::need(
                *writer.fields()
                    == cap_fields(
                        &service.enrollment,
                        j::WRITER,
                        service.enrollment.lane.writer_generation,
                        service.enrollment.lane.writer_session,
                        service.enrollment.lane.writer_grant,
                    ),
            )?;
            service.writer = Some(writer);
        }
        q.end()?;
    }
    // Serial is derived only from exact retained filenames, never timestamps.
    let mut serial = 0;
    while work.join(format!("owner-{serial:04}.plan")).exists() {
        serial += 1;
        l::need(serial <= 256)?;
    }
    let coordinator = Coordinator {
        pair,
        services: services.try_into().map_err(|_| Error::Invalid)?,
        work,
        original,
        backend,
        kit,
        owner,
        state,
        local,
        clock,
        m,
        serial,
        native_worker,
        pause_endpoint,
        pause_mask,
    };
    coordinator.stable(
        &coordinator.work.join("verified-pair"),
        &checked(coordinator.pair.encode())?,
    )?;
    let pair_id = checked(coordinator.pair.identity())?;
    if coordinator.services.iter().all(|s| s.writer.is_some()) {
        coordinator.emit_scope("original-writer-scope", [(0, pair_id); 2])?;
    }
    Ok((coordinator, socket))
}
fn handle(c: &mut Coordinator, op: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut r = l::Cursor::new(body);
    match op {
        1 => {
            let challenge = r.array()?;
            let floors = [
                (u64::from_be_bytes(r.array()?), r.array()?),
                (u64::from_be_bytes(r.array()?), r.array()?),
            ];
            r.end()?;
            Ok(c.observe(challenge, floors))
        }
        2 => {
            r.end()?;
            let tx = c.current()?;
            certificate(&c.pair, &tx)?;
            tx.encode()
        }
        3 => {
            let binding = checked(w::NativeBinding::parse(r.take(201)?))?;
            let descriptor = r.blob(2 * 1024 * 1024)?;
            let n = u64::from_be_bytes(r.array()?) as usize;
            l::need(n <= 4 * 1024 * 1024)?;
            let archive = r.take(n)?;
            r.end()?;
            c.publish(binding, descriptor, archive)?.encode()
        }
        4 => {
            let binding = checked(w::NativeBinding::parse(r.take(201)?))?;
            r.end()?;
            c.barrier(&binding)?;
            Ok(Vec::new())
        }
        // Controller-owned recovery operation. Native financial callers never
        // invoke it implicitly or convert a timeout into a recovery decision.
        5 => {
            r.end()?;
            c.recover()?.encode()
        }
        6 => {
            let provider = r.byte()? as usize;
            r.end()?;
            c.survivor(provider)
        }
        7 => {
            let plan = r.path()?;
            let record = r.path()?;
            r.end()?;
            c.adopt_prepared(&plan, &record)?.encode()
        }
        _ => Err(Error::Invalid),
    }
}
fn serve(mut c: Coordinator, socket: PathBuf) -> Result<()> {
    l::inside(&socket)?;
    pndr_mailbox::private_root(socket.parent().ok_or(Error::Denied)?)?;
    l::need(socket.as_os_str().len() <= 100 && !socket.exists())?;
    let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as usize);
        libc::signal(libc::SIGINT, stop as usize);
    }
    let result = (|| {
        while !STOP.load(Ordering::SeqCst) {
            let (mut stream, _) = match listener.accept() {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    continue;
                }
                Err(_) => return Err(Error::StorageUnavailable),
            };
            use std::os::fd::AsRawFd;
            let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            l::need(
                unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_PEERCRED,
                        &mut peer as *mut _ as *mut _,
                        &mut len,
                    )
                } == 0
                    && peer.uid == unsafe { libc::geteuid() },
            )?;
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(10)))
                .map_err(|_| Error::StorageUnavailable)?;
            connection(&mut c, &mut stream)?;
        }
        Ok(())
    })();
    drop(listener);
    std::fs::remove_file(socket).map_err(|_| Error::StorageUnavailable)?;
    result
}
fn connection(c: &mut Coordinator, s: &mut UnixStream) -> Result<()> {
    let mut tag = vec![0; QUERY.len()];
    s.read_exact(&mut tag)
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(tag == QUERY)?;
    let mut op = [0];
    let mut len = [0; 8];
    s.read_exact(&mut op)
        .and_then(|_| s.read_exact(&mut len))
        .map_err(|_| Error::StorageUnavailable)?;
    let n = u64::from_be_bytes(len) as usize;
    l::need(n <= 6 * 1024 * 1024)?;
    let mut body = Zeroizing::new(vec![0; n]);
    s.read_exact(&mut body)
        .map_err(|_| Error::StorageUnavailable)?;
    let result = handle(c, op[0], &body);
    let (status, bytes) = match result {
        Ok(v) => (0, v),
        Err(e) => (status(e), Vec::new()),
    };
    let mut response = RESPONSE.to_vec();
    response.push(status);
    response.extend((bytes.len() as u64).to_be_bytes());
    response.extend(bytes);
    s.write_all(&response)
        .map_err(|_| Error::PersistenceUncertain)
}
fn main() {
    let result = (|| {
        let args: Vec<_> = std::env::args_os().collect();
        l::need(args.len() == 2)?;
        let (c, socket) = load(Path::new(&args[1]))?;
        serve(c, socket)
    })();
    match result {
        Ok(()) => println!("S12H_COORDINATOR PASS"),
        Err(e) => {
            eprintln!("S12H_COORDINATOR FAIL {}", e as u8);
            std::process::exit(1)
        }
    }
}
