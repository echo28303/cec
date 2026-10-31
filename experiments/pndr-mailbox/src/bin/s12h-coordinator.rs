//! Durable owner-local coordinator. Plan PNDRS12C\x01, socket, pair, workdir,
//! original native160, original backend, original kit, owner executable,
//! owner-state, local-backend(optional empty blob), writer carrier(optional),
//! logical clock. All paths are u32BE UTF8 blobs. Recovery leaves both optional
//! paths empty and uses only newly recovered owner-state, original scopes.
//! Optional tail PNDRS12O\x01: native-worker executable blob, pause-endpoint
//! optional path blob, pause-mask:u8: bits0..4 stages4..8 respectively:
//! before-materialize hook, bothPREPARE, Adecision, Asettle/before reply.
//! Stages6/7 are v2 publication effects, never legacy P3 SELECT evidence.
//! Stage8 is immediately before first actual Aprepare; its id is StatementID.
//! Optional laboratory tail PNDRS12F\x01 after O: byte13 selects X root role13
//! only local version0; X13 requires two genuine rotations/four generations.
//! Optional PNDRS12E\x01 +u64BE(160), after O and optional F, selects
//! finite expiry profile: v0 admission100, content/root160-term, Intent80-term.
//! F\x02 +byte15+original-initial-owner path is producer-only authenticatedFork.
//! Optional D\x01 +byte1 enables reader-only DATA_STAGE9/DATA_FETCH10.
//! DATA uses no publication decision or native materialization permission.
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
    time::{Duration, Instant},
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
    let deadline = l::s23_scoped_deadline(started + std::time::Duration::from_secs(seconds));
    l::need(deadline > started)?;
    let mut child = command.spawn().map_err(|_| Error::StorageUnavailable)?;
    let (status, timed_out) = loop {
        match child.try_wait().map_err(|_| Error::StorageUnavailable)? {
            Some(status) => break (status, false),
            None if std::time::Instant::now() < deadline && !STOP.load(Ordering::SeqCst) => {
                std::thread::sleep(std::time::Duration::from_millis(25))
            }
            None => {
                let timed_out = !STOP.load(Ordering::SeqCst);
                child.kill().map_err(|_| Error::StorageUnavailable)?;
                break (
                    child.wait().map_err(|_| Error::StorageUnavailable)?,
                    timed_out,
                );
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
const DATA_TAG: &[u8] = b"PNDR-S12H-DATA-CLOSURE-v1\n";
#[derive(Clone)]
struct DataManifest {
    pair: p::Id,
    request: p::Id,
    archive_digest: p::Id,
    archive_length: u64,
    descriptor_digest: p::Id,
    closure: [w::Closure; 2],
}
impl DataManifest {
    fn encode(&self) -> Result<Vec<u8>> {
        l::need(
            self.pair != [0; 32]
                && self.request != [0; 32]
                && self.archive_digest != [0; 32]
                && self.descriptor_digest != [0; 32]
                && self.archive_length > 0
                && self.archive_length <= 1300000,
        )?;
        let mut out = DATA_TAG.to_vec();
        out.extend(self.pair);
        out.extend(self.request);
        out.extend(self.archive_digest);
        out.extend(self.archive_length.to_be_bytes());
        out.extend(self.descriptor_digest);
        for c in &self.closure {
            l::need(
                !c.members.is_empty()
                    && c.members.len() < 54
                    && !c.sets.is_empty()
                    && c.sets.len() <= w::MAX_SETS
                    && c.members.contains(&c.root),
            )?;
            let mut objects = std::collections::BTreeSet::new();
            for m in &c.members {
                decode_association(m)?;
                l::need(objects.insert(m[..32].to_vec()))?;
            }
            let mut refs = std::collections::BTreeSet::new();
            for r in &c.sets {
                l::need(r[..32] != [0; 32] && r[32..] != [0; 32] && refs.insert(*r))?;
            }
            out.extend(c.root);
            out.push(c.members.len() as u8);
            for m in &c.members {
                out.extend(m);
            }
            out.push(c.sets.len() as u8);
            for r in &c.sets {
                out.extend(r);
            }
        }
        l::need(out.len() <= 24576)?;
        Ok(out)
    }
    fn parse(raw: &[u8]) -> Result<Self> {
        l::need(raw.len() <= 24576)?;
        let mut r = l::Cursor::new(raw);
        r.tag(DATA_TAG)?;
        let pair = r.array()?;
        let request = r.array()?;
        let archive_digest = r.array()?;
        let archive_length = u64::from_be_bytes(r.array()?);
        let descriptor_digest = r.array()?;
        let mut closures = Vec::new();
        for _ in 0..2 {
            let root = r.array()?;
            let n = r.byte()?;
            l::need(n > 0 && n < 54)?;
            let mut members = Vec::new();
            for _ in 0..n {
                members.push(r.array()?);
            }
            let n = r.byte()?;
            l::need(n > 0 && usize::from(n) <= w::MAX_SETS)?;
            let mut sets = Vec::new();
            for _ in 0..n {
                sets.push(r.array()?);
            }
            closures.push(w::Closure {
                root,
                members,
                sets,
            });
        }
        r.end()?;
        let value = Self {
            pair,
            request,
            archive_digest,
            archive_length,
            descriptor_digest,
            closure: closures.try_into().map_err(|_| Error::Invalid)?,
        };
        l::need(value.encode()? == raw)?;
        Ok(value)
    }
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
#[derive(Clone, Copy, PartialEq, Eq)]
enum PauseAckBudget {
    LegacyPerRead(Duration),
    S13Total(Duration),
}
fn pause_ack_budget(s13: bool) -> PauseAckBudget {
    if s13 {
        // Reuse the finite owner/native RPC ceiling for S13 migration holds.
        // Earlier RPC work still consumes part of that caller's own budget.
        PauseAckBudget::S13Total(Duration::from_secs(600))
    } else {
        PauseAckBudget::LegacyPerRead(Duration::from_secs(120))
    }
}
fn pause_exchange(
    stream: &mut UnixStream,
    stage: u8,
    id: p::Id,
    budget: PauseAckBudget,
) -> Result<()> {
    let timeout = match budget {
        PauseAckBudget::LegacyPerRead(timeout) | PauseAckBudget::S13Total(timeout) => timeout,
    };
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(120)))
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
    match budget {
        PauseAckBudget::LegacyPerRead(_) => {
            // Preserve the legacy per-read timeout and exact error mappings.
            stream
                .read_exact(&mut ack)
                .map_err(|_| Error::PersistenceUncertain)?;
            l::need(
                ack == [0]
                    && stream
                        .read(&mut tail)
                        .map_err(|_| Error::PersistenceUncertain)?
                        == 0,
            )
        }
        PauseAckBudget::S13Total(timeout) => {
            // ACK and mandatory EOF share one deadline, including interrupted
            // reads. Expiry remains ambiguous DATA; it never decides a ledger.
            let deadline = Instant::now().checked_add(timeout).ok_or(Error::Invalid)?;
            let mut read = |out: &mut [u8; 1]| -> Result<usize> {
                loop {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .filter(|duration| !duration.is_zero())
                        .ok_or(Error::PersistenceUncertain)?;
                    stream
                        .set_read_timeout(Some(remaining))
                        .map_err(|_| Error::StorageUnavailable)?;
                    match stream.read(out) {
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        result => {
                            let count = result.map_err(|_| Error::PersistenceUncertain)?;
                            if Instant::now() >= deadline {
                                return Err(Error::PersistenceUncertain);
                            }
                            return Ok(count);
                        }
                    }
                }
            };
            if read(&mut ack)? != 1 {
                return Err(Error::PersistenceUncertain);
            }
            l::need(ack == [0] && read(&mut tail)? == 0)
        }
    }
}
// Call-local upload plan from an authenticated complete preflight. It grants
// no admission authority and never survives a call.
struct CheckedProtectionPlan {
    dir: PathBuf,
    domain: usize,
    batch: usize,
    slot: usize,
    fields: a::ProtectedFields,
    latest: Option<a::Protected>,
}
struct Coordinator {
    // Explicit S13 owner adapter; legacy construction always leaves this absent.
    s13: Option<s13::OwnerContext>,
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
    fault_root: bool,
    expiry_subset: bool,
    fork_initial: Option<PathBuf>,
    data_enabled: bool,
}
fn stable_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if !path.exists() {
        l::write(path, bytes)?;
    }
    // Callers bound their typed inputs before retention. Re-entry must match
    // those exact bytes, including archives above an older profile's limit.
    l::need(l::read(path, bytes.len())?.as_slice() == bytes)
}
fn verify_catalog_deposit(
    ticket: &a::Ticket,
    receipt: &p::Receipt,
    bytes: &[u8],
    metrics: &Metrics,
) -> Result<()> {
    let t = ticket.fields();
    let r = receipt.fields();
    l::need(
        r.namespace == t.namespace
            && r.put_grant == t.stage
            && r.put_request == t.request
            && r.object == t.object
            && r.length == t.length
            && r.digest == t.digest
            && r.generation == t.generation,
    )?;
    receipt.verify_bytes(bytes, metrics)
}
impl Coordinator {
    fn parse_statement(&self, raw: &[u8]) -> w::Result<w::Statement> {
        w::Statement::parse_for_capacity(raw, self.pair.capacity)
    }
    fn parse_intent(&self, raw: &[u8]) -> w::Result<w::Intent> {
        w::Intent::parse_for_capacity(raw, self.pair.capacity)
    }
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
                let cipher = r.blob(if self.pair.capacity == w::Capacity::S18LabV1 {
                    61129
                } else {
                    38980
                })?;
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
        l::need(
            lengths.len() < 6
                && plain_bound > 0
                && plain_bound <= self.pair.capacity.max_statement(),
        )?;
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
            &l::read(
                &dir.join("current-transaction"),
                self.pair.capacity.max_body(),
            )?,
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
            let statement = checked(
                self.parse_statement(&l::read(&path, self.pair.capacity.max_statement())?),
            )?;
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
        // Durable audited adoption obligation precedes every shared ABORT,
        // FENCE and replacement publication. Ordinary op5 may never expose
        // the older CURRENT capsule while this exact obligation is retained.
        let mut adoption_intent = b"PNDR-S12H-ADOPTION-INTENT-v1\n".to_vec();
        l::blob(&mut adoption_intent, &checked(candidate.encode())?)?;
        adoption_intent.extend(p::hash(&l::read(audit_record, 1024)?, &self.m));
        adoption_intent.extend(p::hash(&l::read(&owner_record, 379)?, &self.m));
        self.stable(&self.work.join("adoption-intent"), &adoption_intent)?;
        let adopted = self.work.join("adopted-publication/statement");
        if adopted.exists() {
            let saved = checked(
                self.parse_statement(&l::read(&adopted, self.pair.capacity.max_statement())?),
            )?;
            l::need(saved.native == candidate.native)?;
            let fence_statement = checked(self.parse_statement(&l::read(
                &self.work.join("recovery-fence/statement"),
                self.pair.capacity.max_statement(),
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
            let statement = checked(
                self.parse_statement(&l::read(&saved, self.pair.capacity.max_statement())?),
            )?;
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
            capacity: self.pair.capacity,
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
            8 => 16,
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
        pause_exchange(&mut stream, stage, id, pause_ack_budget(self.s13.is_some()))?;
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
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &self.pair,
            challenge,
            provider as u8,
        ))?;
        // Observed survivor DATA; the absent peer contributes only its original
        // genesis floor, never independent rollback evidence or a writer cap.
        let fields = snapshot.fields();
        let pair_id = checked(self.pair.identity())?;
        let mut floors = [(0, pair_id); 2];
        floors[provider] = (fields.revision, fields.cut);
        let mut scope = b"PNDR-S12H-DATA-SCOPE-v1\n".to_vec();
        scope.extend(pair_id);
        scope.extend(fields.generation.to_be_bytes());
        scope.extend(fields.session);
        for (revision, cut) in floors {
            scope.extend(revision.to_be_bytes());
            scope.extend(cut);
        }
        self.stable(&dir.join("data-only-scope"), &scope)?;
        let catalog = self.catalog(provider)?;
        let mut fetched = Vec::new();
        for (n, receipt) in catalog.objects().iter().enumerate() {
            let bytes = self.fetch(provider, receipt)?;
            self.stable(&dir.join(format!("object-{n:03}")), &bytes)?;
            fetched.push(bytes);
        }
        self.data_guard(&dir.join("controls"), &catalog, &fetched)?;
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
            let intent = checked(self.parse_intent(&l::read(&plain, 32768)?))?;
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
    fn private_dir(&self, path: &Path) -> Result<()> {
        l::inside(path)?;
        if !path.exists() {
            std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        pndr_mailbox::private_root(path).map(drop)
    }
    fn catalog_bytes(&self, provider: usize) -> Result<(c::VerifiedCatalogPrefix, Vec<Vec<u8>>)> {
        let prefix = self.catalog(provider)?;
        let mut bytes = Vec::new();
        for receipt in prefix.objects() {
            bytes.push(self.fetch(provider, receipt)?);
        }
        Ok((prefix, bytes))
    }
    fn opened_controls(
        &mut self,
        dir: &Path,
        prefix: &c::VerifiedCatalogPrefix,
        bytes: &[Vec<u8>],
    ) -> Result<Vec<(u8, Vec<u8>, Vec<u8>)>> {
        self.private_dir(dir)?;
        let mut controls = std::collections::BTreeMap::new();
        for (n, cipher) in bytes.iter().enumerate() {
            if !cipher.starts_with(b"PNDRS12V\x02") {
                continue;
            }
            l::need(cipher.len() >= 17 && cipher[10] == 4 && cipher[11] < 6)?;
            prefix.objects()[n].verify_bytes(cipher, &self.m)?;
            let slot = cipher[11];
            l::need(!controls.contains_key(&slot))?;
            let cipher_path = dir.join(format!("control-{slot}.cipher"));
            let plain_path = dir.join(format!("control-{slot}.plain"));
            self.stable(&cipher_path, cipher)?;
            if !plain_path.exists() {
                let mut fields = Vec::new();
                path_blob(&mut fields, &self.backend)?;
                fields.push(slot);
                path_blob(&mut fields, &cipher_path)?;
                path_blob(&mut fields, &plain_path)?;
                self.owner(10, &fields)?;
            }
            controls.insert(
                slot,
                (cipher.clone(), l::read(&plain_path, 32768)?.to_vec()),
            );
        }
        Ok(controls
            .into_iter()
            .map(|(slot, (cipher, plain))| (slot, cipher, plain))
            .collect())
    }
    fn data_guard(
        &mut self,
        dir: &Path,
        prefix: &c::VerifiedCatalogPrefix,
        bytes: &[Vec<u8>],
    ) -> Result<()> {
        for (_, _, plain) in self.opened_controls(dir, prefix, bytes)? {
            if plain.starts_with(DATA_TAG) {
                let manifest = DataManifest::parse(&plain)?;
                l::need(manifest.pair == checked(self.pair.identity())?)?;
                self.stable(
                    &self.work.join("retained-data-obligation"),
                    b"AUTHENTICATED_DATA_ONLY\n",
                )?;
                return Err(Error::Busy);
            }
        }
        Ok(())
    }
    fn data_live(&self) -> Result<(v::Transaction, [w::Snapshot; 2], [Vec<u8>; 2])> {
        let tx = self.current()?;
        certificate(&self.pair, &tx)?;
        let id = checked(tx.statement.identity())?;
        let challenge = l::random()?;
        let mut snapshots = Vec::new();
        let mut signed = Vec::new();
        for i in 0..2 {
            let raw = self.call(
                i,
                v::OBSERVE,
                &self.services[i].read,
                challenge,
                &v::observe_body(0, checked(self.pair.identity())?),
            )?;
            let observation = v::Observation::parse(&raw, &self.pair)?;
            let snapshot = checked(w::Snapshot::verify(
                &observation.snapshot,
                &self.pair,
                challenge,
                i as u8,
            ))?;
            let f = snapshot.fields();
            l::need(
                f.pending == [0; 32]
                    && f.ready
                    && f.publication == id
                    && f.head == tx.statement.native.head
                    && f.generation == tx.statement.generation
                    && f.session == tx.statement.session,
            )?;
            signed.push(observation.snapshot.clone());
            snapshots.push(snapshot);
        }
        l::need(
            snapshots[0].fields().generation == snapshots[1].fields().generation
                && snapshots[0].fields().session == snapshots[1].fields().session,
        )?;
        Ok((
            tx,
            snapshots.try_into().map_err(|_| Error::Invalid)?,
            signed.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn data_stage(&mut self, descriptor: &[u8], archive: &[u8]) -> Result<Vec<u8>> {
        l::need(
            self.data_enabled
                && self.local.is_none()
                && self.services.iter().all(|s| s.writer.is_none()),
        )?;
        let (base, before, before_signed) = self.data_live()?;
        l::need(
            base.statement.kind == w::PUBLISH
                && base
                    .statement
                    .closure
                    .iter()
                    .all(|c| c.members.len() == 25 && c.root == c.members[23]),
        )?;
        let dir = self.work.join("data-version-1");
        self.private_dir(&dir)?;
        self.stable(&dir.join("mode"), b"OWNER_AUTHENTICATED_DATA_ONLY\n")?;
        self.stable(&dir.join("native-descriptor"), descriptor)?;
        self.stable(&dir.join("native-archive"), archive)?;
        self.stable(&dir.join("base-current"), &base.encode()?)?;
        let mut before_bytes = Vec::new();
        for snapshot in &before_signed {
            l::blob(&mut before_bytes, snapshot)?;
        }
        // Challenge may differ on retries; stored initial observations are
        // retained separately and every current identity is checked below.
        if !dir.join("authority-before").exists() {
            self.stable(&dir.join("authority-before"), &before_bytes)?;
        }
        let (prefix0, bytes0) = self.catalog_bytes(0)?;
        let (prefix1, bytes1) = self.catalog_bytes(1)?;
        let prefixes = [prefix0, prefix1];
        let fetched = [bytes0, bytes1];
        let controls = self.opened_controls(&dir.join("controls"), &prefixes[0], &fetched[0])?;
        let request = self.id(&dir.join("data-request"))?;
        for (_, _, plain) in &controls {
            if plain.starts_with(DATA_TAG) {
                l::need(DataManifest::parse(plain)?.request == request)?;
            } else {
                checked(self.parse_intent(plain))?;
            }
        }
        let mut log = b"PNDRS12T\x02".to_vec();
        log.extend(self.pair.original);
        log.push(0);
        for (ordinal, (slot, cipher, _)) in controls.iter().enumerate() {
            l::need(usize::from(*slot) == ordinal)?;
            l::blob(&mut log, cipher)?;
            log[169] = (ordinal + 1) as u8;
            self.stable(&self.work.join(format!("control-log-{slot}")), &log)?;
        }
        let source = self.work.join("data-source");
        let (_, _, owner_data) =
            self.restore_candidate(&source, &base.statement, 0, &prefixes[0], &fetched[0])?;
        let state = dir.join("owner-state");
        if !state.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.backend,
                &self.kit,
                &owner_data,
                &dir.join("native-descriptor"),
                &state,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.owner(11, &fields)?;
        }
        let sidecar = dir.join("data-binding");
        let mut binding = b"PNDR-S12H-DATA-ARCHIVE-v1\n".to_vec();
        binding.extend(p::hash(archive, &self.m));
        binding.extend((archive.len() as u64).to_be_bytes());
        binding.extend(p::hash(descriptor, &self.m));
        self.stable(&sidecar, &binding)?;
        let content = dir.join("content");
        self.private_dir(&content)?;
        let draft = dir.join("draft");
        if !draft.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.backend,
                &self.kit,
                &state,
                &dir.join("native-descriptor"),
                &dir.join("native-archive"),
                &sidecar,
                &content,
                &draft,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.owner(3, &fields)?;
        }
        let mut lengths = vec![
            base.statement.closure[0].members[..24]
                .iter()
                .map(|m| decode_association(m).map(|a| u64::from(a.length)))
                .collect::<Result<Vec<_>>>()?,
        ];
        let mut next = Vec::new();
        for n in 0..23 {
            next.push(l::read(&content.join(format!("content-{n:02}")), 65536)?.len() as u64);
        }
        next.push(if dir.join("root").exists() {
            l::read(&dir.join("root"), 65536)?.len() as u64
        } else {
            65536
        });
        lengths.push(next);
        // Conservative exact layout bound: two root140/member counts49 plus
        // actual retained+4 new set references; self association absentpreimage.
        let plain_bound = DATA_TAG.len()
            + 136
            + 2 * (142 + 49 * 140 + 1)
            + 64 * (base.statement.closure[0].sets.len()
                + base.statement.closure[1].sets.len()
                + 8);
        let control_lengths = self.projected_controls(&dir, plain_bound)?;
        l::cumulative_preflight(&lengths, &control_lengths)?;
        let batches: Vec<Vec<usize>> =
            vec![(0..8).collect(), (8..16).collect(), (16..24).collect()];
        for i in 0..2 {
            let mut planned = Vec::new();
            for (batch, ordinals) in batches.iter().enumerate() {
                planned.push(self.proposed_set(
                    &dir,
                    i,
                    batch,
                    grant_slot(1, ordinals[0]),
                    ordinals.iter().map(|n| lengths[1][*n] as u32).collect(),
                )?);
            }
            let predicted = dir.join("control-slot");
            let mut control_length = *control_lengths.last().ok_or(Error::Invalid)? as u32;
            if predicted.exists() {
                let raw = l::read(&predicted, 1)?;
                let slot = *raw.first().ok_or(Error::Invalid)?;
                let path = dir.join(format!("control-{slot}.cipher"));
                if path.exists() {
                    control_length = l::read(&path, 38980)?.len() as u32;
                }
            }
            planned.push(self.proposed_set(&dir, i, 3, 2, vec![control_length])?);
            let mut reservations = 0;
            let mut own = std::collections::BTreeSet::new();
            for n in 0..25 {
                let id = self.id(&dir.join(format!("request-{i}-{n:02}")))?;
                own.insert(id);
                if !prefixes[i]
                    .objects()
                    .iter()
                    .any(|r| r.fields().object == id)
                {
                    reservations += 1;
                }
            }
            l::need(prefixes[i].objects().len() + reservations <= 54)?;
            for receipt in prefixes[i].objects() {
                l::need(
                    base.statement.closure[i]
                        .members
                        .contains(&encode_association(&a::Association::from_receipt(receipt)))
                        || own.contains(&receipt.fields().object),
                )?;
            }
            l::schedule_preflight(
                &prefixes[i],
                &planned,
                u64::try_from(reservations).map_err(|_| Error::Invalid)?,
            )?;
        }
        let mut rows: [Vec<a::Association>; 2] = [Vec::new(), Vec::new()];
        let mut sets: [Vec<[u8; 64]>; 2] = [Vec::new(), Vec::new()];
        for i in 0..2 {
            for n in 0..23 {
                rows[i].push(self.deposit(
                    &dir,
                    i,
                    n,
                    grant_slot(1, n),
                    &l::read(&content.join(format!("content-{n:02}")), 65536)?,
                )?);
                if n == 7 || n == 15 {
                    let batch = usize::from(n == 15);
                    sets[i].push(self.protect(
                        &dir,
                        i,
                        batch,
                        grant_slot(1, n),
                        &rows[i][batch * 8..batch * 8 + 8],
                    )?);
                }
            }
        }
        let mut associations = b"PNDRS12Y\x01".to_vec();
        associations.push(1);
        for n in 0..23 {
            for i in 0..2 {
                rows[i][n].encode(&mut associations);
            }
        }
        let association_path = dir.join("associations");
        self.stable(&association_path, &associations)?;
        let root = dir.join("root");
        if !root.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.backend,
                &self.kit,
                &draft,
                &content,
                &association_path,
                &root,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.owner(4, &fields)?;
        }
        let root_bytes = l::read(&root, 65536)?;
        lengths[1][23] = root_bytes.len() as u64;
        l::cumulative_preflight(&lengths, &control_lengths)?;
        for i in 0..2 {
            rows[i].push(self.deposit(&dir, i, 23, 2, &root_bytes)?);
            sets[i].push(self.protect(&dir, i, 2, 2, &rows[i][16..24])?);
        }
        let mut closure = base.statement.closure.clone();
        for i in 0..2 {
            closure[i].root = encode_association(&rows[i][23]);
            for row in &rows[i] {
                closure[i].members.push(encode_association(row));
            }
            closure[i].sets.extend(&sets[i]);
            let (grant, request, _) = self.proposed_set(
                &dir,
                i,
                3,
                2,
                vec![*control_lengths.last().ok_or(Error::Invalid)? as u32],
            )?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&grant);
            reference[32..].copy_from_slice(&request);
            closure[i].sets.push(reference);
        }
        let manifest = DataManifest {
            pair: checked(self.pair.identity())?,
            request,
            archive_digest: p::hash(archive, &self.m),
            archive_length: archive.len() as u64,
            descriptor_digest: p::hash(descriptor, &self.m),
            closure,
        };
        let plain = manifest.encode()?;
        l::need(plain.len() <= plain_bound)?;
        let slot_path = dir.join("control-slot");
        if !slot_path.exists() {
            let slot = (0..6)
                .find(|s| !self.work.join(format!("control-log-{s}")).exists())
                .ok_or(Error::Busy)?;
            l::write(&slot_path, &[slot])?;
        }
        let raw = l::read(&slot_path, 1)?;
        let slot = *raw.first().ok_or(Error::Invalid)?;
        let cipher = self.control(&dir, slot, &plain)?;
        let cipher_bytes = l::read(&cipher, 38980)?;
        let mut result = b"PNDR-S12H-DATA-STAGED-v1\n".to_vec();
        result.extend(request);
        for i in 0..2 {
            let association = self.deposit(&dir, i, 24, 2, &cipher_bytes)?;
            let reference = self.protect(&dir, i, 3, 2, std::slice::from_ref(&association))?;
            l::need(manifest.closure[i].sets.last() == Some(&reference))?;
            result.extend(encode_association(&rows[i][23]));
            result.extend(encode_association(&association));
            result.push(manifest.closure[i].sets.len() as u8);
            for reference in &manifest.closure[i].sets {
                result.extend(reference);
            }
        }
        let (after, after_snapshots, after_signed) = self.data_live()?;
        l::need(after.encode()? == base.encode()?)?;
        for i in 0..2 {
            let a = before[i].fields();
            let b = after_snapshots[i].fields();
            l::need(
                a.generation == b.generation
                    && a.session == b.session
                    && a.head == b.head
                    && a.publication == b.publication
                    && a.revision == b.revision
                    && a.cut == b.cut
                    && a.pending == b.pending
                    && a.ready == b.ready,
            )?;
        }
        let mut after_bytes = Vec::new();
        for snapshot in &after_signed {
            l::blob(&mut after_bytes, snapshot)?;
        }
        if !dir.join("authority-after").exists() {
            self.stable(&dir.join("authority-after"), &after_bytes)?;
        }
        self.stable(&dir.join("manifest"), &plain)?;
        self.stable(&dir.join("staged"), &result)?;
        Ok(result)
    }
    fn data_fetch(&mut self, provider: usize) -> Result<Vec<u8>> {
        l::need(
            self.data_enabled
                && provider < 2
                && self.local.is_none()
                && self.services.iter().all(|s| s.writer.is_none()),
        )?;
        let dir = self.work.join(format!("data-fetch-{provider}"));
        self.private_dir(&dir)?;
        let (prefix, bytes) = self.catalog_bytes(provider)?;
        let controls = self.opened_controls(&dir.join("controls"), &prefix, &bytes)?;
        let challenge = l::random()?;
        let raw = self.call(
            provider,
            v::OBSERVE,
            &self.services[provider].read,
            challenge,
            &v::observe_body(0, checked(self.pair.identity())?),
        )?;
        let observation = v::Observation::parse(&raw, &self.pair)?;
        let snapshot = checked(w::Snapshot::verify(
            &observation.snapshot,
            &self.pair,
            challenge,
            provider as u8,
        ))?;
        let mut scope = b"PNDR-S12H-DATA-SCOPE-v1\n".to_vec();
        scope.extend(checked(self.pair.identity())?);
        scope.extend(snapshot.fields().generation.to_be_bytes());
        scope.extend(snapshot.fields().session);
        for i in 0..2 {
            if i == provider {
                scope.extend(snapshot.fields().revision.to_be_bytes());
                scope.extend(snapshot.fields().cut);
            } else {
                scope.extend(0u64.to_be_bytes());
                scope.extend(checked(self.pair.identity())?);
            }
        }
        self.stable(&dir.join("data-only-scope"), &scope)?;
        let mut results = Vec::new();
        for (slot, cipher, plain) in controls {
            if !plain.starts_with(DATA_TAG) {
                checked(self.parse_intent(&plain))?;
                continue;
            }
            let manifest = DataManifest::parse(&plain)?;
            l::need(manifest.pair == checked(self.pair.identity())?)?;
            let mut closure = manifest.closure[provider].clone();
            let digest = p::hash(&cipher, &self.m);
            let matching = prefix
                .objects()
                .iter()
                .filter(|r| r.fields().digest == digest && r.fields().length == cipher.len() as u32)
                .collect::<Vec<_>>();
            l::need(matching.len() == 1)?;
            let own = encode_association(&a::Association::from_receipt(matching[0]));
            l::need(!closure.members.contains(&own))?;
            closure.members.push(own);
            l::need(closure.members.len() <= 54)?;
            for member in &closure.members {
                let n = prefix
                    .objects()
                    .iter()
                    .position(|r| encode_association(&a::Association::from_receipt(r)) == *member)
                    .ok_or(Error::Denied)?;
                prefix.objects()[n].verify_bytes(&bytes[n], &self.m)?;
            }
            let mut covered = std::collections::BTreeSet::new();
            for reference in &closure.sets {
                let protected = prefix
                    .retained_sets()
                    .iter()
                    .find(|p| {
                        p.fields().original_grant == reference[..32]
                            && p.fields().original_request == reference[32..]
                    })
                    .ok_or(Error::Denied)?;
                let f = protected.fields();
                let e = &self.services[provider].enrollment;
                l::need(
                    f.namespace == e.namespace && f.account == e.account && f.policy == e.policy,
                )?;
                for member in &f.members {
                    let a = encode_association(member);
                    l::need(closure.members.contains(&a))?;
                    covered.insert(a);
                }
            }
            l::need(covered.len() == closure.members.len())?;
            let candidate = dir.join(format!("dataset-{slot}"));
            self.private_dir(&candidate)?;
            let content = candidate.join("content");
            self.private_dir(&content)?;
            let root_index = closure
                .members
                .iter()
                .position(|m| *m == closure.root)
                .ok_or(Error::Denied)?;
            let start = root_index.checked_sub(23).ok_or(Error::Denied)?;
            l::need(start == 25)?;
            let mut associations = b"PNDRS12Y\x01".to_vec();
            associations.push(1);
            for n in 0..23 {
                for i in 0..2 {
                    let member = *manifest.closure[i]
                        .members
                        .get(start + n)
                        .ok_or(Error::Denied)?;
                    associations.extend(member);
                    if i == provider {
                        let index = prefix
                            .objects()
                            .iter()
                            .position(|r| {
                                encode_association(&a::Association::from_receipt(r)) == member
                            })
                            .ok_or(Error::Denied)?;
                        self.stable(&content.join(format!("content-{n:02}")), &bytes[index])?;
                    }
                }
            }
            self.stable(&candidate.join("associations"), &associations)?;
            let root_index = prefix
                .objects()
                .iter()
                .position(|r| encode_association(&a::Association::from_receipt(r)) == closure.root)
                .ok_or(Error::Denied)?;
            self.stable(&candidate.join("root"), &bytes[root_index])?;
            self.stable(&candidate.join("manifest"), &plain)?;
            let archive = candidate.join("native-archive");
            let descriptor = candidate.join("native-descriptor");
            let owner = candidate.join("owner-data");
            if !owner.exists() {
                let mut fields = Vec::new();
                for path in [
                    &self.backend,
                    &self.kit,
                    &candidate.join("root"),
                    &content,
                    &candidate.join("associations"),
                ] {
                    path_blob(&mut fields, path)?;
                }
                fields.push(provider as u8);
                for path in [&archive, &descriptor, &owner] {
                    path_blob(&mut fields, path)?;
                }
                self.owner(5, &fields)?;
            }
            l::need(
                l::read(&archive, 1300000)?.len() as u64 == manifest.archive_length
                    && p::hash(&l::read(&archive, 1300000)?, &self.m) == manifest.archive_digest
                    && p::hash(&l::read(&descriptor, 8192)?, &self.m) == manifest.descriptor_digest,
            )?;
            let mut record = Vec::new();
            record.push(slot);
            record.extend(manifest.request);
            record.extend(manifest.archive_digest);
            record.extend(manifest.archive_length.to_be_bytes());
            record.extend(manifest.descriptor_digest);
            path_blob(&mut record, &candidate)?;
            results.push(record);
        }
        l::need(!results.is_empty() && results.len() <= 6)?;
        let mut result = b"PNDR-S12H-DATA-FETCHED-v1\n".to_vec();
        result.push(provider as u8);
        l::blob(&mut result, &raw)?;
        result.push(results.len() as u8);
        for record in results {
            l::blob(&mut result, &record)?;
        }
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
            return self.resume_fence(true)?.ok_or(Error::IntegrityFailure);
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
            capacity: self.pair.capacity,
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
            let saved = self.work.join(if self.s13.is_some() {
                format!(
                    "recovered-writer-{}-{i}",
                    proof
                        .statement()
                        .generation
                        .checked_add(1)
                        .ok_or(Error::Invalid)?
                )
            } else {
                format!("recovered-writer-{i}")
            });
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
            self.stable(&saved, &raw)?;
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
        s17::delivery::catalog(&service.endpoint, &service.catalog, &self.m)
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
    /// Resume the exact durable FENCE operation before observing a new current
    /// transaction. A different advanced authority fails closed, never creates
    /// a second FENCE or overwrites the pre-FENCE restoration capsule.
    fn resume_fence(&mut self, adoption: bool) -> Result<Option<v::Transaction>> {
        if !adoption
            && (self.work.join("adoption-intent").exists()
                || self
                    .work
                    .join("recovered/unresolved-native-obligations")
                    .exists())
        {
            return Err(Error::Busy);
        }
        let dir = self.work.join("recovery-fence");
        let path = dir.join("statement");
        if !path.exists() {
            return Ok(None);
        }
        let saved =
            checked(self.parse_statement(&l::read(&path, self.pair.capacity.max_statement())?))?;
        l::need(saved.kind == w::FENCE && saved.pair == checked(self.pair.identity())?)?;
        let recovered = self.work.join("recovered");
        let base = v::Transaction::parse(
            &l::read(
                &recovered.join("current-transaction"),
                self.pair.capacity.max_body(),
            )?,
            &self.pair,
        )?;
        certificate(&self.pair, &base)?;
        let mut expected_native = base.statement.native.clone();
        expected_native.parent = expected_native.head;
        let expected_generation = if base.statement.kind == w::FENCE {
            base.statement
                .generation
                .checked_add(1)
                .ok_or(Error::Invalid)?
        } else {
            base.statement.generation
        };
        let expected_session = if base.statement.kind == w::FENCE {
            base.statement.next_session
        } else {
            base.statement.session
        };
        l::need(
            saved.native == expected_native
                && saved.generation == expected_generation
                && saved.session == expected_session,
        )?;
        if !adoption {
            let (prefix, bytes) = self.catalog_bytes(0)?;
            self.data_guard(&dir.join("controls"), &prefix, &bytes)?;
        }
        let tx = self.reconcile(&saved, false)?;
        let proof = certificate(&self.pair, &tx)?;
        let id = checked(saved.identity())?;
        let generation = saved.generation.checked_add(1).ok_or(Error::Invalid)?;
        let challenge = l::random()?;
        let catalogs = [self.catalog(0)?, self.catalog(1)?];
        let mut fetched = [Vec::new(), Vec::new()];
        for i in 0..2 {
            let own = proof
                .records()
                .iter()
                .filter(|r| r.fields().domain as usize == i)
                .max_by_key(|r| r.fields().revision)
                .ok_or(Error::Invalid)?;
            let raw = self.call(
                i,
                v::OBSERVE,
                &self.services[i].read,
                challenge,
                &v::observe_body(own.fields().revision, own.identity()),
            )?;
            let observation = v::Observation::parse(&raw, &self.pair)?;
            let snapshot = checked(w::Snapshot::verify(
                &observation.snapshot,
                &self.pair,
                challenge,
                i as u8,
            ))?;
            let f = snapshot.fields();
            if !f.ready
                || f.pending != [0; 32]
                || f.publication != id
                || f.head != saved.native.head
                || f.generation != generation
                || f.session != saved.next_session
                || f.revision != own.fields().revision
                || f.cut != own.identity()
            {
                return Err(Error::Stale);
            }
            for receipt in catalogs[i].objects() {
                fetched[i].push(self.fetch(i, receipt)?);
            }
            let closure = &saved.closure[i];
            l::need(
                closure.root == base.statement.closure[i].root
                    && base.statement.closure[i]
                        .members
                        .iter()
                        .all(|m| closure.members.contains(m)),
            )?;
            for member in &closure.members {
                let index = catalogs[i]
                    .objects()
                    .iter()
                    .position(|r| encode_association(&a::Association::from_receipt(r)) == *member)
                    .ok_or(Error::Denied)?;
                catalogs[i].objects()[index].verify_bytes(&fetched[i][index], &self.m)?;
            }
            let mut covered = std::collections::BTreeSet::new();
            for reference in &closure.sets {
                let protected = catalogs[i]
                    .retained_sets()
                    .iter()
                    .find(|p| {
                        p.fields().original_grant == reference[..32]
                            && p.fields().original_request == reference[32..]
                    })
                    .ok_or(Error::Denied)?;
                protected.current_at(self.now()?)?;
                let f = protected.fields();
                let e = &self.services[i].enrollment;
                l::need(
                    f.namespace == e.namespace && f.account == e.account && f.policy == e.policy,
                )?;
                for member in &f.members {
                    let association = encode_association(member);
                    l::need(closure.members.contains(&association))?;
                    covered.insert(association);
                }
            }
            l::need(covered.len() == closure.members.len())?;
        }
        let (_, _, owner_data) =
            self.restore_candidate(&recovered, &base.statement, 0, &catalogs[0], &fetched[0])?;
        self.stable(&dir.join("committed"), &tx.encode()?)?;
        self.install_writer(&proof)?;
        self.state = owner_data;
        Ok(Some(tx))
    }
    /// Fresh recovery consults both complete original-kit catalogs. It opens
    /// every retained owner-authenticated intent before resolving or fencing.
    fn recover(&mut self) -> Result<v::Transaction> {
        l::need(self.local.is_none())?;
        if let Some(tx) = self.resume_fence(false)? {
            return Ok(tx);
        }
        l::need(self.services.iter().all(|s| s.writer.is_none()))?;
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
        self.data_guard(&dir.join("controls"), &catalogs[0], &fetched[0])?;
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
            let intent = checked(self.parse_intent(&l::read(&plain, 32768)?))?;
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
        stable_private_file(path, bytes)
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
        let failure = |stage: &'static str, error: &Error| {
            let operation = match op {
                1 => "RESERVE",
                2 => "PUT",
                3 => "PROTECT",
                4 => "RENEW",
                5 => "RELEASE",
                6 => "EXPIRE",
                _ => "OTHER",
            };
            let _ = writeln!(
                std::io::stderr().lock(),
                "S23_ADMISSION_EXCHANGE_FAILURE operation={operation} stage={stage} class={error:?}"
            );
        };
        let request =
            a::request(op, cap, q, body).inspect_err(|error| failure("FRAMING", error))?;
        if self.s13.is_some() {
            return s13::admission(self, i, &request)
                .inspect_err(|error| failure("ARRANGEMENT_RPC", error));
        }
        let response = l::exchange(&self.services[i].endpoint, &request, 65536)
            .inspect_err(|error| failure("RPC", error))?;
        Ok(a::response_body(&response, op, &q)
            .inspect_err(|error| failure("RESPONSE_STATUS_OR_FRAME", error))?
            .to_vec())
    }
    fn deposit(
        &self,
        dir: &Path,
        i: usize,
        ordinal: usize,
        slot: usize,
        bytes: &[u8],
    ) -> Result<a::Association> {
        // Each original expression executes once; only a failure is diagnosed.
        macro_rules! traced {
            ($stage:literal, $action:expr) => {{ s17::deposit_stage(i, ordinal, $stage, || $action) }};
        }
        macro_rules! exchange {
            ($op:literal, $permission:expr, $request:expr, $body:expr) => {{
                #[cfg(test)]
                {
                    s17::deposit_ten(self, i, ordinal, $op, $permission, $request, $body)
                }
                #[cfg(not(test))]
                {
                    self.ten(i, $op, $permission, $request, $body)
                }
            }};
        }
        let receipt_path = dir.join(format!("receipt-{i}-{ordinal:02}"));
        let q = self.id(&dir.join(format!("request-{i}-{ordinal:02}")))?;
        let service = &self.services[i];
        let stage = service
            .funded
            .iter()
            .find(|c| c.fields().right == 1 && c.fields().grant == service.puts[slot].grant().id)
            .ok_or(Error::Denied)?;
        // A materialization may be durable even when its reply was lost. The
        // authenticated lifetime catalog recovers that exact request, without
        // another reservation or a replacement ciphertext identity.
        let ticket_path = dir.join(format!("ticket-{i}-{ordinal:02}"));
        let ticket_response_path = dir.join(format!("ticket-response-{i}-{ordinal:02}"));
        if !receipt_path.exists() && (ticket_path.exists() || ticket_response_path.exists()) {
            let original_admitted_at = u64::from_be_bytes(
                traced!(
                    "catalog_admission_time_read",
                    l::read(&dir.join(format!("admission-{i}-{ordinal:02}")), 8)
                )?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
            );
            let admitted_at = s17::current_local::retained_admission_time(
                &self.work,
                dir,
                i,
                ordinal,
                original_admitted_at,
            )?;
            let fields = a::TicketFields {
                namespace: service.enrollment.namespace,
                account: service.enrollment.account,
                policy: service.enrollment.policy,
                stage: stage.fields().grant,
                request: q,
                object: q,
                digest: p::hash(bytes, &self.m),
                generation: 1,
                length: u32::try_from(bytes.len()).map_err(|_| Error::Invalid)?,
                admitted_at,
                expires: admitted_at.checked_add(40).ok_or(Error::Invalid)?,
            };
            let ticket_raw = traced!(
                "catalog_retained_ticket_read",
                l::read(
                    if ticket_path.exists() {
                        &ticket_path
                    } else {
                        &ticket_response_path
                    },
                    a::TICKET_LEN,
                )
            )?;
            let observed_now = self.now()?;
            let ticket = traced!(
                "catalog_retained_ticket_verify",
                a::Ticket::verify_retained_request_timing(
                    &ticket_raw,
                    &service.enrollment.pin,
                    &fields,
                    observed_now,
                    &self.m,
                )
            )?;
            let prefix = traced!("retained_catalog", self.catalog(i))?;
            if let Some(receipt) = prefix
                .objects()
                .iter()
                .find(|r| r.fields().put_request == q)
            {
                traced!(
                    "catalog_receipt_bytes",
                    verify_catalog_deposit(&ticket, receipt, bytes, &self.m)
                )?;
                traced!(
                    "catalog_ticket_retention",
                    self.stable(&ticket_path, &ticket_raw)
                )?;
                traced!(
                    "catalog_receipt_retention",
                    self.stable(&receipt_path, receipt.bytes())
                )?;
            } else {
                // Historical authentication is only enough to recover an
                // existing receipt. It cannot authorize an expired PUT or a
                // replacement reservation/readmission when no receipt exists.
                traced!(
                    "catalog_unmaterialized_timing",
                    l::need(observed_now < fields.expires)
                )?;
                traced!(
                    "catalog_ticket_retention",
                    self.stable(&ticket_path, &ticket_raw)
                )?;
            }
        }
        let receipt = if receipt_path.exists() {
            traced!(
                "retained_receipt_read",
                l::read(&receipt_path, p::RECEIPT_LEN)
            )?
            .to_vec()
        } else {
            let time_path = dir.join(format!("admission-{i}-{ordinal:02}"));
            if !time_path.exists() {
                traced!(
                    "admission_time_retention",
                    l::write(&time_path, &self.now()?.to_be_bytes())
                )?;
            }
            let raw = traced!("admission_time_read", l::read(&time_path, 8))?;
            let now = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
            let expiry = now.checked_add(40).ok_or(Error::Invalid)?;
            let digest = p::hash(bytes, &self.m);
            let mut fields = a::TicketFields {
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
            let admitted = traced!(
                "reservation_admission",
                s17::current_local::reservation_admission_time(
                    self, dir, i, ordinal, stage, &fields,
                )
            )?;
            fields.admitted_at = admitted;
            fields.expires = admitted.checked_add(40).ok_or(Error::Invalid)?;
            let ticket_raw = if ticket_path.exists() {
                traced!("retained_ticket_read", l::read(&ticket_path, a::TICKET_LEN))?.to_vec()
            } else {
                let raw = exchange!(
                    1,
                    stage,
                    q,
                    &a::reserve_body(q, fields.length, digest, fields.expires)
                )?;
                if l::is_s28_path(&self.work) {
                    traced!(
                        "ticket_response_retention",
                        self.stable(&dir.join(format!("ticket-response-{i}-{ordinal:02}")), &raw)
                    )?;
                    traced!(
                        "ticket_response_verify",
                        a::Ticket::verify_request_timing(
                            &raw,
                            &service.enrollment.pin,
                            &fields,
                            self.now()?,
                            &self.m,
                        )
                    )?;
                } else {
                    traced!(
                        "ticket_response_verify",
                        a::Ticket::verify(&raw, &service.enrollment.pin, &fields, &self.m)
                    )?;
                }
                traced!("ticket_retention", self.stable(&ticket_path, &raw))?;
                raw
            };
            let ticket = traced!(
                "ticket_verify",
                if l::is_s28_path(&self.work) {
                    a::Ticket::verify_request_timing(
                        &ticket_raw,
                        &service.enrollment.pin,
                        &fields,
                        self.now()?,
                        &self.m,
                    )
                } else {
                    a::Ticket::verify(&ticket_raw, &service.enrollment.pin, &fields, &self.m)
                }
            )?;
            let mut body = ticket.bytes().to_vec();
            body.extend(bytes);
            let receipt = exchange!(2, stage, q, &body)?;
            let verified = traced!(
                "receipt_verify",
                p::Receipt::verify(
                    &receipt,
                    &service.enrollment.pin,
                    &service.enrollment.namespace,
                    &q,
                    &self.m,
                )
            )?;
            traced!(
                "receipt_bytes_verify",
                verified.verify_bytes(bytes, &self.m)
            )?;
            traced!("receipt_write", l::write(&receipt_path, &receipt))?;
            receipt
        };
        let verified = traced!(
            "retained_receipt_verify",
            p::Receipt::verify(
                &receipt,
                &service.enrollment.pin,
                &service.enrollment.namespace,
                &q,
                &self.m,
            )
        )?;
        traced!(
            "retained_bytes_verify",
            verified.verify_bytes(bytes, &self.m)
        )?;
        traced!(
            "grant_verify",
            l::need(
                verified.fields().put_grant == service.puts[slot].grant().id
                    && verified.fields().object == q
                    && verified.fields().generation == 1
            )
        )?;
        Ok(a::Association::from_receipt(&verified))
    }
    fn native_protection_plan(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        prefix: &c::VerifiedCatalogPrefix,
        proposed: &(p::Id, p::Id, Vec<u32>),
        members: &[a::Association],
    ) -> Result<CheckedProtectionPlan> {
        let plan = self.checked_protection_plan(dir, i, batch, slot, prefix, members)?;
        let fields = &plan.fields;
        l::need(
            (fields.original_grant, fields.original_request) == (proposed.0, proposed.1)
                && members.len() == proposed.2.len()
                && !members.is_empty()
                && members.len() <= 8
                && (batch < 127 || batch == 127 && members.len() == 1),
        )?;
        for (offset, (member, length)) in members.iter().zip(&proposed.2).enumerate() {
            let ordinal = if batch == 127 {
                127
            } else {
                batch * 8 + offset
            };
            let request = self.id(&dir.join(format!("request-{i}-{ordinal:02}")))?;
            l::need(
                member.object == request
                    && member.request == request
                    && member.grant == self.services[i].puts[slot].grant().id
                    && member.generation == 1
                    && member.length > 0
                    && if batch == 127 {
                        // Fresh control sealing may use less than the already
                        // checked prospective control allocation.
                        member.length <= *length
                    } else {
                        member.length == *length
                    },
            )?;
        }
        Ok(plan)
    }
    fn checked_protection_plan(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        prefix: &c::VerifiedCatalogPrefix,
        members: &[a::Association],
    ) -> Result<CheckedProtectionPlan> {
        let fields = self.protection_fields(dir, i, batch, slot, members)?;
        let latest = prefix
            .retained_sets()
            .iter()
            .find(|set| {
                set.fields().original_grant == fields.original_grant
                    && set.fields().original_request == fields.original_request
            })
            .cloned();
        Ok(CheckedProtectionPlan {
            dir: dir.to_path_buf(),
            domain: i,
            batch,
            slot,
            fields,
            latest,
        })
    }
    fn protection_fields(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        members: &[a::Association],
    ) -> Result<a::ProtectedFields> {
        let service = &self.services[i];
        let sponsor = service
            .funded
            .iter()
            .find(|c| c.fields().right == 2 && c.fields().stage == service.puts[slot].grant().id)
            .ok_or(Error::Denied)?;
        let q = self.id(&dir.join(format!("set-{i}-{batch}")))?;
        let time = dir.join(format!("set-time-{i}-{batch}"));
        if !time.exists() {
            l::write(&time, &self.now()?.to_be_bytes())?;
        }
        let raw = l::read(&time, 8)?;
        let now = u64::from_be_bytes(raw.as_slice().try_into().map_err(|_| Error::Invalid)?);
        let mut members = members.to_vec();
        members.sort_by_key(|m| m.object);
        let units = a::set_units(&members)?;
        let duration = if self.expiry_subset && dir == self.work.join("version-0") {
            l::need(now == 100)?;
            if batch < 3 { 160 } else { 80 }
        } else {
            80
        };
        let until = if l::is_s28_capacity_path(&self.work) {
            s17::current_local::retention_until(
                &self.work,
                dir,
                i,
                batch,
                now.checked_add(duration).ok_or(Error::Invalid)?,
            )?
        } else if let Some(context) = &self.s13 {
            l::need(context.retention_until > now && context.retention_until <= 1000)?;
            context.retention_until
        } else {
            now.checked_add(duration)
                .filter(|until| *until <= 1000)
                .ok_or(Error::Invalid)?
        };
        let until = s17::current_local::retention_until(&self.work, dir, i, batch, until)?;
        Ok(a::ProtectedFields {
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
        })
    }
    fn protect(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        members: &[a::Association],
    ) -> Result<[u8; 64]> {
        self.protect_checked(dir, i, batch, slot, members, None)
    }
    fn protect_preflighted(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        members: &[a::Association],
        plan: &CheckedProtectionPlan,
    ) -> Result<[u8; 64]> {
        self.protect_checked(dir, i, batch, slot, members, Some(plan))
    }
    fn protect_checked(
        &self,
        dir: &Path,
        i: usize,
        batch: usize,
        slot: usize,
        members: &[a::Association],
        plan: Option<&CheckedProtectionPlan>,
    ) -> Result<[u8; 64]> {
        macro_rules! traced {
            ($stage:literal, $action:expr) => {{ s17::deposit_stage(i, batch, $stage, || $action) }};
        }
        let fields = traced!(
            "protect_fields",
            self.protection_fields(dir, i, batch, slot, members)
        )?;
        if let Some(plan) = plan {
            traced!(
                "protect_plan",
                l::need(
                    plan.dir == dir
                        && plan.domain == i
                        && plan.batch == batch
                        && plan.slot == slot
                        && plan.fields == fields,
                )
            )?;
        }
        let service = &self.services[i];
        let sponsor = service
            .funded
            .iter()
            .find(|cap| {
                cap.fields().right == 2 && cap.fields().stage == service.puts[slot].grant().id
            })
            .ok_or(Error::Denied)?;
        let q = fields.original_request;
        let until = fields.until;
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&fields.original_grant);
        reference[32..].copy_from_slice(&q);
        traced!(
            "protect_expected_retention",
            self.stable(
                &dir.join(format!("expected-{i}-{batch}")),
                &fields.expected_body(&service.enrollment.pin)?,
            )
        )?;
        let verify_protection = |raw: &[u8]| -> Result<a::Protected> {
            if l::is_s28_path(&self.work) {
                traced!(
                    "protect_response_retention",
                    self.stable(&dir.join(format!("protected-response-{i}-{batch}")), raw)
                )?;
            }
            let checked = traced!(
                "protect_response_verify",
                self.verify_protection_fields(i, &fields, raw)
            )?;
            if l::is_s28_path(&self.work) {
                traced!(
                    "protect_checked_retention",
                    self.stable(
                        &s17::current_local::expected_path(&self.work, dir, i, batch),
                        &checked.fields().expected_body(&service.enrollment.pin)?,
                    )
                )?;
            }
            Ok(checked)
        };
        let receipt_path = dir.join(format!("protected-{i}-{batch}"));
        let response = if receipt_path.exists() {
            traced!(
                "protect_retained_read",
                l::read(&receipt_path, a::MAX_PROTECTED)
            )?
            .to_vec()
        } else if let Some(plan) = plan {
            if let Some(latest) = &plan.latest {
                // The authenticated preflight exposes the latest renewal, not
                // just the original S10 result. Preserve its exact refusal.
                verify_protection(latest.bytes())?;
            }
            self.ten(i, 3, sponsor, q, &a::protect_body(until, &fields.members)?)?
        } else {
            let prefix = traced!("protect_catalog", self.catalog(i))?;
            if let Some(retained) = prefix.retained_sets().iter().find(|set| {
                set.fields().original_request == q
                    && set.fields().original_grant == sponsor.fields().grant
            }) {
                // Full expected fields include members, request, grant, term,
                // account/policy, charge and generation, never a mere marker.
                verify_protection(retained.bytes())?;
                retained.bytes().to_vec()
            } else {
                traced!(
                    "protect_schedule",
                    l::schedule_preflight_for_capacity(
                        &prefix,
                        &[(
                            sponsor.fields().grant,
                            q,
                            fields.members.iter().map(|m| m.length).collect(),
                        )],
                        0,
                        self.pair.capacity,
                    )
                )?;
                self.ten(i, 3, sponsor, q, &a::protect_body(until, &fields.members)?)?
            }
        };
        verify_protection(&response)?;
        traced!(
            "protect_receipt_retention",
            self.stable(&receipt_path, &response)
        )?;
        Ok(reference)
    }
    fn verify_protection_fields(
        &self,
        i: usize,
        fields: &a::ProtectedFields,
        raw: &[u8],
    ) -> Result<a::Protected> {
        let pin = &self.services[i].enrollment.pin;
        if l::is_s28_path(&self.work) {
            a::Protected::verify_request_timing(raw, pin, fields, self.now()?, &self.m)
        } else {
            a::Protected::verify(raw, pin, fields, &self.m)
        }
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
        let root_role = if self.fault_root && version == 0 && self.local.is_some() {
            13
        } else {
            4
        };
        let root_role = if version == 0 && self.local.is_some() && self.fork_initial.is_some() {
            15
        } else {
            root_role
        };
        self.stable(&dir.join("root-role"), &[root_role])?;
        if root_role == 15 {
            let local = self.local.as_ref().ok_or(Error::Denied)?;
            let initial = self.fork_initial.as_ref().ok_or(Error::Denied)?;
            let mut binding = p::hash(&l::read(local, 100000)?, &self.m).to_vec();
            binding.extend(p::hash(&l::read(initial, 100000)?, &self.m));
            self.stable(&dir.join("fork-producer-inputs"), &binding)?;
        }
        let schedule = if self.expiry_subset && version == 0 {
            [100u64, 160, 80]
        } else {
            [0u64, 80, 80]
        };
        let schedule_bytes = schedule
            .into_iter()
            .flat_map(u64::to_be_bytes)
            .collect::<Vec<_>>();
        self.stable(&dir.join("protection-schedule"), &schedule_bytes)?;
        self.stable(&dir.join("native-binding"), &binding.encode())?;
        self.stable(&dir.join("native-descriptor"), descriptor)?;
        self.stable(&dir.join("native-archive"), archive)?;
        let statement_path = dir.join("statement");
        if statement_path.exists() {
            let statement = checked(self.parse_statement(&l::read(
                &statement_path,
                self.pair.capacity.max_statement(),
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
                    fields.push(0);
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
            for path in [&self.backend, &self.kit, &draft, &content, &assoc_path] {
                path_blob(&mut fields, path)?;
            }
            if root_role == 15 {
                path_blob(&mut fields, self.local.as_ref().ok_or(Error::Denied)?)?;
                path_blob(
                    &mut fields,
                    self.fork_initial.as_ref().ok_or(Error::Denied)?,
                )?;
            }
            path_blob(&mut fields, &root)?;
            self.owner(root_role, &fields)?;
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
            capacity: self.pair.capacity,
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
        if self.s13.is_some() {
            return s13::owner(self, role, fields);
        }
        let root = owner_private_root(
            &self.work,
            &[
                Some(self.original.as_path()),
                Some(self.backend.as_path()),
                Some(self.kit.as_path()),
                Some(self.state.as_path()),
                self.local.as_deref(),
                self.fork_initial.as_deref(),
            ],
        )?;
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
                .env("PNDR_S12H_PRIVATE_DIR", root)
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
        let request = v::request_for_capacity(op, cap, q, body, self.pair.capacity)?;
        let response = l::exchange(&self.services[i].endpoint, &request, v::MAX_WIRE)?;
        Ok(v::response_body_for_capacity(&response, op, &q, self.pair.capacity)?.to_vec())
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
    /// Public CURRENT is a read: distinguish only an absent original A peer
    /// before dispatch. Internal recovery and mutation calls keep their errors.
    fn public_current(
        &self,
        body: &[u8],
    ) -> std::result::Result<Vec<u8>, l::ObservationExchangeError> {
        use l::ObservationExchangeError::Fault;
        l::need(body.is_empty()).map_err(Fault)?;
        let query = l::random().map_err(Fault)?;
        let request = v::request_for_capacity(
            v::CURRENT,
            &self.services[0].read,
            query,
            &[],
            self.pair.capacity,
        )
        .map_err(Fault)?;
        let response = l::observation_exchange(&self.services[0].endpoint, &request, v::MAX_WIRE)?;
        let tx = v::Transaction::parse(
            v::response_body_for_capacity(&response, v::CURRENT, &query, self.pair.capacity)
                .map_err(Fault)?,
            &self.pair,
        )
        .map_err(Fault)?;
        certificate(&self.pair, &tx).map_err(Fault)?;
        tx.encode().map_err(Fault)
    }
    fn observe(&self, challenge: p::Id, floors: [(u64, p::Id); 2]) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..2 {
            let result = v::request_for_capacity(
                v::OBSERVE,
                &self.services[i].read,
                challenge,
                &v::observe_body(floors[i].0, floors[i].1),
                self.pair.capacity,
            )
            .map_err(l::ObservationExchangeError::Fault)
            .and_then(|request| {
                l::observation_exchange(&self.services[i].endpoint, &request, v::MAX_WIRE)
            })
            .and_then(|response| {
                v::response_body_for_capacity(&response, v::OBSERVE, &challenge, self.pair.capacity)
                    .map(|raw| raw.to_vec())
                    .map_err(l::ObservationExchangeError::Fault)
            })
            .and_then(|raw| {
                let observation = v::Observation::parse(&raw, &self.pair)
                    .map_err(l::ObservationExchangeError::Fault)?;
                checked(w::Snapshot::verify(
                    &observation.snapshot,
                    &self.pair,
                    challenge,
                    i as u8,
                ))
                .map_err(l::ObservationExchangeError::Fault)?;
                Ok(raw)
            });
            match result {
                Ok(raw) => {
                    out.push(0);
                    let _ = l::blob(&mut out, &raw);
                }
                Err(e) => {
                    out.push(match e {
                        l::ObservationExchangeError::Unavailable => 1,
                        l::ObservationExchangeError::Fault(error) => status(error),
                    });
                    let _ = l::blob(&mut out, &[]);
                }
            }
        }
        out
    }
    /// Read-only measurements from complete authenticated original catalogs.
    /// Funded ledger spend is not exposed by READ; its presence byte is UNKNOWN.
    fn catalog_metrics(&self) -> Result<Vec<u8>> {
        let now = self.now()?;
        let pair_id = checked(self.pair.identity())?;
        let mut result = b"PNDR-S12H-CATALOG-METRICS-v1\n".to_vec();
        result.extend(now.to_be_bytes());
        result.extend(pair_id);
        for i in 0..2 {
            let prefix = self.catalog(i)?;
            let challenge = l::random()?;
            let raw = self.call(
                i,
                v::OBSERVE,
                &self.services[i].read,
                challenge,
                &v::observe_body(0, pair_id),
            )?;
            let observation = v::Observation::parse(&raw, &self.pair)?;
            let snapshot = checked(w::Snapshot::verify(
                &observation.snapshot,
                &self.pair,
                challenge,
                i as u8,
            ))?;
            let mut stored = 0u64;
            for receipt in prefix.objects() {
                stored = stored
                    .checked_add(u64::from(receipt.fields().length))
                    .ok_or(Error::Invalid)?;
            }
            let mut members = 0u64;
            let mut lifetime = 0u64;
            let mut expired = 0u64;
            for protected in prefix.retained_sets() {
                let f = protected.fields();
                l::need(now >= f.recorded_at)?;
                members = members
                    .checked_add(f.members.len() as u64)
                    .ok_or(Error::Invalid)?;
                for member in &f.members {
                    lifetime = lifetime
                        .checked_add(u64::from(member.length))
                        .ok_or(Error::Invalid)?;
                }
                expired = expired
                    .checked_add(u64::from(now >= f.until))
                    .ok_or(Error::Invalid)?;
            }
            result.push(i as u8);
            result.extend(prefix.count().to_be_bytes());
            result.extend(prefix.tail());
            for value in [
                prefix.objects().len() as u64,
                stored,
                prefix.retained_sets().len() as u64,
                members,
                lifetime,
                prefix.renewal_count(),
                expired,
            ] {
                result.extend(value.to_be_bytes());
            }
            result.push(u8::from(snapshot.fields().ready));
            result.push(0); // spent_known=0: UNKNOWN; no invented amount follows.
            result.extend(challenge);
            l::blob(&mut result, &observation.snapshot)?;
        }
        l::need(self.now()? == now)?;
        Ok(result)
    }
    fn barrier(&self, native: &w::NativeBinding) -> Result<()> {
        // Instrumentation only. The maintained native commit path already
        // obtained its permit and must perform its own final authority check.
        self.pause(4, native.command, native.command_kind == 3)
    }
    /// Every phase is retried only as the exact same retained statement. A lost
    /// response is reconciled from signed records rather than elapsed time.
    fn reconcile(&self, s: &w::Statement, abort: bool) -> Result<v::Transaction> {
        self.reconcile_with_abort_peer(s, abort, None)
    }
    fn reconcile_stage<T>(
        &self,
        stage: &'static str,
        domain: usize,
        op: u8,
        action: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if self.pair.capacity != w::Capacity::S28LocalV1 {
            return action();
        }
        let started = Instant::now();
        let result = action();
        let outcome = match &result {
            Ok(_) => "OK",
            Err(error) => match error {
                Error::Denied => "DENIED",
                Error::Invalid => "INVALID",
                Error::ImmutableConflict => "IMMUTABLE_CONFLICT",
                Error::Busy => "BUSY",
                Error::MissingObject => "MISSING_OBJECT",
                Error::IntegrityFailure => "INTEGRITY_FAILURE",
                Error::StorageUnavailable => "STORAGE_UNAVAILABLE",
                Error::PersistenceUncertain => "PERSISTENCE_UNCERTAIN",
                Error::Stale => "STALE",
            },
        };
        eprintln!(
            "S28_RECONCILE stage={stage} domain={domain} op={op} elapsed_ms={} outcome={outcome}",
            started.elapsed().as_millis(),
        );
        result
    }
    fn reconcile_with_abort_peer(
        &self,
        s: &w::Statement,
        abort: bool,
        abort_peer: Option<&w::Record>,
    ) -> Result<v::Transaction> {
        l::need(abort || abort_peer.is_none())?;
        let id = checked(s.identity())?;
        let cap = |i: usize| -> Result<&j::Capability12> {
            if s.kind == w::FENCE {
                Ok(&self.services[i].recovery)
            } else {
                self.services[i].writer.as_ref().ok_or(Error::Denied)
            }
        };
        let record = |raw: Vec<u8>| checked(w::Record::parse(&raw, &self.pair));
        let a = match self.reconcile_stage("GET_PREPARED", 0, v::GET, || self.get(0, id)) {
            Ok(tx) => tx
                .records
                .into_iter()
                .find(|r| r.fields().phase == w::PREPARED_A)
                .ok_or(Error::IntegrityFailure)?,
            Err(Error::MissingObject) => {
                if self.s13.is_some() {
                    self.reconcile_stage("RETAIN_PREVIOUS", 1, v::RETAIN_TERMINAL, || {
                        s13::retain_previous(self)
                    })?;
                }
                // Exact owner-authenticated Statement is already durable;
                // no publication mutation has occurred before this hook.
                self.pause(8, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
                let completed = self.work.join("pause-8.done");
                let completed = if self.pause_mask & 16 != 0
                    && s.kind == w::PUBLISH
                    && s.native.command_kind != 3
                    && completed.exists()
                {
                    l::read(&completed, 32)?.to_vec()
                } else {
                    Vec::new()
                };
                let body = v::prepare_body(s, None)?;
                let response = self.reconcile_stage("PREPARE", 0, v::PREPARE, || {
                    if prelock_response_budget(
                        self.pause_mask,
                        0,
                        v::PREPARE,
                        s.kind,
                        s.native.command_kind == 3,
                        id,
                        &completed,
                    ) {
                        let request = v::request(v::PREPARE, cap(0)?, s.request, &body)?;
                        let response = l::exchange_s12h_prelock(
                            &self.services[0].endpoint,
                            &request,
                            v::MAX_WIRE,
                        )?;
                        Ok(v::response_body(&response, v::PREPARE, &s.request)?.to_vec())
                    } else {
                        self.call(0, v::PREPARE, cap(0)?, s.request, &body)
                    }
                })?;
                record(response)?
            }
            Err(e) => return Err(e),
        };
        let retained = self.reconcile_stage("GET_DECISION", 0, v::GET, || self.get(0, id))?;
        let new_decision = !retained
            .records
            .iter()
            .any(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT));
        let already_settled = retained
            .records
            .iter()
            .any(|r| matches!(r.fields().phase, w::SETTLED_COMMIT | w::SETTLED_ABORT));
        // Exact settled re-entry is observation only: its provider-signed
        // decision and both completed effects are already retained.
        if already_settled {
            return Ok(retained);
        }
        let decision = if let Some(d) = retained
            .records
            .into_iter()
            .find(|r| matches!(r.fields().phase, w::COMMIT | w::ABORT))
        {
            d
        } else if abort {
            record(self.reconcile_stage("ABORT", 0, v::ABORT, || {
                self.call(
                    0,
                    v::ABORT,
                    &self.services[0].recovery,
                    id,
                    &v::decide_body(id, abort_peer),
                )
            })?)?
        } else {
            let b = match self.reconcile_stage("GET_PREPARED", 1, v::GET, || self.get(1, id)) {
                Ok(tx) => tx
                    .records
                    .into_iter()
                    .find(|r| r.fields().phase == w::PREPARED_B)
                    .ok_or(Error::ImmutableConflict)?,
                Err(Error::MissingObject) => {
                    record(self.reconcile_stage("PREPARE", 1, v::PREPARE, || {
                        self.call(
                            1,
                            v::PREPARE,
                            cap(1)?,
                            s.request,
                            &v::prepare_body(s, Some(&a))?,
                        )
                    })?)?
                }
                Err(e) => return Err(e),
            };
            self.pause(5, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
            record(self.reconcile_stage("COMMIT", 0, v::COMMIT, || {
                self.call(0, v::COMMIT, cap(0)?, id, &v::decide_body(id, Some(&b)))
            })?)?
        };
        // Actual signed A decision is durable before this instrumentation.
        if new_decision {
            self.pause(6, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
        }
        let resolved = record(self.reconcile_stage("RESOLVE", 1, v::RESOLVE, || {
            self.call(
                1,
                v::RESOLVE,
                &self.services[1].recovery,
                id,
                &v::resolve_body(s, &a, &decision)?,
            )
        })?)?;
        self.reconcile_stage("SETTLE", 0, v::SETTLE, || {
            self.call(
                0,
                v::SETTLE,
                &self.services[0].recovery,
                id,
                &v::settle_body(id, &resolved),
            )
        })?;
        // Actual Bresolve and Asettle completed; only the coordinator reply is
        // withheld. Restart reconciliation reads the retained signed effects.
        if !already_settled {
            self.pause(7, id, s.kind == w::PUBLISH && s.native.command_kind == 3)?;
        }
        let tx = self.reconcile_stage("GET_COMPLETED", 0, v::GET, || self.get(0, id))?;
        Ok(tx)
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
fn prelock_response_budget(
    mask: u8,
    domain: usize,
    op: u8,
    kind: u8,
    bootstrap: bool,
    statement: p::Id,
    stage8_completed: &[u8],
) -> bool {
    mask & 16 != 0
        && domain == 0
        && op == v::PREPARE
        && kind == w::PUBLISH
        && !bootstrap
        && stage8_completed == statement
}
fn path_blob(out: &mut Vec<u8>, p: &Path) -> Result<()> {
    l::blob(out, p.to_str().ok_or(Error::Invalid)?.as_bytes())
}
// The plan already scopes every owner input. Select only their common private
// allocation; the child never inherits or substitutes an experiment default.
fn owner_private_root(work: &Path, paths: &[Option<&Path>]) -> Result<PathBuf> {
    l::inside(work)?;
    let mut root = work.to_path_buf();
    for path in paths.iter().flatten() {
        l::inside(path)?;
        while !path.starts_with(&root) {
            l::need(root.pop())?;
        }
    }
    l::inside(&root)?;
    let raw = root.as_os_str().as_encoded_bytes();
    l::need(
        raw.len() <= 1000
            && raw.first() == Some(&b'/')
            && raw[1..].split(|byte| *byte == b'/').all(|part| {
                !part.is_empty() && part != b"." && part != b".." && !part.contains(&0)
            }),
    )?;
    let allocation = pndr_mailbox::private_root(&root)?;
    l::need(
        allocation
            .metadata()
            .map_err(|_| Error::StorageUnavailable)?
            .permissions()
            .mode()
            & 0o7777
            == 0o700,
    )?;
    Ok(root)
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
    l::need(a.length > 0 && a.length as usize <= p::MAX_OBJECT && a.generation > 0)?;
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
struct LaboratoryOptions {
    native_worker: Option<PathBuf>,
    pause_endpoint: Option<PathBuf>,
    pause_mask: u8,
    fault_root: bool,
    expiry_subset: bool,
    fork_initial: Option<PathBuf>,
    data_enabled: bool,
}
fn laboratory_options(r: &mut l::Cursor<'_>) -> Result<LaboratoryOptions> {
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
        let endpoint = optional(r)?;
        let mask = r.byte()?;
        l::need(mask & !31 == 0 && (mask == 0 || endpoint.is_some()))?;
        (worker, endpoint, mask)
    };
    let mut fault_root = false;
    let mut expiry_subset = false;
    let mut fork_initial = None;
    let mut data_enabled = false;
    let mut phase = 0;
    while r.end().is_err() {
        let tag = r.take(9)?;
        if tag == b"PNDRS12F\x01" || tag == b"PNDRS12F\x02" {
            l::need(phase == 0)?;
            if tag == b"PNDRS12F\x01" {
                l::need(r.byte()? == 13)?;
                fault_root = true;
            } else {
                l::need(r.byte()? == 15)?;
                fork_initial = Some(r.path()?);
            }
            phase = 1;
        } else if tag == b"PNDRS12E\x01" {
            l::need(phase <= 1 && !expiry_subset && u64::from_be_bytes(r.array()?) == 160)?;
            expiry_subset = true;
            phase = 2;
        } else {
            l::need(tag == b"PNDRS12D\x01" && phase <= 2 && !data_enabled && r.byte()? == 1)?;
            data_enabled = true;
            phase = 3;
        }
    }
    r.end()?;
    Ok(LaboratoryOptions {
        native_worker,
        pause_endpoint,
        pause_mask,
        fault_root,
        expiry_subset,
        fork_initial,
        data_enabled,
    })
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
    let LaboratoryOptions {
        native_worker,
        pause_endpoint,
        pause_mask,
        fault_root,
        expiry_subset,

        fork_initial,
        data_enabled,
    } = laboratory_options(&mut r)?;
    l::need(fork_initial.is_none() || (local.is_some() && writers.is_some() && !data_enabled))?;
    l::need(!data_enabled || (local.is_none() && writers.is_none()))?;
    pndr_mailbox::private_root(&work)?;
    let owner_root = owner_private_root(
        &work,
        &[
            Some(original.as_path()),
            Some(backend.as_path()),
            Some(kit.as_path()),
            Some(state.as_path()),
            local.as_deref(),
            fork_initial.as_deref(),
        ],
    )?;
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
                        .env("PNDR_S12H_PRIVATE_DIR", &owner_root)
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
        s13: None,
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
        fault_root,
        expiry_subset,
        fork_initial,
        data_enabled,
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
    // Explicit DATA mode has no authority-changing or native-materialization
    // operations, even before a DATA candidate has been staged/discovered.
    if c.data_enabled && !matches!(op, 1 | 2 | 8 | 9 | 10) {
        return Err(Error::Denied);
    }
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
        8 => {
            r.end()?;
            c.catalog_metrics()
        }
        9 => {
            let descriptor = r.blob(8192)?;
            let n = u64::from_be_bytes(r.array()?) as usize;
            l::need(n > 0 && n <= 1300000)?;
            let archive = r.take(n)?;
            r.end()?;
            c.data_stage(descriptor, archive)
        }
        10 => {
            let provider = r.byte()? as usize;
            r.end()?;
            c.data_fetch(provider)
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
    let result = if op[0] == 2 {
        c.public_current(&body)
    } else {
        handle(c, op[0], &body).map_err(l::ObservationExchangeError::Fault)
    };
    let response = native_response(result);
    s.write_all(&response)
        .map_err(|_| Error::PersistenceUncertain)
}
fn native_response(result: std::result::Result<Vec<u8>, l::ObservationExchangeError>) -> Vec<u8> {
    let (status, bytes) = match result {
        Ok(v) => (0, v),
        Err(l::ObservationExchangeError::Unavailable) => (1, Vec::new()),
        Err(l::ObservationExchangeError::Fault(e)) => (status(e), Vec::new()),
    };
    let mut response = RESPONSE.to_vec();
    response.push(status);
    response.extend((bytes.len() as u64).to_be_bytes());
    response.extend(bytes);
    response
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

#[cfg(test)]
mod catalog_deposit_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed(key: &SigningKey, domain: &[u8], kind: u8, mut raw: Vec<u8>) -> Vec<u8> {
        let mut message = domain.to_vec();
        message.push(kind);
        message.extend((raw.len() as u32).to_be_bytes());
        message.extend(&raw);
        raw.extend(key.sign(&message).to_bytes());
        raw
    }

    #[test]
    fn late_completion_catalog_recovery_authenticates_old_ticket_and_every_receipt_binding()
    -> Result<()> {
        // Genuine provider signatures and public synthetic ciphertext only.
        // No Store, wallet, provider process or retained fixture is opened.
        let metrics = Metrics::default();
        let key = SigningKey::from_bytes(&[41; 32]);
        let pin = p::Pin::new([42; 32], key.verifying_key().to_bytes(), &metrics)?;
        let bytes = b"exact-original-sealed-ciphertext";
        let planned = a::TicketFields {
            namespace: [43; 32],
            account: [44; 32],
            policy: [45; 32],
            stage: [46; 32],
            request: [47; 32],
            object: [47; 32],
            digest: p::hash(bytes, &metrics),
            generation: 1,
            length: bytes.len() as u32,
            admitted_at: 100,
            expires: 140,
        };
        let mut ticket_raw = b"PNDRS10T\x01\x01".to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &planned.namespace,
            &planned.account,
            &planned.policy,
            &planned.stage,
            &planned.request,
            &planned.object,
            &planned.digest,
        ] {
            ticket_raw.extend(id);
        }
        ticket_raw.extend(planned.generation.to_be_bytes());
        ticket_raw.extend(planned.length.to_be_bytes());
        ticket_raw.extend(101u64.to_be_bytes());
        ticket_raw.extend(planned.expires.to_be_bytes());
        let ticket_raw = signed(&key, b"CEC-PNDR-S10-AUTH\x01", 2, ticket_raw);
        let ticket =
            a::Ticket::verify_retained_request_timing(&ticket_raw, &pin, &planned, 1000, &metrics)?;
        assert!(
            a::Ticket::verify_request_timing(&ticket_raw, &pin, &planned, 1000, &metrics).is_err()
        );
        let receipt = |changed: Option<usize>| -> Result<p::Receipt> {
            let mut raw = b"PNDRS09A\x01\x01".to_vec();
            raw.extend(pin.network());
            raw.extend(pin.service());
            raw.extend(planned.namespace);
            raw.extend(planned.stage);
            raw.extend(planned.request);
            raw.extend(planned.object);
            raw.extend(planned.length.to_be_bytes());
            raw.extend(planned.digest);
            raw.extend(1u64.to_be_bytes());
            raw.extend(planned.generation.to_be_bytes());
            if let Some(offset) = changed {
                raw[offset] = raw[offset].wrapping_add(1);
            }
            let raw = signed(&key, b"CEC-PNDR-S09-AUTH\x01", 2, raw);
            let namespace = raw[74..106].try_into().map_err(|_| Error::Invalid)?;
            let object = raw[170..202].try_into().map_err(|_| Error::Invalid)?;
            p::Receipt::verify(&raw, &pin, &namespace, &object, &metrics)
        };
        let exact = receipt(None)?;
        verify_catalog_deposit(&ticket, &exact, bytes, &metrics)?;
        assert!(verify_catalog_deposit(&ticket, &exact, b"changed-ciphertext", &metrics).is_err());
        // Namespace, grant, request, object, length, digest and generation.
        for offset in [74, 106, 138, 170, 205, 206, 253] {
            assert!(
                verify_catalog_deposit(&ticket, &receipt(Some(offset))?, bytes, &metrics).is_err()
            );
        }
        let mut corrupt = ticket_raw;
        *corrupt.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(
            a::Ticket::verify_retained_request_timing(&corrupt, &pin, &planned, 1000, &metrics)
                .is_err()
        );
        let mut changed = planned;
        changed.admitted_at = 102;
        assert!(
            a::Ticket::verify_retained_request_timing(
                ticket.bytes(),
                &pin,
                &changed,
                1000,
                &metrics
            )
            .is_err()
        );
        Ok(())
    }
}

#[cfg(test)]
mod stable_file_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn retained_archive_uses_exact_length_and_preserves_private_guards() -> Result<()> {
        let root = Path::new(l::PRIVATE).join(format!(
            "stable-file-test-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let result = (|| {
            let path = root.join("archive");
            let mut expected = vec![7; 6 * 1024 * 1024 + 1];
            stable_private_file(&path, &expected)?;
            stable_private_file(&path, &expected)?;
            expected[0] = 8;
            l::need(stable_private_file(&path, &expected).is_err())?;
            expected[0] = 7;
            l::need(stable_private_file(&path, &expected[..expected.len() - 1]).is_err())?;
            expected.push(9);
            l::need(stable_private_file(&path, &expected).is_err())?;
            expected.pop();
            stable_private_file(&path, &expected)?;

            let link = root.join("linked-archive");
            symlink(&path, &link).map_err(|_| Error::StorageUnavailable)?;
            l::need(stable_private_file(&link, &expected).is_err())?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .map_err(|_| Error::StorageUnavailable)?;
            l::need(stable_private_file(&path, &expected).is_err())
        })();
        // Only this newly created, synthetic fixture is disposable.
        let cleanup = std::fs::remove_dir_all(&root).map_err(|_| Error::StorageUnavailable);
        result.and(cleanup)
    }
}

#[cfg(test)]
mod pause_tests {
    use super::*;
    fn pause_socket_control(
        budget: PauseAckBudget,
        action: impl FnOnce(&mut UnixStream, &std::sync::mpsc::Receiver<()>) -> Result<()>,
    ) -> Result<(Result<()>, Result<()>)> {
        let (mut coordinator, mut parent) =
            UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        parent
            .set_read_timeout(Some(Duration::from_secs(2)))
            .and_then(|_| parent.set_write_timeout(Some(Duration::from_secs(2))))
            .map_err(|_| Error::StorageUnavailable)?;
        let (done, completed) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = pause_exchange(&mut coordinator, 5, [2; 32], budget);
            drop(coordinator);
            let _ = done.send(());
            result
        });
        // Always close and join, including when a peer assertion fails.
        let peer_result = (|| {
            let mut expected = b"PNDR-NATIVE-INTEGRATION-BARRIER-v1\n".to_vec();
            expected.push(5);
            expected.extend([2; 32]);
            let mut frame = vec![0; expected.len()];
            parent
                .read_exact(&mut frame)
                .map_err(|_| Error::StorageUnavailable)?;
            let mut tail = [1];
            l::need(
                frame == expected
                    && parent
                        .read(&mut tail)
                        .map_err(|_| Error::StorageUnavailable)?
                        == 0,
            )?;
            action(&mut parent, &completed)
        })();
        drop(parent);
        let result = worker.join().map_err(|_| Error::StorageUnavailable)?;
        Ok((result, peer_result))
    }
    fn release_pause(parent: &mut UnixStream, bytes: &[u8]) -> Result<()> {
        parent
            .write_all(bytes)
            .and_then(|_| parent.shutdown(std::net::Shutdown::Write))
            .map_err(|_| Error::StorageUnavailable)
    }
    #[test]
    fn pause_ack_policy_keeps_legacy_120_and_s13_600() -> Result<()> {
        l::need(
            pause_ack_budget(false) == PauseAckBudget::LegacyPerRead(Duration::from_secs(120))
                && pause_ack_budget(true) == PauseAckBudget::S13Total(Duration::from_secs(600)),
        )
    }
    #[test]
    fn pause_socket_ack_zero_and_eof_succeeds() -> Result<()> {
        let (result, peer) = pause_socket_control(
            PauseAckBudget::S13Total(Duration::from_secs(2)),
            |parent, _| release_pause(parent, &[0]),
        )?;
        l::need(result.is_ok() && peer.is_ok())
    }
    #[test]
    fn pause_socket_delayed_release_respects_short_and_long_budgets() -> Result<()> {
        for (budget, success) in [(40, false), (2000, true)] {
            let (result, peer) = pause_socket_control(
                PauseAckBudget::S13Total(Duration::from_millis(budget)),
                |parent, completed| {
                    std::thread::sleep(Duration::from_millis(160));
                    if !success {
                        completed
                            .recv_timeout(Duration::from_secs(2))
                            .map_err(|_| Error::StorageUnavailable)?;
                    }
                    l::need(release_pause(parent, &[0]).is_ok() == success)
                },
            )?;
            l::need(
                peer.is_ok()
                    && if success {
                        result.is_ok()
                    } else {
                        matches!(result, Err(Error::PersistenceUncertain))
                    },
            )?;
        }
        Ok(())
    }
    #[test]
    fn pause_socket_missing_ack_and_missing_eof_refuse() -> Result<()> {
        for send_ack in [false, true] {
            let (result, peer) = pause_socket_control(
                PauseAckBudget::S13Total(Duration::from_millis(40)),
                |parent, completed| {
                    if send_ack {
                        parent
                            .write_all(&[0])
                            .map_err(|_| Error::StorageUnavailable)?;
                    }
                    // Keep the write half open until the actual read expires.
                    completed
                        .recv_timeout(Duration::from_secs(2))
                        .map_err(|_| Error::StorageUnavailable)
                },
            )?;
            l::need(peer.is_ok() && matches!(result, Err(Error::PersistenceUncertain)))?;
        }
        Ok(())
    }
    #[test]
    fn pause_socket_nonzero_ack_and_trailing_bytes_refuse() -> Result<()> {
        for bytes in [&[1][..], &[0, 1][..]] {
            let (result, peer) = pause_socket_control(
                PauseAckBudget::S13Total(Duration::from_secs(2)),
                |parent, _| {
                    parent
                        .write_all(bytes)
                        .map_err(|_| Error::StorageUnavailable)?;
                    // Invalid input may already have closed the peer before
                    // this cleanup shutdown; only the receiver decides refusal.
                    let _ = parent.shutdown(std::net::Shutdown::Write);
                    Ok(())
                },
            )?;
            l::need(peer.is_ok() && matches!(result, Err(Error::Invalid)))?;
        }
        Ok(())
    }
    #[test]
    fn pause_socket_closed_peer_is_unknown_decision() -> Result<()> {
        let (result, peer) =
            pause_socket_control(PauseAckBudget::S13Total(Duration::from_secs(2)), |_, _| {
                Ok(())
            })?;
        l::need(peer.is_ok() && matches!(result, Err(Error::PersistenceUncertain)))
    }
    fn delayed_ack_and_eof(budget: PauseAckBudget) -> Result<Result<()>> {
        let (result, peer) = pause_socket_control(budget, |parent, completed| {
            std::thread::sleep(Duration::from_millis(180));
            parent
                .write_all(&[0])
                .map_err(|_| Error::StorageUnavailable)?;
            std::thread::sleep(Duration::from_millis(180));
            if matches!(budget, PauseAckBudget::S13Total(_)) {
                completed
                    .recv_timeout(Duration::from_secs(2))
                    .map_err(|_| Error::StorageUnavailable)?;
                let _ = parent.shutdown(std::net::Shutdown::Write);
                Ok(())
            } else {
                release_pause(parent, &[])
            }
        })?;
        l::need(peer.is_ok())?;
        Ok(result)
    }
    #[test]
    fn s13_pause_socket_ack_and_eof_share_one_deadline() -> Result<()> {
        l::need(matches!(
            delayed_ack_and_eof(PauseAckBudget::S13Total(Duration::from_millis(300)))?,
            Err(Error::PersistenceUncertain)
        ))
    }
    #[test]
    fn legacy_pause_socket_ack_and_eof_keep_per_read_budget() -> Result<()> {
        l::need(
            delayed_ack_and_eof(PauseAckBudget::LegacyPerRead(Duration::from_millis(300)))?.is_ok(),
        )
    }
}
#[cfg(test)]
mod laboratory_option_tests {
    use super::*;
    #[test]
    fn current_read_availability_has_exact_native_error_framing() -> Result<()> {
        use l::ObservationExchangeError::{Fault, Unavailable};
        for (error, expected) in [
            (Unavailable, 1),
            (Fault(Error::StorageUnavailable), 7),
            (Fault(Error::PersistenceUncertain), 8),
            (Fault(Error::Invalid), 5),
            (Fault(Error::Denied), 6),
        ] {
            let response = native_response(Err(error));
            let mut exact = RESPONSE.to_vec();
            exact.push(expected);
            exact.extend(0u64.to_be_bytes());
            l::need(response == exact)?;
        }
        let response = native_response(Ok(vec![1, 2]));
        let mut exact = RESPONSE.to_vec();
        exact.push(0);
        exact.extend(2u64.to_be_bytes());
        exact.extend([1, 2]);
        l::need(response == exact)
    }
    #[test]
    fn extended_response_only_for_exact_injected_first_a_prepare() -> Result<()> {
        let id = [1; 32];
        l::need(prelock_response_budget(
            16,
            0,
            v::PREPARE,
            w::PUBLISH,
            false,
            id,
            &id,
        ))?;
        for (mask, domain, op, kind, bootstrap, completed) in [
            (0, 0, v::PREPARE, w::PUBLISH, false, id.as_slice()),
            (16, 1, v::PREPARE, w::PUBLISH, false, id.as_slice()),
            (16, 0, v::COMMIT, w::PUBLISH, false, id.as_slice()),
            (16, 0, v::PREPARE, w::FENCE, false, id.as_slice()),
            (16, 0, v::PREPARE, w::PUBLISH, true, id.as_slice()),
            (16, 0, v::PREPARE, w::PUBLISH, false, &[]),
            (16, 0, v::PREPARE, w::PUBLISH, false, &[2; 32]),
        ] {
            l::need(!prelock_response_budget(
                mask, domain, op, kind, bootstrap, id, completed,
            ))?;
        }
        Ok(())
    }
    fn option_packet(mask: u8) -> Result<Vec<u8>> {
        let mut packet = b"PNDRS12O\x01".to_vec();
        l::blob(&mut packet, &[])?;
        if mask == 0 {
            l::blob(&mut packet, &[])?;
        } else {
            l::blob(&mut packet, format!("{}/pause.sock", l::PRIVATE).as_bytes())?;
        }
        packet.push(mask);
        Ok(packet)
    }
    #[test]
    fn legacy_option_absence_is_default_off() -> Result<()> {
        let value = laboratory_options(&mut l::Cursor::new(&[]))?;
        l::need(
            value.native_worker.is_none()
                && value.pause_endpoint.is_none()
                && value.pause_mask == 0
                && !value.fault_root
                && !value.expiry_subset,
        )
    }
    #[test]
    fn exact_versioned_fault_expiry_and_stage8_options_parse() -> Result<()> {
        let mut packet = option_packet(16)?;
        packet.extend(b"PNDRS12F\x01");
        packet.push(13);
        packet.extend(b"PNDRS12E\x01");
        packet.extend(160u64.to_be_bytes());
        let value = laboratory_options(&mut l::Cursor::new(&packet))?;
        l::need(value.pause_mask == 16 && value.fault_root && value.expiry_subset)?;
        let mut packet = option_packet(0)?;
        packet.extend(b"PNDRS12E\x01");
        packet.extend(160u64.to_be_bytes());
        let value = laboratory_options(&mut l::Cursor::new(&packet))?;
        l::need(!value.fault_root && value.expiry_subset)
    }
    #[test]
    fn unknown_flags_terms_roles_and_trailing_options_refuse() -> Result<()> {
        let mut invalid = vec![option_packet(32)?];
        let mut bad = option_packet(0)?;
        bad.extend(b"PNDRS12F\x01");
        bad.push(14);
        invalid.push(bad);
        let mut bad = option_packet(0)?;
        bad.extend(b"PNDRS12E\x01");
        bad.extend(161u64.to_be_bytes());
        invalid.push(bad);
        let mut bad = option_packet(0)?;
        bad.extend(b"PNDRS12F\x01");
        bad.push(13);
        bad.extend(b"PNDRS12F\x01");
        bad.push(13);
        invalid.push(bad);
        let mut bad = option_packet(0)?;
        bad.push(255);
        invalid.push(bad);
        let mut bad = option_packet(0)?;
        *bad.last_mut().ok_or(Error::Invalid)? = 16;
        invalid.push(bad);
        for packet in invalid {
            l::need(laboratory_options(&mut l::Cursor::new(&packet)).is_err())?;
        }
        Ok(())
    }
    #[test]
    fn data_and_fork_options_have_distinct_explicit_versions() -> Result<()> {
        let mut packet = option_packet(0)?;
        packet.extend(b"PNDRS12F\x02");
        packet.push(15);
        l::blob(
            &mut packet,
            format!("{}/initial-owner", l::PRIVATE).as_bytes(),
        )?;
        let value = laboratory_options(&mut l::Cursor::new(&packet))?;
        l::need(value.fork_initial.is_some() && !value.fault_root && !value.data_enabled)?;
        let mut packet = option_packet(0)?;
        packet.extend(b"PNDRS12D\x01");
        packet.push(1);
        l::need(laboratory_options(&mut l::Cursor::new(&packet))?.data_enabled)?;
        *packet.last_mut().ok_or(Error::Invalid)? = 2;
        l::need(laboratory_options(&mut l::Cursor::new(&packet)).is_err())
    }
    #[test]
    fn data_manifest_codec_is_strict_distinct_and_reserves_self_member() -> Result<()> {
        let association = a::Association {
            object: [5; 32],
            length: 1,
            digest: [6; 32],
            grant: [7; 32],
            request: [8; 32],
            generation: 1,
        };
        let member = encode_association(&association);
        let closure = w::Closure {
            root: member,
            members: vec![member],
            sets: vec![[9; 64]],
        };
        let mut value = DataManifest {
            pair: [1; 32],
            request: [2; 32],
            archive_digest: [3; 32],
            archive_length: 1,
            descriptor_digest: [4; 32],
            closure: [closure.clone(), closure],
        };
        let raw = value.encode()?;
        l::need(DataManifest::parse(&raw)?.encode()? == raw && w::Intent::parse(&raw).is_err())?;
        let mut trailing = raw.clone();
        trailing.push(0);
        l::need(DataManifest::parse(&trailing).is_err())?;
        value.closure[0].members.push(member);
        l::need(value.encode().is_err())?;
        value.closure[0].members.clear();
        for n in 0..53 {
            let mut a = association.clone();
            a.object[0] = n;
            value.closure[0].members.push(encode_association(&a));
        }
        value.closure[0].root = value.closure[0].members[0];
        value.encode()?;
        let mut a = association;
        a.object[0] = 54;
        value.closure[0].members.push(encode_association(&a));
        l::need(value.encode().is_err())
    }
}

// Additive inactive S13 bridge. The historical parser and entry remain exact.
#[path = "s13_coordinator/mod.rs"]
mod s13;
pub fn s13_main() {
    s13::main()
}

#[path = "s17_coordinator/mod.rs"]
mod s17;
pub fn s17_main() {
    s17::main()
}
