//! Shared current owner-local coordinator primitives.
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
    // Authenticated current arrangement admission, installed before provider writes.
    s13: Option<s13::OwnerContext>,
    pair: w::Pair,
    services: [Service; 2],
    work: PathBuf,
    original: PathBuf,
    clock: PathBuf,
    m: Metrics,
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

    fn private_dir(&self, path: &Path) -> Result<()> {
        l::inside(path)?;
        if !path.exists() {
            std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::StorageUnavailable)?;
        }
        pndr_mailbox::private_root(path).map(drop)
    }

    fn install_writer(&mut self, proof: &w::Committed) -> Result<()> {
        let directory = self.work.clone();
        self.install_writer_at(proof, &directory, true)
    }
    fn install_writer_at(
        &mut self,
        proof: &w::Committed,
        directory: &Path,
        retrieve: bool,
    ) -> Result<()> {
        // A writer credential is minted only after both exact FENCE effects
        // and Asettle. Neither a recovery capability nor a data capsule is one.
        let mut writers = [None, None];
        for i in 0..2 {
            let saved = directory.join(if self.s13.is_some() {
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
                l::need(retrieve)?;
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
            writers[i] = Some(writer);
        }
        for (service, writer) in self.services.iter_mut().zip(writers) {
            service.writer = writer;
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
            ($op:literal, $permission:expr, $request:expr, $body:expr) => {{ self.ten(i, $op, $permission, $request, $body) }};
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
        let duration = 80;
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

    fn call(
        &self,
        i: usize,
        op: u8,
        cap: &j::Capability12,
        q: p::Id,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let request = v::request_for_capacity(op, cap, q, body, self.pair.capacity)?;
        let response =
            if l::current_local_root(&self.work).is_some_and(|root| l::is_swaps_s04_root(&root)) {
                l::exchange_s04_publication(
                    &self.work,
                    self.pair.capacity,
                    &self.services[i].endpoint,
                    &request,
                )?
            } else if op == v::PREPARE {
                l::exchange_publication_prepare(&self.services[i].endpoint, &request)?
            } else {
                l::exchange(&self.services[i].endpoint, &request, v::MAX_WIRE)?
            };
        Ok(v::response_body_for_capacity(&response, op, &q, self.pair.capacity)?.to_vec())
    }
    fn get(&self, i: usize, id: p::Id) -> Result<v::Transaction> {
        v::Transaction::parse(
            &self.call(i, v::GET, &self.services[i].read, id, &id)?,
            &self.pair,
        )
    }
    /// Same-call historical DATA only. Every response keeps its exact service,
    /// capacity, statement identity and signed-record bindings.
    fn get_many(
        &self,
        i: usize,
        statements: &[&w::Statement],
    ) -> Result<Vec<Option<v::Transaction>>> {
        let mut out = Vec::with_capacity(statements.len());
        let mut pending = statements;
        while !pending.is_empty() {
            let mut length = 1usize;
            let mut ids = Vec::new();
            for statement in pending.iter().take(v::GET_BATCH_MAX_COUNT) {
                let next = length + 36 + v::Transaction::maximum_encoded_len(statement)?;
                if next > self.pair.capacity.max_body() {
                    break;
                }
                l::need(
                    statement.capacity == self.pair.capacity
                        && statement.pair == checked(self.pair.identity())?,
                )?;
                ids.push(checked(statement.identity())?);
                length = next;
            }
            l::need(!ids.is_empty())?;
            let body = v::get_batch_body(&ids)?;
            let response =
                self.call(i, v::GET_BATCH, &self.services[i].read, l::random()?, &body)?;
            out.extend(v::parse_get_batch(&response, &ids, &self.pair)?);
            pending = &pending[ids.len()..];
        }
        Ok(out)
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

    fn barrier(&self, _native: &w::NativeBinding) -> Result<()> {
        // Instrumentation only. The maintained native commit path already
        // obtained its permit and must perform its own final authority check.
        Ok(())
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
        {}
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
        // Every provider phase shares this original control deadline; a GET,
        // PREPARE or exact retained re-entry cannot renew an inherited parent.
        let _s04_scope = l::current_local_root(&self.work)
            .is_some_and(|root| l::is_swaps_s04_root(&root))
            .then(|| l::s23_request_scope(Instant::now() + Duration::from_secs(120)));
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
                let body = v::prepare_body(s, None)?;
                let response = self.reconcile_stage("PREPARE", 0, v::PREPARE, || {
                    self.call(0, v::PREPARE, cap(0)?, s.request, &body)
                })?;
                record(response)?
            }
            Err(e) => return Err(e),
        };
        let retained = self.reconcile_stage("GET_DECISION", 0, v::GET, || self.get(0, id))?;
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
            record(self.reconcile_stage("COMMIT", 0, v::COMMIT, || {
                self.call(0, v::COMMIT, cap(0)?, id, &v::decide_body(id, Some(&b)))
            })?)?
        };
        // Actual signed A decision is durable before this instrumentation.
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
        if !already_settled {}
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

fn path_blob(out: &mut Vec<u8>, p: &Path) -> Result<()> {
    l::blob(out, p.to_str().ok_or(Error::Invalid)?.as_bytes())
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

fn handle(c: &mut Coordinator, op: u8, body: &[u8]) -> Result<Vec<u8>> {
    l::need(op == 1)?;
    let mut r = l::Cursor::new(body);
    let challenge = r.array()?;
    let floors = [
        (u64::from_be_bytes(r.array()?), r.array()?),
        (u64::from_be_bytes(r.array()?), r.array()?),
    ];
    r.end()?;
    Ok(c.observe(challenge, floors))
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
        let root = Path::new(l::PRIVATE_NAM_S10).join(format!(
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

// Current authenticated arrangement admission and proof-history data joins.
#[path = "s13_coordinator/mod.rs"]
mod s13;

#[path = "s17_coordinator/mod.rs"]
mod s17;
pub use s17::in_process::{InProcessCoordinator, Inputs as InProcessInputs};

pub fn s17_main() {
    s17::main()
}
