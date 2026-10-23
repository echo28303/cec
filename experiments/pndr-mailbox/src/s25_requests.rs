//! Private fixed-size request delivery over the existing authenticated mailbox.
//! Request traffic uses a separately enrolled finite namespace/account/policy.
//! Provider receipts and catalog authentication grant no monetary authority.
//! The owner persists RetainedUpload bytes in its encrypted workflow store before
//! reserve, and persists the ticket update before put. This module owns no ledger.
use crate::{
    Error, Metrics, Result, admission as a, catalog as c, migration_client,
    protocol::{self as p, Id},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

pub const ENVELOPE_BYTES: usize = 2048;
pub const MAX_REQUESTS: usize = 8;
const RETAINED_TAG: &[u8] = b"PNDRS25U\x01";
const KIT_TAG: &[u8] = b"PNDRS25K\x01";
pub const KIT_BYTES: usize = 64 * 1024;
pub const WORKER_INPUT_BYTES: usize = 8192;
pub const WORKER_OUTPUT_BYTES: usize = 32 * 1024;

/// Independently enrolled owner-private service material. This contains bearer
/// capabilities, never signer/recovery keys. Retain privately before deposits.
pub struct Kit {
    pub enrollment: c::Enrollment,
    pub stage: a::Permission,
    pub service_config: Zeroizing<Vec<u8>>,
    pub financial: c::Enrollment,
    pub route: crate::private_gateway::Config,
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(bytes.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes(),
    );
    out.extend(bytes);
    Ok(())
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let bytes = self.raw.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Invalid)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > maximum {
            return Err(Error::Invalid);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
fn encode_enrollment(out: &mut Vec<u8>, e: &c::Enrollment) {
    for id in [
        e.pin().network(),
        e.pin().public_key(),
        e.namespace(),
        e.catalog(),
        e.config_digest(),
        e.account(),
        e.policy(),
    ] {
        out.extend(id);
    }
    out.extend(e.max_events().to_be_bytes());
    out.extend(e.generation().to_be_bytes());
    out.extend(e.discover().bytes());
    out.extend(e.read().bytes());
}
fn decode_enrollment(r: &mut Reader<'_>, metrics: &Metrics) -> Result<c::Enrollment> {
    let pin = p::Pin::new(r.array()?, r.array()?, metrics)?;
    let namespace = r.array()?;
    let catalog = r.array()?;
    let config = r.array()?;
    let account = r.array()?;
    let policy = r.array()?;
    let max_events = r.u64()?;
    let generation = r.u64()?;
    let discover = c::Discover::parse(r.take(c::CAP_LEN11)?, &pin, metrics)?;
    let read = p::Capability::parse(r.take(p::CAP_LEN)?, &pin, metrics)?;
    c::Enrollment::new(
        pin, namespace, catalog, config, max_events, account, policy, generation, discover, read,
        metrics,
    )
}
impl Kit {
    pub fn mailbox(&self, metrics: Arc<Metrics>) -> Result<RequestMailbox> {
        RequestMailbox::new(
            self.route.listen_socket.clone(),
            self.enrollment.clone(),
            self.stage.clone(),
            &self.service_config,
            &self.financial,
            &self.route,
            metrics,
        )
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.mailbox(Arc::new(Metrics::default()))?;
        let mut raw = Zeroizing::new(KIT_TAG.to_vec());
        encode_enrollment(&mut raw, &self.enrollment);
        raw.extend(self.stage.bytes());
        blob(&mut raw, &self.service_config)?;
        encode_enrollment(&mut raw, &self.financial);
        blob(&mut raw, &self.route.encode().map_err(|_| Error::Denied)?)?;
        if raw.len() > KIT_BYTES {
            return Err(Error::Invalid);
        }
        Ok(raw)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > KIT_BYTES {
            return Err(Error::Invalid);
        }
        let metrics = Metrics::default();
        let mut r = Reader { raw, at: 0 };
        if r.take(KIT_TAG.len())? != KIT_TAG {
            return Err(Error::Invalid);
        }
        let enrollment = decode_enrollment(&mut r, &metrics)?;
        let stage = a::Permission::verify(r.take(a::PERMISSION_LEN)?, enrollment.pin(), &metrics)?;
        let service_config = Zeroizing::new(r.blob(crate::journal::MAX_CONFIG12)?.to_vec());
        let financial = decode_enrollment(&mut r, &metrics)?;
        let route = crate::private_gateway::Config::decode(
            r.blob(crate::private_gateway::MAX_CONFIG_BYTES)?,
        )
        .map_err(|_| Error::Denied)?;
        r.end()?;
        let kit = Self {
            enrollment,
            stage,
            service_config,
            financial,
            route,
        };
        if kit.encode()?.as_slice() != raw {
            return Err(Error::Invalid);
        }
        Ok(kit)
    }
    pub fn read(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::Denied);
        }
        let raw = Zeroizing::new(
            crate::authority_store::read(path, KIT_BYTES)
                .map_err(|_| Error::Denied)?
                .ok_or(Error::Denied)?,
        );
        Self::decode(&raw)
    }
}

/// Private stdin: PNDRS25M/version1, op, u32-length UTF-8 kit path, payload.
/// 1 prepare: expires:u64, envelope2048; output blob retained-upload.
/// 2 reserve: blob retained-upload; output blob updated retained-upload.
/// 3 put: blob retained-upload; output blob signed receipt.
/// 4 discover: floor-present:u8,[count:u64,tail32],limit:u8,known-count:u8,
/// known-object32*count; output count:u64,tail32,challenge32,blob signed-head,
/// returned-count:u8, then (object32,blob signed-receipt,blob envelope)*count.
/// Every output starts PNDRS25O/version1 and its operation byte. No filenames,
/// identifiers, capabilities or payloads belong in logs or command arguments.
pub fn worker_output(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if input.len() > WORKER_INPUT_BYTES {
        return Err(Error::Invalid);
    }
    let mut r = Reader { raw: input, at: 0 };
    if r.take(9)? != b"PNDRS25M\x01" {
        return Err(Error::Invalid);
    }
    let operation = r.byte()?;
    let path = Path::new(std::str::from_utf8(r.blob(4096)?).map_err(|_| Error::Invalid)?);
    let kit = Kit::read(path)?;
    let mailbox = kit.mailbox(Arc::new(Metrics::default()))?;
    let mut output = Zeroizing::new(b"PNDRS25O\x01".to_vec());
    output.push(operation);
    // Shared carrier bounds stay unchanged; the worker also has one finite
    // whole-operation deadline. A timeout never manufactures another operation.
    let _deadline = crate::laboratory::s23_request_scope(
        std::time::Instant::now() + std::time::Duration::from_secs(600),
    );
    match operation {
        1 => {
            let expires = r.u64()?;
            let frame = r.take(ENVELOPE_BYTES)?;
            r.end()?;
            blob(&mut output, &mailbox.prepare(frame, expires)?.encode())?;
        }
        2 => {
            let mut upload = mailbox.reopen(r.blob(4096)?)?;
            r.end()?;
            mailbox.reserve(&mut upload)?;
            blob(&mut output, &upload.encode())?;
        }
        3 => {
            let upload = mailbox.reopen(r.blob(4096)?)?;
            r.end()?;
            blob(&mut output, mailbox.put(&upload)?.bytes())?;
        }
        4 => {
            let floor = match r.byte()? {
                0 => None,
                1 => Some(c::Floor::independently_retained(r.u64()?, r.array()?)),
                _ => return Err(Error::Invalid),
            };
            let limit = usize::from(r.byte()?);
            let count = usize::from(r.byte()?);
            if count > MAX_REQUESTS {
                return Err(Error::Invalid);
            }
            let mut known = std::collections::BTreeSet::new();
            for _ in 0..count {
                if !known.insert(r.array::<32>()?) {
                    return Err(Error::Invalid);
                }
            }
            r.end()?;
            let found = mailbox.discover(floor, limit, |id| known.contains(id))?;
            output.extend(found.count.to_be_bytes());
            output.extend(found.tail);
            output.extend(found.challenge);
            blob(&mut output, &found.head)?;
            output.push(found.objects.len() as u8);
            for object in found.objects {
                output.extend(object.object);
                blob(&mut output, object.receipt.bytes())?;
                blob(&mut output, &object.envelope)?;
            }
        }
        _ => return Err(Error::Invalid),
    }
    if output.len() > WORKER_OUTPUT_BYTES {
        return Err(Error::Invalid);
    }
    Ok(output)
}

/// Opaque encrypted bytes and exact operation identity, never plaintext request
/// metadata. A reopened actor resumes these bytes instead of encrypting again.
pub struct RetainedUpload {
    namespace: Id,
    service: Id,
    config: Id,
    query: Id,
    object: Id,
    digest: Id,
    expires: u64,
    envelope: Zeroizing<Vec<u8>>,
    ticket: Option<a::Ticket>,
}
impl RetainedUpload {
    pub fn object(&self) -> Id {
        self.object
    }
    pub fn operation(&self) -> Id {
        self.query
    }
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut raw = Zeroizing::new(RETAINED_TAG.to_vec());
        for id in [
            self.namespace,
            self.service,
            self.config,
            self.query,
            self.object,
            self.digest,
        ] {
            raw.extend(id);
        }
        raw.extend(self.expires.to_be_bytes());
        raw.extend(self.envelope.as_slice());
        raw.push(u8::from(self.ticket.is_some()));
        if let Some(ticket) = &self.ticket {
            raw.extend(ticket.bytes());
        }
        raw
    }
}

pub struct RetrievedEnvelope {
    pub object: Id,
    pub envelope: Zeroizing<Vec<u8>>,
    pub receipt: p::Receipt,
}
pub struct Discovery {
    /// Persist only after the actor verifies/imports applicable returned records.
    pub count: u64,
    pub tail: Id,
    pub head: Vec<u8>,
    pub challenge: Id,
    pub objects: Vec<RetrievedEnvelope>,
}

pub struct RequestMailbox {
    endpoint: PathBuf,
    enrollment: c::Enrollment,
    stage: a::Permission,
    metrics: Arc<Metrics>,
}
impl RequestMailbox {
    /// All enrollments/configuration are independently retained before delivery.
    /// The carrier is the original private kit's selected gateway client: its
    /// maintained exchange enforces private routing and never falls back direct.
    pub fn new(
        endpoint: PathBuf,
        enrollment: c::Enrollment,
        stage: a::Permission,
        retained_service_config: &[u8],
        financial: &c::Enrollment,
        route: &crate::private_gateway::Config,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        // Validate the independently retained signed route rather than treating
        // any same-UID provider socket as the selected private transport.
        route.encode().map_err(|_| Error::Denied)?;
        let policy =
            crate::laboratory::original_funding_policy_bytes(retained_service_config, &enrollment)?;
        let stage = a::Permission::verify(stage.bytes(), enrollment.pin(), &metrics)?;
        let f = stage.fields();
        let read = enrollment.read().grant();
        if enrollment.namespace() == financial.namespace()
            || endpoint != route.listen_socket
            || route.service_key != *enrollment.pin().public_key()
            || route.binding.network != *enrollment.pin().network()
            || route.capacity != enrollment.read().grant().capacity
            || enrollment.account() == financial.account()
            || enrollment.policy() == financial.policy()
            || enrollment.pin().network() != financial.pin().network()
            || f.namespace != *enrollment.namespace()
            || f.account != *enrollment.account()
            || f.policy != *enrollment.policy()
            || f.generation != enrollment.generation()
            || f.right != 1
            || policy.stage_objects > MAX_REQUESTS as u64
            || policy.stage_bytes > (MAX_REQUESTS * ENVELOPE_BYTES) as u64
            || policy.stage_bytes < ENVELOPE_BYTES as u64
            || policy.lifetime_reservations > 16
            || read.max_object != ENVELOPE_BYTES as u32
            || read.max_objects > MAX_REQUESTS as u32
            || read.max_bytes > (MAX_REQUESTS * ENVELOPE_BYTES) as u64
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            endpoint,
            enrollment,
            stage,
            metrics,
        })
    }

    pub fn prepare(&self, envelope: &[u8], expires: u64) -> Result<RetainedUpload> {
        if envelope.len() != ENVELOPE_BYTES || expires == 0 {
            return Err(Error::Invalid);
        }
        let random = || -> Result<Id> {
            let mut id = [0; 32];
            getrandom::fill(&mut id).map_err(|_| Error::StorageUnavailable)?;
            Ok(id)
        };
        Ok(RetainedUpload {
            namespace: *self.enrollment.namespace(),
            service: *self.enrollment.pin().service(),
            config: *self.enrollment.config_digest(),
            query: random()?,
            object: random()?,
            digest: p::hash(envelope, &self.metrics),
            expires,
            envelope: Zeroizing::new(envelope.to_vec()),
            ticket: None,
        })
    }

    /// Decode persisted exact bytes; no random replacement or implicit repair.
    pub fn reopen(&self, raw: &[u8]) -> Result<RetainedUpload> {
        let fixed = RETAINED_TAG.len() + 6 * 32 + 8 + ENVELOPE_BYTES + 1;
        if raw.len() != fixed && raw.len() != fixed + a::TICKET_LEN {
            return Err(Error::Invalid);
        }
        let mut at = 0;
        fn take<'a>(raw: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8]> {
            let end = at.checked_add(n).ok_or(Error::Invalid)?;
            let b = raw.get(*at..end).ok_or(Error::Invalid)?;
            *at = end;
            Ok(b)
        }
        if take(raw, &mut at, RETAINED_TAG.len())? != RETAINED_TAG {
            return Err(Error::Invalid);
        }
        let mut id = || -> Result<Id> {
            take(raw, &mut at, 32)?
                .try_into()
                .map_err(|_| Error::Invalid)
        };
        let namespace = id()?;
        let service = id()?;
        let config = id()?;
        let query = id()?;
        let object = id()?;
        let digest = id()?;
        let expires = u64::from_be_bytes(
            take(raw, &mut at, 8)?
                .try_into()
                .map_err(|_| Error::Invalid)?,
        );
        let envelope = Zeroizing::new(take(raw, &mut at, ENVELOPE_BYTES)?.to_vec());
        let present = take(raw, &mut at, 1)?[0];
        let ticket = match present {
            0 => None,
            1 => Some(a::Ticket::parse(
                take(raw, &mut at, a::TICKET_LEN)?,
                self.enrollment.pin(),
                &self.metrics,
            )?),
            _ => return Err(Error::Invalid),
        };
        let upload = RetainedUpload {
            namespace,
            service,
            config,
            query,
            object,
            digest,
            expires,
            envelope,
            ticket,
        };
        self.check(&upload)?;
        if at != raw.len() || upload.encode().as_slice() != raw {
            return Err(Error::Invalid);
        }
        Ok(upload)
    }

    fn check(&self, u: &RetainedUpload) -> Result<()> {
        if u.namespace != *self.enrollment.namespace()
            || u.service != *self.enrollment.pin().service()
            || u.config != *self.enrollment.config_digest()
            || u.envelope.len() != ENVELOPE_BYTES
            || u.expires == 0
            || p::hash(&u.envelope, &self.metrics) != u.digest
            || u.query == [0; 32]
            || u.object == [0; 32]
        {
            return Err(Error::Denied);
        }
        if let Some(t) = &u.ticket {
            let f = t.fields();
            let permission = self.stage.fields();
            if f.namespace != u.namespace
                || f.account != permission.account
                || f.policy != permission.policy
                || f.stage != permission.stage
                || f.request != u.query
                || f.object != u.object
                || f.digest != u.digest
                || f.generation != permission.generation
                || f.length != ENVELOPE_BYTES as u32
                || f.expires != u.expires
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    /// Reserve once using the already persisted random operation/object. Exact
    /// retries converge on the service's existing durable admission record.
    pub fn reserve(&self, upload: &mut RetainedUpload) -> Result<()> {
        self.check(upload)?;
        if upload.ticket.is_some() {
            return Ok(());
        }
        let request = a::request(
            1,
            &self.stage,
            upload.query,
            &a::reserve_body(
                upload.object,
                ENVELOPE_BYTES as u32,
                upload.digest,
                upload.expires,
            ),
        )?;
        let response = migration_client::exchange_frame(&self.endpoint, &request)?;
        upload.ticket = Some(a::Ticket::parse(
            a::response_body(&response, 1, &upload.query)?,
            self.enrollment.pin(),
            &self.metrics,
        )?);
        self.check(upload)
    }

    /// Requires the actor to persist the ticket-bearing upload before dispatch.
    /// A timeout remains unknown; retrying these exact bytes adds no new object.
    pub fn put(&self, upload: &RetainedUpload) -> Result<p::Receipt> {
        self.check(upload)?;
        let mut body = Zeroizing::new(
            upload
                .ticket
                .as_ref()
                .ok_or(Error::Denied)?
                .bytes()
                .to_vec(),
        );
        body.extend(upload.envelope.as_slice());
        let response = migration_client::exchange_frame(
            &self.endpoint,
            &a::request(2, &self.stage, upload.query, &body)?,
        )?;
        let receipt = p::Receipt::verify(
            a::response_body(&response, 2, &upload.query)?,
            self.enrollment.pin(),
            &upload.namespace,
            &upload.object,
            &self.metrics,
        )?;
        let f = receipt.fields();
        if f.put_request != upload.query
            || f.put_grant != self.stage.fields().stage
            || f.length != ENVELOPE_BYTES as u32
            || f.digest != upload.digest
            || f.generation != self.enrollment.generation()
        {
            return Err(Error::Denied);
        }
        receipt.verify_bytes(&upload.envelope, &self.metrics)?;
        Ok(receipt)
    }

    /// Discover unknown objects from the authenticated complete bounded catalog,
    /// never from caller-supplied identifiers or a notification. The predicate
    /// consults the actor's existing durable replay state; it is not a second
    /// client ledger. Returned envelopes still require request HPKE/signature,
    /// recipient/context/expiry checks in the owner before they become activity.
    pub fn discover(
        &self,
        floor: Option<c::Floor>,
        limit: usize,
        mut is_known: impl FnMut(&Id) -> bool,
    ) -> Result<Discovery> {
        if limit == 0 || limit > MAX_REQUESTS {
            return Err(Error::Invalid);
        }
        fn random() -> Result<Id> {
            let mut id = [0; 32];
            getrandom::fill(&mut id).map_err(|_| Error::StorageUnavailable)?;
            Ok(id)
        }
        let query = random()?;
        let response = migration_client::exchange_frame(
            &self.endpoint,
            &c::request(1, self.enrollment.discover(), query, &[])?,
        )?;
        let challenge = query;
        let head_raw = c::response_body(&response, 1, &query)?;
        let head = c::Head::verify(head_raw, &self.enrollment, &query, &self.metrics)?;
        let mut verifier = c::Verifier::begin(
            self.enrollment.clone(),
            head_raw,
            query,
            floor,
            &self.metrics,
        )
        .map_err(|_| Error::IntegrityFailure)?;
        let page_limit = self.enrollment.discover().max_page();
        let mut offset = 0;
        while offset < head.count() {
            let query = random()?;
            let response = migration_client::exchange_frame(
                &self.endpoint,
                &c::request(
                    2,
                    self.enrollment.discover(),
                    query,
                    &c::page_body(&head, offset, page_limit),
                )?,
            )?;
            verifier
                .accept(
                    c::response_body(&response, 2, &query)?,
                    query,
                    page_limit,
                    &self.metrics,
                )
                .map_err(|_| Error::IntegrityFailure)?;
            offset += u64::from(page_limit).min(head.count() - offset);
        }
        let prefix = verifier.finish().map_err(|_| Error::IntegrityFailure)?;
        if prefix.objects().len() > MAX_REQUESTS || !prefix.retained_sets().is_empty() {
            return Err(Error::IntegrityFailure);
        }
        let mut objects = Vec::new();
        for receipt in prefix.objects() {
            let object = receipt.fields().object;
            if is_known(&object) || objects.len() >= limit {
                continue;
            }
            if receipt.fields().length != ENVELOPE_BYTES as u32 {
                return Err(Error::IntegrityFailure);
            }
            let query = random()?;
            let response = migration_client::exchange_frame(
                &self.endpoint,
                &p::request(2, self.enrollment.read(), query, object, &[])?,
            )?;
            let (saved, bytes) = p::verify_get(
                &response,
                &query,
                self.enrollment.namespace(),
                &object,
                self.enrollment.pin(),
                &self.metrics,
            )?;
            if saved.bytes() != receipt.bytes() || bytes.len() != ENVELOPE_BYTES {
                return Err(Error::IntegrityFailure);
            }
            objects.push(RetrievedEnvelope {
                object,
                envelope: Zeroizing::new(bytes),
                receipt: saved,
            });
        }
        Ok(Discovery {
            count: prefix.count(),
            tail: prefix.tail(),
            head: head.bytes().to_vec(),
            challenge,
            objects,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Node,
        store::{Limits, Store},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicBool, Ordering},
        thread,
        time::Duration,
    };
    struct Clock;
    impl a::Clock for Clock {
        fn seconds(&self) -> Result<u64> {
            Ok(100)
        }
    }
    struct PrivateRoot(PathBuf);
    impl Drop for PrivateRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Service {
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<Result<()>>>,
    }
    impl Service {
        fn start(root: &Path, metrics: Arc<Metrics>) -> Self {
            let node = Node::open_with_clock(root, metrics, Arc::new(Clock)).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            Self {
                stop,
                thread: Some(thread::spawn(move || node.serve(flag))),
            }
        }
        fn stop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                t.join().unwrap().unwrap();
            }
        }
    }
    impl Drop for Service {
        fn drop(&mut self) {
            self.stop();
        }
    }
    fn provision(root: &Path, metrics: Arc<Metrics>) -> (c::Enrollment, a::Permission) {
        let random = || crate::laboratory::random().unwrap();
        let namespace = random();
        let stage = random();
        let policy = a::Policy::laboratory(random(), random());
        let grants = [(stage, 1), (random(), 2)]
            .into_iter()
            .map(|(id, right)| p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id,
                right,
                max_object: ENVELOPE_BYTES as u32,
                max_bytes: (MAX_REQUESTS * ENVELOPE_BYTES) as u64,
                max_objects: MAX_REQUESTS as u32,
                generation: 1,
            })
            .collect();
        let permissions = (1..=3)
            .map(|right| a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random() },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 { random() } else { [0; 32] },
                generation: 1,
                right,
            })
            .collect();
        let (funded, enrollment) = Store::provision_catalog(
            root,
            [1; 32],
            namespace,
            Limits {
                objects: 32,
                bytes: 32768,
            },
            grants,
            policy.clone(),
            permissions,
            c::DiscoverFields::new(namespace, random(), random(), 1, 2).unwrap(),
            c::reserved_metadata(&policy).unwrap(),
            metrics,
        )
        .unwrap();
        (enrollment, funded.permissions[0].clone())
    }
    fn route(root: &Path, enrollment: &c::Enrollment) -> crate::private_gateway::Config {
        use crate::private_gateway::{self as g, routes};
        let signer = SigningKey::from_bytes(&[7; 32]);
        let binding =
            routes::Binding::new([1; 32], [2; 32], [3; 32], signer.verifying_key().to_bytes())
                .unwrap();
        let route = routes::Route::new(
            routes::RouteRole::Provider,
            *enrollment.pin().public_key(),
            "request-a".into(),
            format!("{}d.onion", "a".repeat(55)),
            80,
            vec![0x0902, 0x0a01, 0x0a02, 0x0b01, 0x0b02],
        )
        .unwrap();
        let manifest =
            routes::Manifest::new(binding.clone(), 1, [0; 32], 100, 200, vec![route]).unwrap();
        let mut bytes = manifest.encode().unwrap();
        bytes.extend(
            signer
                .sign(&routes::signature_message(&bytes).unwrap())
                .to_bytes(),
        );
        g::Config {
            policy: routes::Policy::PrivateTorV1,
            binding,
            expected_manifest_digest: routes::signed_digest(&bytes).unwrap(),
            manifest: bytes,
            service_key: *enrollment.pin().public_key(),
            alias: "request-a".into(),
            socks_socket: root.parent().unwrap().join("socks"),
            listen_socket: root.join("m.sock"),
            capacity: p::Capacity::Legacy,
            handshake_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            service_timeout: Duration::from_secs(60),
            max_connections: 100,
        }
    }
    #[test]
    fn real_service_exact_upload_reopen_and_catalog_discovery() {
        // Component scope: actual funded Store/Node/signatures, opaque synthetic
        // payload, direct private Unix carrier. This is neither request crypto
        // acceptance nor real-Tor transport qualification.
        let id = crate::laboratory::random().unwrap();
        let suffix: String = id[..8].iter().map(|b| format!("{b:02x}")).collect();
        let root = PrivateRoot(
            std::env::temp_dir().join(format!("cec-s25-{}-{suffix}", std::process::id())),
        );
        fs::create_dir(&root.0).unwrap();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
        let metrics = Arc::new(Metrics::default());
        let provider = root.0.join("requests");
        let (enrollment, stage) = provision(&provider, metrics.clone());
        let (financial, _) = provision(&root.0.join("financial"), metrics.clone());
        let kit = Kit {
            route: route(&provider, &enrollment),
            enrollment,
            stage,
            service_config: crate::private_read(&provider, "config", crate::journal::MAX_CONFIG12)
                .unwrap(),
            financial,
        };
        let encoded = kit.encode().unwrap();
        let decoded = Kit::decode(&encoded).unwrap();
        let mailbox = decoded.mailbox(metrics.clone()).unwrap();
        assert!(mailbox.prepare(&[0; ENVELOPE_BYTES - 1], 140).is_err());
        let mut upload = mailbox.prepare(&[42; ENVELOPE_BYTES], 140).unwrap();
        let before = upload.encode();
        upload = mailbox.reopen(&before).unwrap();
        let mut service = Service::start(&provider, metrics.clone());
        mailbox.reserve(&mut upload).unwrap();
        let saved = upload.encode();
        let upload = mailbox.reopen(&saved).unwrap();
        let receipt = mailbox.put(&upload).unwrap();
        assert!(mailbox.put(&upload).unwrap().bytes() == receipt.bytes());
        service.stop();
        service = Service::start(&provider, metrics.clone());
        let reopened = mailbox.reopen(&saved).unwrap();
        assert!(mailbox.put(&reopened).unwrap().bytes() == receipt.bytes());
        let found = mailbox.discover(None, 1, |_| false).unwrap();
        assert_eq!(found.objects.len(), 1);
        assert!(found.objects[0].envelope.as_slice() == [42; ENVELOPE_BYTES]);
        c::Head::verify(&found.head, &decoded.enrollment, &found.challenge, &metrics).unwrap();
        let known = found.objects[0].object;
        assert!(
            mailbox
                .discover(
                    Some(c::Floor::independently_retained(found.count, found.tail)),
                    1,
                    |id| *id == known
                )
                .unwrap()
                .objects
                .is_empty()
        );
        let mut damaged = saved.to_vec();
        damaged[RETAINED_TAG.len() + 6 * 32 + 8] ^= 1;
        assert!(mailbox.reopen(&damaged).is_err());
        service.stop();
    }
    #[test]
    fn worker_frame_bounds_refuse_before_kit_io() {
        assert!(worker_output(&vec![0; WORKER_INPUT_BYTES + 1]).is_err());
        assert!(worker_output(b"not-a-worker-frame").is_err());
        assert!(Kit::decode(&vec![0; KIT_BYTES + 1]).is_err());
    }
}
