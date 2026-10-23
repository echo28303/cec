//! Pinned owner-private S25 request-mailbox worker boundary. The sole actor must
//! commit prepare bytes before reserve, and ticket-bearing bytes before put in
//! its existing encrypted workflow store. This wrapper performs no writes and
//! owns no signing state, replay ledger or financial authority.
use crate::pndr_seal::{self, PinnedSealWorker, SealError};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

const ENVELOPE: usize = 2048;
const TICKET: usize = 390;
const RECEIPT: usize = 318;
const UPLOAD_PREFIX: usize = 9 + 6 * 32 + 8 + ENVELOPE;
const MAX_UPLOAD: usize = UPLOAD_PREFIX + 1 + TICKET;
const MAX_KNOWN: usize = 8;
/// Three fixed request envelopes plus signed metadata fit the inherited 8192
/// byte child output bound. Further discovery uses the actor's durable known set.
pub(crate) const MAX_DISCOVERY: usize = 3;
type Id = [u8; 32];
fn request_frame(frame: &[u8]) -> bool {
    frame.len() == ENVELOPE
        && frame.get(..16) == Some(b"PNDRS25E\x01\x00\x64\x7a\x00\x01\x00\x03".as_slice())
        && frame[16..18] == 1120u16.to_be_bytes()
        && frame[18..22] == 906u32.to_be_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ErrorKind {
    Input,
    Worker,
    Exchange,
    Output,
}
/// Private captures intentionally have no Debug, Display or serialization.
pub(crate) struct MailboxWorkerError {
    kind: ErrorKind,
    transport: Option<SealError>,
    output: Zeroizing<Vec<u8>>,
}
impl MailboxWorkerError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            transport: None,
            output: Zeroizing::new(Vec::new()),
        }
    }
    fn transport(kind: ErrorKind, error: SealError) -> Self {
        Self {
            kind,
            transport: Some(error),
            output: Zeroizing::new(Vec::new()),
        }
    }
    fn output(output: Zeroizing<Vec<u8>>) -> Self {
        Self {
            kind: ErrorKind::Output,
            transport: None,
            output,
        }
    }
    pub(crate) fn kind(&self) -> ErrorKind {
        self.kind
    }
    pub(crate) fn transport_kind(&self) -> Option<pndr_seal::ErrorKind> {
        self.transport.as_ref().map(SealError::kind)
    }
    pub(crate) fn stdout_capture(&self) -> &[u8] {
        self.transport
            .as_ref()
            .map_or(self.output.as_slice(), SealError::stdout_capture)
    }
    pub(crate) fn stderr_capture(&self) -> &[u8] {
        self.transport
            .as_ref()
            .map_or(&[], SealError::stderr_capture)
    }
    pub(crate) fn exit_code(&self) -> Option<i32> {
        self.transport.as_ref().and_then(SealError::exit_code)
    }
    pub(crate) fn signal(&self) -> Option<i32> {
        self.transport.as_ref().and_then(SealError::signal)
    }
}
pub(crate) type Result<T> = std::result::Result<T, MailboxWorkerError>;
pub(crate) struct PinnedRequestMailboxWorker(PinnedSealWorker);
impl PinnedRequestMailboxWorker {
    pub(crate) fn pin(path: &Path, expected_sha256: Id) -> Result<Self> {
        PinnedSealWorker::pin(path, expected_sha256)
            .map(Self)
            .map_err(|e| MailboxWorkerError::transport(ErrorKind::Worker, e))
    }
}

/// Exact encrypted upload DATA. Reopening uses these bytes, never a new ID or
/// re-encryption. Constructor validation grants no provider or monetary authority.
pub(crate) struct RetainedRequestUpload {
    raw: Zeroizing<Vec<u8>>,
}
impl RetainedRequestUpload {
    pub(crate) fn from_retained(raw: &[u8]) -> Result<Self> {
        if raw.len() != UPLOAD_PREFIX + 1 && raw.len() != MAX_UPLOAD {
            return Err(MailboxWorkerError::new(ErrorKind::Input));
        }
        if &raw[..9] != b"PNDRS25U\x01"
            || raw[UPLOAD_PREFIX] > 1
            || (raw[UPLOAD_PREFIX] == 1) != (raw.len() == MAX_UPLOAD)
            || raw[105..137] == [0; 32]
            || raw[137..169] == [0; 32]
            || u64::from_be_bytes(raw[201..209].try_into().unwrap()) == 0
            || <Id>::from(Sha256::digest(&raw[209..UPLOAD_PREFIX])) != raw[169..201]
            || !request_frame(&raw[209..UPLOAD_PREFIX])
        {
            return Err(MailboxWorkerError::new(ErrorKind::Input));
        }
        if raw[UPLOAD_PREFIX] == 1 {
            let t = &raw[UPLOAD_PREFIX + 1..];
            if &t[..10] != b"PNDRS10T\x01\x01"
                || t[42..74] != raw[41..73]
                || t[74..106] != raw[9..41]
                || t[202..234] != raw[105..137]
                || t[234..266] != raw[137..169]
                || t[266..298] != raw[169..201]
                || t[306..310] != (ENVELOPE as u32).to_be_bytes()
                || t[318..326] != raw[201..209]
                || u64::from_be_bytes(t[298..306].try_into().unwrap()) == 0
                || u64::from_be_bytes(t[310..318].try_into().unwrap())
                    >= u64::from_be_bytes(t[318..326].try_into().unwrap())
            {
                return Err(MailboxWorkerError::new(ErrorKind::Input));
            }
        }
        Ok(Self {
            raw: Zeroizing::new(raw.to_vec()),
        })
    }
    pub(crate) fn encoded(&self) -> &[u8] {
        &self.raw
    }
    pub(crate) fn object(&self) -> Id {
        self.raw[137..169].try_into().unwrap()
    }
    pub(crate) fn operation(&self) -> Id {
        self.raw[105..137].try_into().unwrap()
    }
    pub(crate) fn envelope(&self) -> &[u8] {
        &self.raw[209..UPLOAD_PREFIX]
    }
    pub(crate) fn has_ticket(&self) -> bool {
        self.raw[UPLOAD_PREFIX] == 1
    }
}

/// Signed service receipt authenticated by the pinned mailbox worker. It proves
/// opaque request storage only; it establishes neither payment nor note protection.
pub(crate) struct RequestStoredReceipt {
    raw: Zeroizing<Vec<u8>>,
}
impl RequestStoredReceipt {
    pub(crate) fn encoded(&self) -> &[u8] {
        &self.raw
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RequestCatalogFloor {
    pub(crate) network: Id,
    pub(crate) service: Id,
    pub(crate) namespace: Id,
    pub(crate) catalog: Id,
    pub(crate) config: Id,
    pub(crate) count: u64,
    pub(crate) tail: Id,
}
pub(crate) struct DiscoveredRequestEnvelope {
    pub(crate) object: Id,
    pub(crate) envelope: Zeroizing<Vec<u8>>,
    pub(crate) receipt: Zeroizing<Vec<u8>>,
}
/// Provider authentication is complete, but the actor must still decrypt and
/// verify each request, payer/context/expiry and canonical replay association.
/// Commit the returned floor/known-object metadata in the encrypted owner store.
pub(crate) struct DiscoveredRequests {
    pub(crate) floor: RequestCatalogFloor,
    pub(crate) signed_head: Zeroizing<Vec<u8>>,
    pub(crate) challenge: Id,
    pub(crate) objects: Vec<DiscoveredRequestEnvelope>,
}

fn blob(out: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(raw.len())
            .map_err(|_| MailboxWorkerError::new(ErrorKind::Input))?
            .to_be_bytes(),
    );
    out.extend(raw);
    Ok(())
}
fn start(operation: u8, kit: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let path = kit
        .to_str()
        .ok_or_else(|| MailboxWorkerError::new(ErrorKind::Input))?;
    if !kit.is_absolute() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(MailboxWorkerError::new(ErrorKind::Input));
    }
    let mut raw = Zeroizing::new(b"PNDRS25M\x01".to_vec());
    raw.push(operation);
    blob(&mut raw, path.as_bytes())?;
    Ok(raw)
}
fn exchange(
    worker: &PinnedRequestMailboxWorker,
    raw: &[u8],
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() > 8192 {
        return Err(MailboxWorkerError::new(ErrorKind::Input));
    }
    // Reuse the inherited 120s deadline, 8192 stdout bound, empty diagnostics,
    // complete EOF and normal reaped exit requirements without widening them.
    pndr_seal::exchange_bounded(&worker.0, raw, timeout)
        .map_err(|e| MailboxWorkerError::transport(ErrorKind::Exchange, e))
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let value = self.raw.get(self.at..end)?;
        self.at = end;
        Some(value)
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn blob(&mut self, maximum: usize) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > maximum {
            return None;
        }
        self.take(n)
    }
    fn end(&self) -> bool {
        self.at == self.raw.len()
    }
}
fn response_blob(output: &[u8], operation: u8, maximum: usize) -> Option<&[u8]> {
    let mut r = Reader { raw: output, at: 0 };
    if r.take(9)? != b"PNDRS25O\x01" || r.take(1)? != [operation] {
        return None;
    }
    let body = r.blob(maximum)?;
    if !r.end() {
        return None;
    }
    Some(body)
}

pub(crate) fn prepare(
    worker: &PinnedRequestMailboxWorker,
    kit: &Path,
    envelope: &[u8],
    expires: u64,
    timeout: Duration,
) -> Result<RetainedRequestUpload> {
    if !request_frame(envelope) || expires == 0 {
        return Err(MailboxWorkerError::new(ErrorKind::Input));
    }
    let mut raw = start(1, kit)?;
    raw.extend(expires.to_be_bytes());
    raw.extend(envelope);
    let output = exchange(worker, &raw, timeout)?;
    let decoded = response_blob(&output, 1, MAX_UPLOAD)
        .and_then(|bytes| RetainedRequestUpload::from_retained(bytes).ok());
    match decoded {
        Some(value)
            if !value.has_ticket()
                && value.envelope() == envelope
                && value.raw[201..209] == expires.to_be_bytes() =>
        {
            Ok(value)
        }
        _ => Err(MailboxWorkerError::output(output)),
    }
}
pub(crate) fn reserve(
    worker: &PinnedRequestMailboxWorker,
    kit: &Path,
    persisted: &RetainedRequestUpload,
    timeout: Duration,
) -> Result<RetainedRequestUpload> {
    let mut raw = start(2, kit)?;
    blob(&mut raw, persisted.encoded())?;
    let output = exchange(worker, &raw, timeout)?;
    let decoded = response_blob(&output, 2, MAX_UPLOAD)
        .and_then(|bytes| RetainedRequestUpload::from_retained(bytes).ok());
    match decoded {
        Some(value)
            if value.has_ticket()
                && value.raw[..UPLOAD_PREFIX] == persisted.raw[..UPLOAD_PREFIX]
                && (!persisted.has_ticket() || value.encoded() == persisted.encoded()) =>
        {
            Ok(value)
        }
        _ => Err(MailboxWorkerError::output(output)),
    }
}
pub(crate) fn put(
    worker: &PinnedRequestMailboxWorker,
    kit: &Path,
    persisted: &RetainedRequestUpload,
    timeout: Duration,
) -> Result<RequestStoredReceipt> {
    if !persisted.has_ticket() {
        return Err(MailboxWorkerError::new(ErrorKind::Input));
    }
    let mut raw = start(3, kit)?;
    blob(&mut raw, persisted.encoded())?;
    let output = exchange(worker, &raw, timeout)?;
    let receipt = response_blob(&output, 3, RECEIPT).filter(|r| {
        r.len() == RECEIPT
            && &r[..10] == b"PNDRS09A\x01\x01"
            && r[42..74] == persisted.raw[41..73]
            && r[74..106] == persisted.raw[9..41]
            && r[138..170] == persisted.raw[105..137]
            && r[106..138] == persisted.raw[UPLOAD_PREFIX + 1 + 170..UPLOAD_PREFIX + 1 + 202]
            && r[246..254] == persisted.raw[UPLOAD_PREFIX + 1 + 298..UPLOAD_PREFIX + 1 + 306]
            && u64::from_be_bytes(r[238..246].try_into().unwrap()) > 0
            && r[170..202] == persisted.raw[137..169]
            && r[202..206] == (ENVELOPE as u32).to_be_bytes()
            && r[206..238] == persisted.raw[169..201]
    });
    match receipt {
        Some(receipt) => Ok(RequestStoredReceipt {
            raw: Zeroizing::new(receipt.to_vec()),
        }),
        None => Err(MailboxWorkerError::output(output)),
    }
}

pub(crate) fn discover(
    worker: &PinnedRequestMailboxWorker,
    kit: &Path,
    floor: Option<&RequestCatalogFloor>,
    limit: usize,
    known_objects: &[Id],
    timeout: Duration,
) -> Result<DiscoveredRequests> {
    if limit == 0
        || limit > MAX_DISCOVERY
        || known_objects.len() > MAX_KNOWN
        || known_objects
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != known_objects.len()
    {
        return Err(MailboxWorkerError::new(ErrorKind::Input));
    }
    let mut raw = start(4, kit)?;
    raw.push(u8::from(floor.is_some()));
    if let Some(floor) = floor {
        raw.extend(floor.count.to_be_bytes());
        raw.extend(floor.tail);
    }
    raw.push(limit as u8);
    raw.push(known_objects.len() as u8);
    for object in known_objects {
        raw.extend(object);
    }
    let output = exchange(worker, &raw, timeout)?;
    decode_discovery(&output, floor, limit, known_objects)
        .ok_or_else(|| MailboxWorkerError::output(output))
}
fn decode_discovery(
    output: &[u8],
    previous: Option<&RequestCatalogFloor>,
    limit: usize,
    known: &[Id],
) -> Option<DiscoveredRequests> {
    let mut r = Reader { raw: output, at: 0 };
    if r.take(9)? != b"PNDRS25O\x01" || r.take(1)? != [4] {
        return None;
    }
    let count = u64::from_be_bytes(r.array()?);
    let tail: Id = r.array()?;
    let challenge: Id = r.array()?;
    let head = r.blob(307)?;
    if head.len() != 307
        || &head[..9] != b"PNDRS11H\x01"
        || head[169..201] != challenge
        || head[201..209] != count.to_be_bytes()
        || head[209..241] != tail
        || head[241..243] != [1, 1]
    {
        return None;
    }
    let floor = RequestCatalogFloor {
        network: head[9..41].try_into().ok()?,
        service: head[41..73].try_into().ok()?,
        namespace: head[73..105].try_into().ok()?,
        catalog: head[105..137].try_into().ok()?,
        config: head[137..169].try_into().ok()?,
        count,
        tail,
    };
    if previous.is_some_and(|p| {
        p.network != floor.network
            || p.service != floor.service
            || p.namespace != floor.namespace
            || p.catalog != floor.catalog
            || p.config != floor.config
            || p.count > floor.count
            || p.count == floor.count && p.tail != floor.tail
    }) {
        return None;
    }
    let returned = usize::from(r.take(1)?[0]);
    if returned > limit
        || returned > MAX_DISCOVERY
        || count > MAX_KNOWN as u64
        || returned as u64 > count
    {
        return None;
    }
    let mut objects = Vec::new();
    for _ in 0..returned {
        let object: Id = r.array()?;
        let receipt = r.blob(RECEIPT)?;
        let envelope = r.blob(ENVELOPE)?;
        if known.contains(&object)
            || objects
                .iter()
                .any(|v: &DiscoveredRequestEnvelope| v.object == object)
            || receipt.len() != RECEIPT
            || &receipt[..10] != b"PNDRS09A\x01\x01"
            || envelope.len() != ENVELOPE
            || receipt[42..74] != floor.service
            || receipt[10..42] != floor.network
            || receipt[74..106] != floor.namespace
            || receipt[170..202] != object
            || receipt[202..206] != (ENVELOPE as u32).to_be_bytes()
            || receipt[206..238] != <Id>::from(Sha256::digest(envelope))
        {
            return None;
        }
        objects.push(DiscoveredRequestEnvelope {
            object,
            envelope: Zeroizing::new(envelope.to_vec()),
            receipt: Zeroizing::new(receipt.to_vec()),
        });
    }
    if !r.end() {
        return None;
    }
    Some(DiscoveredRequests {
        floor,
        signed_head: Zeroizing::new(head.to_vec()),
        challenge,
        objects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_identity_ciphertext_and_ticket_are_bound() {
        // Structural component test only; no service/HPKE authentication claim.
        let mut raw = b"PNDRS25U\x01".to_vec();
        let mut envelope = [42; ENVELOPE];
        envelope[..16].copy_from_slice(b"PNDRS25E\x01\x00\x64\x7a\x00\x01\x00\x03");
        envelope[16..18].copy_from_slice(&1120u16.to_be_bytes());
        envelope[18..22].copy_from_slice(&906u32.to_be_bytes());
        for n in 1..=5 {
            raw.extend([n; 32]);
        }
        raw.extend(<Id>::from(Sha256::digest(envelope)));
        raw.extend(140u64.to_be_bytes());
        raw.extend(envelope);
        raw.push(0);
        let retained = RetainedRequestUpload::from_retained(&raw)
            .unwrap_or_else(|_| panic!("structural fixture"));
        assert_eq!(retained.operation(), [4; 32]);
        assert_eq!(retained.object(), [5; 32]);
        assert!(!retained.has_ticket());
        let mut changed = raw.clone();
        changed[209] ^= 1;
        assert!(RetainedRequestUpload::from_retained(&changed).is_err());
        raw.push(0);
        assert!(RetainedRequestUpload::from_retained(&raw).is_err());
    }
    #[test]
    fn foreign_or_truncated_output_refuses() {
        assert!(decode_discovery(b"", None, 1, &[]).is_none());
        assert!(response_blob(b"PNDRS25O\x01\x03\x00\x00\x00\x02\x01", 3, RECEIPT).is_none());
    }
}
