//! Canonical, bounded S09 service authentication. No financial authority.
pub use super::publication::wire::Capacity;
use super::{Error, Metrics, Result, metric};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

pub type Id = [u8; 32];
pub const CAP_BODY: usize = 162;
pub const CAP_LEN: usize = 226;
pub const REQUEST_FIXED: usize = 304;
pub const RECEIPT_BODY: usize = 254;
pub const RECEIPT_LEN: usize = 318;
pub const RESPONSE_FIXED: usize = 43;
pub const MAX_OBJECT: usize = super::publication::wire::S28Local::MAX_OBJECT_BYTES;
pub const MAX_REQUEST: usize = REQUEST_FIXED + MAX_OBJECT;
pub const MAX_RESPONSE: usize = RESPONSE_FIXED + RECEIPT_LEN + MAX_OBJECT;

pub fn hash(bytes: &[u8], metrics: &Metrics) -> Id {
    metrics.add(metric::HASH, 1);
    Sha256::digest(bytes).into()
}
fn service_id(key: &Id, metrics: &Metrics) -> Id {
    let mut input = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
    input.extend_from_slice(key);
    hash(&input, metrics)
}
fn signed_message(kind: u8, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(b"CEC-PNDR-S09-AUTH\x01".to_vec());
    v.push(kind);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}
/// The caller independently retains this pin; a received record cannot install it.
pub struct Pin {
    network: Id,
    public_key: Id,
    service: Id,
    key: VerifyingKey,
    historical_signatures: Option<Mutex<HistoricalSignatures>>,
}

// This is only a positive pure-signature memo, scoped to one immutable Pin.
// Entries retain the exact domain/kind/length/body/signature bytes; the owning
// Pin fixes the network, service ID and key. No hash is an authentication key.
const HISTORICAL_SIGNATURE_ENTRIES: usize = 4096;
const HISTORICAL_SIGNATURE_BYTES: usize = 4 * 1024 * 1024;
#[derive(Default)]
struct HistoricalSignatures {
    entries: BTreeSet<Box<[u8]>>,
    bytes: usize,
}
impl HistoricalSignatures {
    fn remember(&mut self, exact: Vec<u8>) {
        if self.entries.len() >= HISTORICAL_SIGNATURE_ENTRIES
            || exact.len() > HISTORICAL_SIGNATURE_BYTES - self.bytes
        {
            return;
        }
        let length = exact.len();
        if self.entries.insert(exact.into_boxed_slice()) {
            self.bytes += length;
        }
    }
}
impl Clone for Pin {
    fn clone(&self) -> Self {
        Self {
            network: self.network,
            public_key: self.public_key,
            service: self.service,
            key: self.key,
            // Exported/client/signing pins never inherit remembered trust.
            historical_signatures: None,
        }
    }
}
impl Pin {
    pub fn network(&self) -> &Id {
        &self.network
    }
    pub fn public_key(&self) -> &Id {
        &self.public_key
    }
    pub fn service(&self) -> &Id {
        &self.service
    }
    pub fn new(network: Id, public_key: Id, metrics: &Metrics) -> Result<Self> {
        let key = VerifyingKey::from_bytes(&public_key).map_err(|_| Error::Denied)?;
        if key.is_weak()
            || key.to_edwards().compress().to_bytes() != public_key
            || !key.to_edwards().is_torsion_free()
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            network,
            public_key,
            service: service_id(&public_key, metrics),
            key,
            historical_signatures: None,
        })
    }
    pub(crate) fn for_store_audit(&self) -> Self {
        let mut pin = self.clone();
        pin.historical_signatures = Some(Mutex::new(HistoricalSignatures::default()));
        pin
    }
    fn verify_signature(&self, message: &[u8], sig: &[u8; 64], metrics: &Metrics) -> Result<()> {
        metrics.add(metric::VERIFY, 1);
        self.key
            .verify_strict(message, &Signature::from_bytes(sig))
            .map_err(|_| Error::Denied)
    }
    // Called only for S09 receipts and S10 tickets/protected records. Their
    // parsers and every storage, membership, funding and currentness check
    // still run afresh. Poison, a miss or a full/oversize insertion never
    // substitutes for successful strict verification.
    fn verify_historical_signature(
        &self,
        message: &[u8],
        sig: &[u8; 64],
        metrics: &Metrics,
    ) -> Result<()> {
        if let Some(memo) = &self.historical_signatures {
            if let Ok(mut memo) = memo.lock() {
                let mut exact = Vec::with_capacity(message.len() + sig.len());
                exact.extend_from_slice(message);
                exact.extend_from_slice(sig);
                if memo.entries.contains(exact.as_slice()) {
                    return Ok(());
                }
                self.verify_signature(message, sig, metrics)?;
                memo.remember(exact);
                return Ok(());
            }
        }
        self.verify_signature(message, sig, metrics)
    }
    fn verify(&self, kind: u8, body: &[u8], bytes: &[u8], metrics: &Metrics) -> Result<()> {
        let sig: [u8; 64] = bytes.try_into().map_err(|_| Error::Invalid)?;
        let message = signed_message(kind, body);
        if kind == 2 {
            self.verify_historical_signature(&message, &sig, metrics)
        } else {
            self.verify_signature(&message, &sig, metrics)
        }
    }
}
pub(crate) struct ServiceSigner {
    key: SigningKey,
    pub pin: Pin,
    metrics: Arc<Metrics>,
}
impl ServiceSigner {
    pub(crate) fn from_seed(seed: &[u8; 32], network: Id, metrics: Arc<Metrics>) -> Result<Self> {
        let key = SigningKey::from_bytes(seed);
        let pin = Pin::new(network, key.verifying_key().to_bytes(), &metrics)?;
        Ok(Self { key, pin, metrics })
    }
    pub(crate) fn capability(&self, grant: Grant) -> Result<Capability> {
        grant.validate()?;
        let mut raw = Zeroizing::new(match grant.capacity {
            Capacity::S28LocalV1 => b"PNDRS09C\x03".to_vec(),
            Capacity::DposI5LocalV1 => b"PNDRS09C\x04".to_vec(),
        });
        raw.extend_from_slice(&self.pin.network);
        raw.extend_from_slice(&self.pin.service);
        grant.encode(&mut raw);
        if raw.len() != CAP_BODY {
            return Err(Error::IntegrityFailure);
        }
        let sig = self.key.sign(&signed_message(1, &raw));
        self.metrics.add(metric::CAP_SIGN, 1);
        raw.extend_from_slice(&sig.to_bytes());
        Ok(Capability { raw, grant })
    }
    pub(crate) fn receipt(&self, fields: ReceiptFields) -> Result<Receipt> {
        if fields.length == 0
            || fields.length as usize > MAX_OBJECT
            || fields.sequence == 0
            || fields.generation == 0
        {
            return Err(Error::IntegrityFailure);
        }
        let mut raw = b"PNDRS09A\x01\x01".to_vec();
        raw.extend_from_slice(&self.pin.network);
        raw.extend_from_slice(&self.pin.service);
        fields.encode(&mut raw);
        if raw.len() != RECEIPT_BODY {
            return Err(Error::IntegrityFailure);
        }
        let sig = self.key.sign(&signed_message(2, &raw));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        raw.extend_from_slice(&sig.to_bytes());
        Ok(Receipt { raw, fields })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    pub capacity: Capacity,
    pub namespace: Id,
    pub id: Id,
    pub right: u8,
    pub max_object: u32,
    pub max_bytes: u64,
    pub max_objects: u32,
    pub generation: u64,
}
impl Grant {
    pub fn validate(&self) -> Result<()> {
        let (max_objects, max_bytes) = match (self.capacity, self.right) {
            (Capacity::S28LocalV1 | Capacity::DposI5LocalV1, 1 | 2) => (
                super::publication::wire::S28Local::NAMESPACE_OBJECTS,
                super::publication::wire::S28Local::NAMESPACE_BYTES,
            ),
            _ => return Err(Error::Invalid),
        };
        if !matches!(self.right, 1 | 2)
            || self.generation == 0
            || self.max_object == 0
            || self.max_object as usize > self.capacity.max_object()
            || self.max_objects == 0
            || self.max_objects > max_objects
            || self.max_bytes == 0
            || self.max_bytes > max_bytes
            || u64::from(self.max_object) > self.max_bytes
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn encode(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.namespace);
        v.extend_from_slice(&self.id);
        v.push(self.right);
        v.extend_from_slice(&self.max_object.to_be_bytes());
        v.extend_from_slice(&self.max_bytes.to_be_bytes());
        v.extend_from_slice(&self.max_objects.to_be_bytes());
        v.extend_from_slice(&self.generation.to_be_bytes());
    }
}
/// Bearer bytes deliberately have neither Debug nor an unprotected owned export.
#[derive(Clone)]
pub struct Capability {
    raw: Zeroizing<Vec<u8>>,
    grant: Grant,
}
impl Capability {
    pub fn grant(&self) -> &Grant {
        &self.grant
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn parse(raw: &[u8], pin: &Pin, metrics: &Metrics) -> Result<Self> {
        if raw.len() != CAP_LEN {
            return Err(Error::Denied);
        }
        let capacity = match &raw[..9] {
            b"PNDRS09C\x03" => Capacity::S28LocalV1,
            b"PNDRS09C\x04" => Capacity::DposI5LocalV1,
            _ => return Err(Error::Denied),
        };
        if raw[9..41] != pin.network || raw[41..73] != pin.service {
            return Err(Error::Denied);
        }
        pin.verify(1, &raw[..CAP_BODY], &raw[CAP_BODY..], metrics)?;
        let grant = Grant {
            capacity,
            namespace: raw[73..105].try_into().unwrap(),
            id: raw[105..137].try_into().unwrap(),
            right: raw[137],
            max_object: u32::from_be_bytes(raw[138..142].try_into().unwrap()),
            max_bytes: u64::from_be_bytes(raw[142..150].try_into().unwrap()),
            max_objects: u32::from_be_bytes(raw[150..154].try_into().unwrap()),
            generation: u64::from_be_bytes(raw[154..162].try_into().unwrap()),
        };
        grant.validate().map_err(|_| Error::Denied)?;
        Ok(Self {
            raw: Zeroizing::new(raw.to_vec()),
            grant,
        })
    }
    /// Parse signed DATA, then match the capacity independently retained by the caller.
    pub fn parse_for_capacity(
        raw: &[u8],
        pin: &Pin,
        metrics: &Metrics,
        capacity: Capacity,
    ) -> Result<Self> {
        let parsed = Self::parse(raw, pin, metrics)?;
        if parsed.grant.capacity != capacity {
            return Err(Error::Denied);
        }
        Ok(parsed)
    }
}
#[derive(Clone)]
pub struct ReceiptFields {
    pub namespace: Id,
    pub put_grant: Id,
    pub put_request: Id,
    pub object: Id,
    pub length: u32,
    pub digest: Id,
    pub sequence: u64,
    pub generation: u64,
}
impl ReceiptFields {
    fn encode(&self, v: &mut Vec<u8>) {
        for x in [
            &self.namespace,
            &self.put_grant,
            &self.put_request,
            &self.object,
        ] {
            v.extend_from_slice(x);
        }
        v.extend_from_slice(&self.length.to_be_bytes());
        v.extend_from_slice(&self.digest);
        v.extend_from_slice(&self.sequence.to_be_bytes());
        v.extend_from_slice(&self.generation.to_be_bytes());
    }
}
#[derive(Clone)]
pub struct Receipt {
    raw: Vec<u8>,
    fields: ReceiptFields,
}
impl Receipt {
    pub fn fields(&self) -> &ReceiptFields {
        &self.fields
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn verify(
        raw: &[u8],
        pin: &Pin,
        namespace: &Id,
        object: &Id,
        metrics: &Metrics,
    ) -> Result<Self> {
        if raw.len() != RECEIPT_LEN || &raw[..10] != b"PNDRS09A\x01\x01" {
            return Err(Error::Invalid);
        }
        if raw[10..42] != pin.network
            || raw[42..74] != pin.service
            || raw[74..106] != *namespace
            || raw[170..202] != *object
        {
            return Err(Error::Denied);
        }
        pin.verify(2, &raw[..RECEIPT_BODY], &raw[RECEIPT_BODY..], metrics)?;
        let fields = ReceiptFields {
            namespace: raw[74..106].try_into().unwrap(),
            put_grant: raw[106..138].try_into().unwrap(),
            put_request: raw[138..170].try_into().unwrap(),
            object: raw[170..202].try_into().unwrap(),
            length: u32::from_be_bytes(raw[202..206].try_into().unwrap()),
            digest: raw[206..238].try_into().unwrap(),
            sequence: u64::from_be_bytes(raw[238..246].try_into().unwrap()),
            generation: u64::from_be_bytes(raw[246..254].try_into().unwrap()),
        };
        if fields.length == 0
            || fields.length as usize > MAX_OBJECT
            || fields.sequence == 0
            || fields.generation == 0
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
    pub fn verify_bytes(&self, bytes: &[u8], metrics: &Metrics) -> Result<()> {
        if bytes.len() != self.fields.length as usize || hash(bytes, metrics) != self.fields.digest
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
}
pub struct Header {
    pub op: u8,
    pub capability: Capability,
    pub request: Id,
    pub object: Id,
    pub length: usize,
}
impl Header {
    pub fn parse(
        declared: usize,
        raw: &[u8; REQUEST_FIXED],
        pin: &Pin,
        metrics: &Metrics,
    ) -> Result<Self> {
        if &raw[..9] != b"PNDRS09Q\x01" || !matches!(raw[9], 1 | 2) {
            return Err(Error::Invalid);
        }
        let length = u32::from_be_bytes(raw[300..304].try_into().unwrap()) as usize;
        if length > MAX_OBJECT
            || REQUEST_FIXED.checked_add(length) != Some(declared)
            || (raw[9] == 2 && length != 0)
            || (raw[9] == 1 && length == 0)
        {
            return Err(Error::Invalid);
        }
        let capability = Capability::parse(&raw[10..236], pin, metrics)?;
        if capability.grant.right != raw[9] || length > capability.grant.max_object as usize {
            return Err(Error::Denied);
        }
        Ok(Self {
            op: raw[9],
            capability,
            request: raw[236..268].try_into().unwrap(),
            object: raw[268..300].try_into().unwrap(),
            length,
        })
    }
}
pub fn request(
    op: u8,
    cap: &Capability,
    request: Id,
    object: Id,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > cap.grant.capacity.max_object() || bytes.len() > cap.grant.max_object as usize
    {
        return Err(Error::Invalid);
    }
    let mut v = Zeroizing::new(Vec::with_capacity(4 + REQUEST_FIXED + bytes.len()));
    v.extend_from_slice(&((REQUEST_FIXED + bytes.len()) as u32).to_be_bytes());
    v.extend_from_slice(b"PNDRS09Q\x01");
    v.push(op);
    v.extend_from_slice(cap.bytes());
    v.extend_from_slice(&request);
    v.extend_from_slice(&object);
    v.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    v.extend_from_slice(bytes);
    Ok(v)
}
pub(crate) fn response(
    op: u8,
    request: &Id,
    value: Result<(Receipt, Vec<u8>)>,
) -> Zeroizing<Vec<u8>> {
    let length = 4
        + RESPONSE_FIXED
        + value
            .as_ref()
            .map_or(0, |(_, bytes)| RECEIPT_LEN + bytes.len());
    let mut v = Zeroizing::new(Vec::with_capacity(length));
    append_response(&mut v, op, request, value);
    v
}
// Append the unchanged scalar frame directly into its final owner. A bounded
// aggregate therefore needs no temporary object-sized response or second copy.
fn append_response(v: &mut Vec<u8>, op: u8, request: &Id, value: Result<(Receipt, Vec<u8>)>) {
    let start = v.len();
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(b"PNDRS09R\x01");
    v.push(op);
    match value {
        Ok((receipt, bytes)) => {
            v.push(0);
            v.extend_from_slice(request);
            v.extend_from_slice(receipt.bytes());
            v.extend_from_slice(&bytes);
        }
        Err(e) => {
            v.push(e as u8);
            v.extend_from_slice(request);
        }
    }
    let len = (v.len() - start - 4) as u32;
    v[start..start + 4].copy_from_slice(&len.to_be_bytes());
}
/// Client validation requires the independently saved service pin and expectation.
fn verify_response(
    raw: &[u8],
    op: u8,
    query: &Id,
    namespace: &Id,
    object: &Id,
    pin: &Pin,
    metrics: &Metrics,
) -> Result<(Receipt, Vec<u8>)> {
    if raw.len() < 4 + RESPONSE_FIXED
        || raw.len() > 4 + MAX_RESPONSE
        || u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize != raw.len() - 4
        || &raw[4..13] != b"PNDRS09R\x01"
        || raw[13] != op
        || raw[15..47] != *query
    {
        return Err(Error::Invalid);
    }
    if raw[14] != 0 {
        if raw.len() != 4 + RESPONSE_FIXED {
            return Err(Error::Invalid);
        }
        return Err(Error::from_byte(raw[14]).ok_or(Error::Invalid)?);
    }
    if raw.len() < 4 + RESPONSE_FIXED + RECEIPT_LEN {
        return Err(Error::Invalid);
    }
    let receipt = Receipt::verify(&raw[47..365], pin, namespace, object, metrics)?;
    let bytes = &raw[365..];
    if op == 2 {
        receipt.verify_bytes(bytes, metrics)?;
    } else if op != 1 || !bytes.is_empty() {
        return Err(Error::Invalid);
    }
    Ok((receipt, bytes.to_vec()))
}

/// PUT authentication binds the signed original association and exact submitted bytes.
pub fn verify_put(
    raw: &[u8],
    cap: &Capability,
    query: &Id,
    object: &Id,
    bytes: &[u8],
    pin: &Pin,
    metrics: &Metrics,
) -> Result<Receipt> {
    let (receipt, _) = verify_response(raw, 1, query, &cap.grant.namespace, object, pin, metrics)?;
    let f = &receipt.fields;
    if cap.grant.right != 1
        || f.put_grant != cap.grant.id
        || f.put_request != *query
        || f.generation != cap.grant.generation
    {
        return Err(Error::Denied);
    }
    receipt.verify_bytes(bytes, metrics)?;
    Ok(receipt)
}
pub fn verify_get(
    raw: &[u8],
    query: &Id,
    namespace: &Id,
    object: &Id,
    pin: &Pin,
    metrics: &Metrics,
) -> Result<(Receipt, Vec<u8>)> {
    verify_response(raw, 2, query, namespace, object, pin, metrics)
}

// S10 uses separate typed domains. None of these methods signs arbitrary bytes.
fn s10_message(kind: u8, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(b"CEC-PNDR-S10-AUTH\x01".to_vec());
    v.push(kind);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}
impl Pin {
    pub(crate) fn verify_s10(&self, kind: u8, body: &[u8], sig: &[u8], m: &Metrics) -> Result<()> {
        let sig: [u8; 64] = sig.try_into().map_err(|_| Error::Invalid)?;
        let message = s10_message(kind, body);
        if matches!(kind, 2 | 3 | 4) {
            self.verify_historical_signature(&message, &sig, m)
        } else {
            self.verify_signature(&message, &sig, m)
        }
    }
}
impl ServiceSigner {
    pub(crate) fn copy_repair_evidence(
        &self,
        evidence: super::copy_repair::Evidence,
    ) -> Result<Vec<u8>> {
        use super::copy_repair::{EVIDENCE_BODY, EVIDENCE_KIND};
        let mut body = evidence.body(&self.pin);
        if body.len() != EVIDENCE_BODY {
            return Err(Error::IntegrityFailure);
        }
        let sig = self.key.sign(&s10_message(EVIDENCE_KIND, &body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend(sig.to_bytes());
        Ok(body)
    }

    pub(crate) fn permission(
        &self,
        fields: super::admission::PermissionFields,
    ) -> Result<super::admission::Permission> {
        let mut body = fields.encode(&self.pin)?;
        let sig = self.key.sign(&s10_message(1, &body));
        self.metrics.add(metric::CAP_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::admission::Permission::verify(&body, &self.pin, &self.metrics)
    }
    pub(crate) fn ticket(
        &self,
        fields: super::admission::TicketFields,
    ) -> Result<super::admission::Ticket> {
        let mut body = fields.encode(&self.pin)?;
        let sig = self.key.sign(&s10_message(2, &body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::admission::Ticket::parse(&body, &self.pin, &self.metrics)
    }
    pub(crate) fn completion(
        &self,
        fields: super::admission::CompletionFields,
    ) -> Result<super::admission::CompletionCertificate> {
        let mut body = fields.encode(&self.pin)?;
        let sig = self.key.sign(&s10_message(4, &body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::admission::CompletionCertificate::parse(&body, &self.pin, &self.metrics)
    }
    pub(crate) fn protected(
        &self,
        fields: super::admission::ProtectedFields,
    ) -> Result<super::admission::Protected> {
        let mut body = fields.encode(&self.pin)?;
        let sig = self.key.sign(&s10_message(3, &body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::admission::Protected::parse(&body, &self.pin, &self.metrics)
    }
}

// S11 has separate typed service domains; S09/S10 signing stays unchanged.
fn s11_message(kind: u8, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(b"CEC-PNDR-S11-AUTH\x01".to_vec());
    v.push(kind);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}
impl Pin {
    pub(crate) fn verify_s11(&self, kind: u8, body: &[u8], sig: &[u8], m: &Metrics) -> Result<()> {
        let sig: [u8; 64] = sig.try_into().map_err(|_| Error::Invalid)?;
        m.add(metric::VERIFY, 1);
        self.key
            .verify_strict(&s11_message(kind, body), &Signature::from_bytes(&sig))
            .map_err(|_| Error::Denied)
    }
}
impl ServiceSigner {
    pub(crate) fn catalog_capability(
        &self,
        fields: super::catalog::DiscoverFields,
    ) -> Result<super::catalog::Discover> {
        let mut body = fields.encode(&self.pin)?;
        let sig = self.key.sign(&s11_message(1, &body));
        self.metrics.add(metric::CAP_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::catalog::Discover::parse(&body, &self.pin, &self.metrics)
    }
    pub(crate) fn catalog_head(
        &self,
        fields: super::catalog::HeadFields,
    ) -> Result<super::catalog::Head> {
        let mut body = fields.encode()?;
        let sig = self.key.sign(&s11_message(2, &body));
        self.metrics.add(metric::CAT_HEAD_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::catalog::Head::verify(&body, &fields.enrollment, &fields.challenge, &self.metrics)
    }
    pub(crate) fn catalog_page(
        &self,
        fields: super::catalog::PageFields,
    ) -> Result<super::catalog::Page> {
        let mut body = fields.encode()?;
        let sig = self.key.sign(&s11_message(3, &body));
        self.metrics.add(metric::CAT_PAGE_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::catalog::Page::parse(&body, &self.pin, &self.metrics)
    }
}

// S12e offers typed methods only. No generic journal-domain signing entry point.
fn s12e_message(kind: u8, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(b"CEC-PNDR-S12E-AUTH\x01".to_vec());
    v.push(kind);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}
impl Pin {
    pub(crate) fn verify_journal_capability(
        &self,
        body: &[u8],
        sig: &[u8],
        m: &Metrics,
    ) -> Result<()> {
        let sig: [u8; 64] = sig.try_into().map_err(|_| Error::Invalid)?;
        m.add(metric::VERIFY, 1);
        self.key
            .verify_strict(&s12e_message(1, body), &Signature::from_bytes(&sig))
            .map_err(|_| Error::Denied)
    }
    pub(crate) fn verify_journal_receipt(
        &self,
        body: &[u8],
        sig: &[u8],
        m: &Metrics,
    ) -> Result<()> {
        let sig: [u8; 64] = sig.try_into().map_err(|_| Error::Invalid)?;
        m.add(metric::VERIFY, 1);
        self.key
            .verify_strict(&s12e_message(2, body), &Signature::from_bytes(&sig))
            .map_err(|_| Error::Denied)
    }
    pub(crate) fn verify_journal_observation(
        &self,
        body: &[u8],
        sig: &[u8],
        m: &Metrics,
    ) -> Result<()> {
        let sig: [u8; 64] = sig.try_into().map_err(|_| Error::Invalid)?;
        m.add(metric::VERIFY, 1);
        self.key
            .verify_strict(&s12e_message(3, body), &Signature::from_bytes(&sig))
            .map_err(|_| Error::Denied)
    }
}
impl ServiceSigner {
    pub(crate) fn journal_capability(
        &self,
        fields: super::journal::CapabilityFields,
    ) -> Result<super::journal::Capability12> {
        let mut body = fields.encode(&self.pin)?;
        let sig = self.key.sign(&s12e_message(1, &body));
        self.metrics.add(metric::CAP_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::journal::Capability12::parse(&body, &self.pin, &self.metrics)
    }
    pub(crate) fn journal_receipt(
        &self,
        fields: super::journal::RecordFields,
    ) -> Result<super::journal::SignedReceipt> {
        let mut body = fields.encode()?;
        let sig = self.key.sign(&s12e_message(2, &body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::journal::SignedReceipt::parse(&body, &self.pin, &self.metrics)
    }
    pub(crate) fn journal_observation(
        &self,
        fields: super::journal::ObservationFields,
    ) -> Result<super::journal::Observation> {
        let mut body = fields.encode(&self.metrics)?;
        let sig = self.key.sign(&s12e_message(3, &body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::journal::Observation::parse(&body, &fields.enrollment, &self.metrics)
    }
}

impl ServiceSigner {
    pub(crate) fn catalog_authority_record(
        &self,
        index: u64,
        previous: Id,
        authorization: &[u8],
    ) -> Result<Vec<u8>> {
        let mut body = super::catalog_authority::wire::Record::body(index, previous, authorization)
            .map_err(|_| Error::Invalid)?;
        body.extend(
            self.key
                .sign(&super::catalog_authority::wire::signing_message(&body))
                .to_bytes(),
        );
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        Ok(body)
    }
    pub(crate) fn catalog_authority_observation(
        &self,
        e: &super::catalog_authority::wire::Enrollment,
        domain: usize,
        challenge: Id,
        index: u64,
        head: Id,
    ) -> Result<Vec<u8>> {
        let mut body =
            super::catalog_authority::wire::observation_body(e, domain, challenge, index, head)
                .map_err(|_| Error::Invalid)?;
        body.extend(
            self.key
                .sign(&super::catalog_authority::wire::signing_message(&body))
                .to_bytes(),
        );
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        Ok(body)
    }
    /// Typed v2 publication records only; no caller-supplied signing domain.
    pub(crate) fn publication_record(
        &self,
        fields: super::publication::wire::RecordFields,
        pair: &super::publication::wire::Pair,
    ) -> Result<super::publication::wire::Record> {
        let mut body = fields.body().map_err(|_| Error::Invalid)?;
        let sig = self
            .key
            .sign(&super::publication::wire::signature_message(&body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        super::publication::wire::Record::parse(&body, pair).map_err(|_| Error::IntegrityFailure)
    }
    pub(crate) fn publication_snapshot(
        &self,
        fields: super::publication::wire::SnapshotFields,
    ) -> Result<Vec<u8>> {
        let mut body = fields.body().map_err(|_| Error::Invalid)?;
        let sig = self
            .key
            .sign(&super::publication::wire::signature_message(&body));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend_from_slice(&sig.to_bytes());
        Ok(body)
    }

    pub(crate) fn migration_record(
        &self,
        fields: super::migration::wire::RecordFields,
        enrollment: &super::migration::wire::Enrollment,
    ) -> Result<super::migration::wire::Record> {
        let mut body = fields
            .body_for_capacity(enrollment.capacity)
            .map_err(|_| Error::Invalid)?;
        let signature = self
            .key
            .sign(&super::migration::wire::signature_message(&body));
        body.extend(signature.to_bytes());
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        super::migration::wire::Record::parse(&body, enrollment)
            .map_err(|_| Error::IntegrityFailure)
    }

    pub(crate) fn migration_capability(&self, body: &[u8]) -> Result<Vec<u8>> {
        super::migration::validate_capability_body(body, &self.pin)?;
        let signature = self.key.sign(&super::migration::capability_message(body));
        let mut raw = body.to_vec();
        raw.extend(signature.to_bytes());
        self.metrics.add(metric::CAP_SIGN, 1);
        Ok(raw)
    }
}

impl ServiceSigner {
    pub(crate) fn escape_record(
        &self,
        intent: &super::store::publication::send_wire::EscapeIntent,
        now: u64,
    ) -> Result<Vec<u8>> {
        let mut body =
            super::store::publication::send_wire::record_body(intent, *self.pin.service(), now)
                .map_err(|_| Error::Invalid)?;
        let sig = self
            .key
            .sign(&super::store::publication::send_wire::signature_message(
                &body,
            ));
        self.metrics.add(metric::RECEIPT_SIGN, 1);
        body.extend(sig.to_bytes());
        Ok(body)
    }
}

#[cfg(test)]
mod historical_signature_tests {
    use super::super::admission::{self, Protected, ProtectedFields, Ticket, TicketFields};
    use super::*;

    fn receipt(signer: &ServiceSigner) -> Receipt {
        signer
            .receipt(ReceiptFields {
                namespace: [5; 32],
                put_grant: [6; 32],
                put_request: [7; 32],
                object: [8; 32],
                length: 1,
                digest: [9; 32],
                sequence: 1,
                generation: 1,
            })
            .unwrap()
    }

    #[test]
    fn historical_signature_memo_requires_exact_bytes_domain_kind_and_fixed_key() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        let pin = signer.pin.for_store_audit();
        let record = receipt(&signer);
        let check = |raw: &[u8], pin: &Pin| Receipt::verify(raw, pin, &[5; 32], &[8; 32], &metrics);
        let before = metrics.snapshot()[metric::VERIFY];
        check(record.bytes(), &pin).unwrap();
        check(record.bytes(), &pin).unwrap();
        assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 1);

        for offset in [138, RECEIPT_LEN - 1] {
            let mut changed = record.bytes().to_vec();
            changed[offset] ^= 1;
            let before = metrics.snapshot()[metric::VERIFY];
            for _ in 0..2 {
                assert!(matches!(check(&changed, &pin), Err(Error::Denied)));
            }
            // Neither body/signature mutation nor a previous refusal is a hit.
            assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 2);
        }
        let body = &record.bytes()[..RECEIPT_BODY];
        let sig = &record.bytes()[RECEIPT_BODY..];
        assert!(matches!(
            pin.verify_s10(2, body, sig, &metrics),
            Err(Error::Denied)
        ));
        assert!(matches!(
            pin.verify(1, body, sig, &metrics),
            Err(Error::Denied)
        ));
        let foreign = ServiceSigner::from_seed(&[10; 32], [4; 32], metrics.clone()).unwrap();
        assert!(matches!(
            foreign.pin.for_store_audit().verify(2, body, sig, &metrics),
            Err(Error::Denied)
        ));
        assert!(matches!(
            check(record.bytes(), &foreign.pin),
            Err(Error::Denied)
        ));
        let other_network = Pin::new([11; 32], *pin.public_key(), &metrics).unwrap();
        assert!(matches!(
            check(record.bytes(), &other_network),
            Err(Error::Denied)
        ));
        assert!(Receipt::verify(record.bytes(), &pin, &[12; 32], &[8; 32], &metrics).is_err());
        assert!(Receipt::verify(record.bytes(), &pin, &[5; 32], &[12; 32], &metrics).is_err());
        assert_eq!(
            pin.historical_signatures
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .entries
                .len(),
            1
        );

        for public in [pin.clone(), signer.pin.clone()] {
            assert!(public.historical_signatures.is_none());
            let before = metrics.snapshot()[metric::VERIFY];
            check(record.bytes(), &public).unwrap();
            check(record.bytes(), &public).unwrap();
            assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 2);
        }

        // A genuine signature over an invalid shape still never yields a
        // Receipt, including on its second (pure-signature memo hit) parse.
        let mut invalid = body.to_vec();
        invalid[202..206].fill(0);
        invalid.extend_from_slice(&signer.key.sign(&signed_message(2, &invalid)).to_bytes());
        let before = metrics.snapshot()[metric::VERIFY];
        for _ in 0..2 {
            assert!(matches!(check(&invalid, &pin), Err(Error::Invalid)));
        }
        assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 1);
    }

    #[test]
    fn historical_signature_memo_keeps_s10_expectations_and_currentness_fresh() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        let pin = signer.pin.for_store_audit();
        let fields = TicketFields {
            namespace: [5; 32],
            account: [6; 32],
            policy: [7; 32],
            stage: [8; 32],
            request: [9; 32],
            object: [10; 32],
            digest: [11; 32],
            generation: 1,
            length: 1,
            admitted_at: 100,
            expires: 140,
        };
        let ticket = signer.ticket(fields.clone()).unwrap();
        let members = vec![admission::Association::from_receipt(&receipt(&signer))];
        let units = admission::set_units(&members).unwrap();
        let protection = signer
            .protected(ProtectedFields {
                namespace: [5; 32],
                account: [6; 32],
                policy: [7; 32],
                original_grant: [8; 32],
                original_request: [9; 32],
                operation_grant: [8; 32],
                operation_request: [9; 32],
                previous: [0; 32],
                generation: 1,
                admitted_at: 100,
                recorded_at: 100,
                until: 200,
                charge: admission::cost(units, 100, 200).unwrap(),
                units,
                step: 0,
                members,
            })
            .unwrap();
        let before = metrics.snapshot()[metric::VERIFY];
        for _ in 0..2 {
            Ticket::verify(ticket.bytes(), &pin, &fields, &metrics).unwrap();
            Protected::verify(protection.bytes(), &pin, protection.fields(), &metrics).unwrap();
        }
        assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 2);
        let mut wrong = fields.clone();
        wrong.policy[0] ^= 1;
        assert!(matches!(
            Ticket::verify(ticket.bytes(), &pin, &wrong, &metrics),
            Err(Error::Denied)
        ));
        assert!(matches!(
            Ticket::verify_request_timing(ticket.bytes(), &pin, &fields, 140, &metrics),
            Err(Error::Denied)
        ));
        let mut wrong = protection.fields().clone();
        wrong.operation_request[0] ^= 1;
        assert!(matches!(
            Protected::verify(protection.bytes(), &pin, &wrong, &metrics),
            Err(Error::Denied)
        ));
        let parsed = Protected::parse(protection.bytes(), &pin, &metrics).unwrap();
        assert!(parsed.current_at(199).is_ok());
        assert!(matches!(parsed.current_at(200), Err(Error::Denied)));
        assert!(matches!(
            pin.verify_s10(
                3,
                &ticket.bytes()[..admission::TICKET_BODY],
                &ticket.bytes()[admission::TICKET_BODY..],
                &metrics
            ),
            Err(Error::Denied)
        ));
        let end = protection.bytes().len() - 64;
        assert!(matches!(
            pin.verify_s10(
                2,
                &protection.bytes()[..end],
                &protection.bytes()[end..],
                &metrics
            ),
            Err(Error::Denied)
        ));
        for raw in [ticket.bytes(), protection.bytes()] {
            let mut changed = raw.to_vec();
            *changed.last_mut().unwrap() ^= 1;
            let before = metrics.snapshot()[metric::VERIFY];
            for _ in 0..2 {
                if raw.len() == admission::TICKET_LEN {
                    assert!(Ticket::parse(&changed, &pin, &metrics).is_err());
                } else {
                    assert!(Protected::parse(&changed, &pin, &metrics).is_err());
                }
            }
            assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 2);
        }

        // Even a Store-private Pin cannot memoize a capability or an S11
        // challenge-domain signature. Use genuine domain-specific signatures.
        let body = b"uncached domain check";
        for (domain, kind) in [(9, 1), (10, 1), (11, 2)] {
            let message = match domain {
                9 => signed_message(kind, body),
                10 => s10_message(kind, body),
                _ => s11_message(kind, body),
            };
            let sig = signer.key.sign(&message).to_bytes();
            let before = metrics.snapshot()[metric::VERIFY];
            for _ in 0..2 {
                match domain {
                    9 => pin.verify(kind, body, &sig, &metrics),
                    10 => pin.verify_s10(kind, body, &sig, &metrics),
                    _ => pin.verify_s11(kind, body, &sig, &metrics),
                }
                .unwrap();
            }
            assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 2);
        }
    }

    #[test]
    fn historical_signature_memo_bounds_and_poison_only_disable_reuse() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        let record = receipt(&signer);
        let check_twice = |pin: &Pin| {
            let before = metrics.snapshot()[metric::VERIFY];
            for _ in 0..2 {
                Receipt::verify(record.bytes(), pin, &[5; 32], &[8; 32], &metrics).unwrap();
            }
            assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 2);
        };
        let pin = signer.pin.for_store_audit();
        {
            let mut memo = pin.historical_signatures.as_ref().unwrap().lock().unwrap();
            // Unreachable keys exercise storage limits without thousands of
            // crypto operations. All fallback checks below use real signatures.
            for n in 0..HISTORICAL_SIGNATURE_ENTRIES {
                memo.remember(n.to_be_bytes().to_vec());
            }
            assert_eq!(memo.entries.len(), HISTORICAL_SIGNATURE_ENTRIES);
            let bytes = memo.bytes;
            memo.remember(vec![255; 64]);
            assert_eq!(memo.entries.len(), HISTORICAL_SIGNATURE_ENTRIES);
            assert_eq!(memo.bytes, bytes);
        }
        check_twice(&pin);

        let pin = signer.pin.for_store_audit();
        {
            let mut memo = pin.historical_signatures.as_ref().unwrap().lock().unwrap();
            memo.remember(vec![0; HISTORICAL_SIGNATURE_BYTES + 1]);
            assert!(memo.entries.is_empty());
            assert_eq!(memo.bytes, 0);
            memo.remember(vec![0; HISTORICAL_SIGNATURE_BYTES]);
            memo.remember(vec![1]);
            assert_eq!(memo.entries.len(), 1);
            assert_eq!(memo.bytes, HISTORICAL_SIGNATURE_BYTES);
        }
        check_twice(&pin);

        let pin = signer.pin.for_store_audit();
        Receipt::verify(record.bytes(), &pin, &[5; 32], &[8; 32], &metrics).unwrap();
        assert!(
            std::panic::catch_unwind(|| {
                let _guard = pin.historical_signatures.as_ref().unwrap().lock().unwrap();
                panic!("poison the disposable signature memo");
            })
            .is_err()
        );
        check_twice(&pin);
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    fn grant(capacity: Capacity) -> Grant {
        Grant {
            capacity,
            namespace: [1; 32],
            id: [2; 32],
            right: 1,
            max_object: 65536,
            max_bytes: 8 * 1048576,
            max_objects: 128,
            generation: 1,
        }
    }

    #[test]
    fn i5_signed_capability_cannot_be_used_as_s28_or_mixed_in_a_batch() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        let mut selected = grant(Capacity::DposI5LocalV1);
        selected.right = 2;
        let cap = signer.capability(selected.clone()).unwrap();
        assert_eq!(&cap.bytes()[..9], b"PNDRS09C\x04");
        assert!(
            Capability::parse_for_capacity(
                cap.bytes(),
                &signer.pin,
                &metrics,
                Capacity::DposI5LocalV1
            )
            .is_ok()
        );
        assert!(
            Capability::parse_for_capacity(
                cap.bytes(),
                &signer.pin,
                &metrics,
                Capacity::S28LocalV1
            )
            .is_err()
        );
        let first = request(2, &cap, [1; 32], [2; 32], &[]).unwrap();
        let wire = get_batch_request(&[first.clone()]).unwrap();
        let header: [u8; GET_BATCH_FIXED] = wire[4..4 + GET_BATCH_FIXED].try_into().unwrap();
        assert_eq!(
            parse_get_batch_header(wire.len() - 4, &header).unwrap(),
            (Capacity::DposI5LocalV1, 1)
        );
        let mut old = selected;
        old.capacity = Capacity::S28LocalV1;
        let old = signer.capability(old).unwrap();
        let foreign = request(2, &old, [3; 32], [4; 32], &[]).unwrap();
        assert!(get_batch_request(&[first, foreign]).is_err());
    }

    #[test]
    fn signed_s28_namespace_envelope_uses_current_shared_limits() {
        use super::super::{publication::wire::S28Local, store::Limits};
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        for right in [1, 2] {
            let mut current = grant(Capacity::S28LocalV1);
            current.right = right;
            current.max_object = S28Local::MAX_OBJECT_BYTES as u32;
            current.max_objects = S28Local::NAMESPACE_OBJECTS;
            current.max_bytes = S28Local::NAMESPACE_BYTES;
            let cap = signer.capability(current.clone()).unwrap();
            assert!(
                Capability::parse_for_capacity(
                    cap.bytes(),
                    &signer.pin,
                    &metrics,
                    Capacity::S28LocalV1
                )
                .unwrap()
                .grant()
                    == &current
            );
            assert!(
                Capability::parse_for_capacity(
                    cap.bytes(),
                    &signer.pin,
                    &metrics,
                    Capacity::DposI5LocalV1
                )
                .is_err()
            );
            let mut excess = current.clone();
            excess.max_objects += 1;
            assert!(signer.capability(excess).is_err());
            current.max_bytes += 1;
            assert!(signer.capability(current).is_err());
        }
        let limits = Limits {
            objects: S28Local::NAMESPACE_OBJECTS,
            bytes: S28Local::NAMESPACE_BYTES,
        };
        assert!(limits.validate_for_capacity(Capacity::S28LocalV1).is_ok());
        assert!(
            limits
                .validate_for_capacity(Capacity::DposI5LocalV1)
                .is_ok()
        );
        assert!(
            Limits {
                objects: limits.objects + 1,
                ..limits
            }
            .validate_for_capacity(Capacity::S28LocalV1)
            .is_err()
        );
        assert!(
            Limits {
                bytes: limits.bytes + 1,
                ..limits
            }
            .validate_for_capacity(Capacity::S28LocalV1)
            .is_err()
        );
    }

    #[test]
    fn retired_get_status_round_trips_and_unknown_status_refuses() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        let query = [5; 32];
        let mut raw = response(2, &query, Err(Error::Stale));
        assert!(matches!(
            verify_response(&raw, 2, &query, &[6; 32], &[7; 32], &signer.pin, &metrics),
            Err(Error::Stale)
        ));
        raw[14] = 10;
        assert!(matches!(
            verify_response(&raw, 2, &query, &[6; 32], &[7; 32], &signer.pin, &metrics),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn predecessor_signed_capabilities_refuse_without_conversion() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[3; 32], [4; 32], metrics.clone()).unwrap();
        let cap = signer.capability(grant(Capacity::S28LocalV1)).unwrap();
        for version in [1, 2] {
            let mut predecessor = cap.bytes().to_vec();
            predecessor[8] = version;
            let signature = signer
                .key
                .sign(&signed_message(1, &predecessor[..CAP_BODY]));
            predecessor[CAP_BODY..].copy_from_slice(&signature.to_bytes());
            assert!(Capability::parse(&predecessor, &signer.pin, &metrics).is_err());
        }
    }
}

/// Explicit current-local S28 optimization. Every inner request/response keeps
/// its original S09 authentication and query/object binding. No legacy opcode
/// or capacity identity is reinterpreted.
pub const GET_BATCH_MAX_COUNT: usize = 64;
pub const GET_BATCH_FIXED: usize = 9 + 32 + 2;
const GET_BATCH_RESPONSE_FIXED: usize = 4 + 9 + 1 + 2;
// Current-local aggregate limit; each original scalar object/frame retains its
// own unchanged bound. Provider and coordinator selection must be coordinated.
pub const GET_BATCH_MAX_PAYLOAD: usize = 8 * MAX_OBJECT;
pub const GET_BATCH_MAX_RESPONSE: usize = GET_BATCH_RESPONSE_FIXED
    + GET_BATCH_MAX_COUNT * (4 + 4 + RESPONSE_FIXED + RECEIPT_LEN)
    + GET_BATCH_MAX_PAYLOAD;

pub fn get_batch_response_length(lengths: &[u32]) -> Result<usize> {
    if lengths.is_empty() || lengths.len() > GET_BATCH_MAX_COUNT {
        return Err(Error::Invalid);
    }
    let mut total = GET_BATCH_RESPONSE_FIXED;
    let mut payload = 0usize;
    for &length in lengths {
        if length == 0 || length as usize > MAX_OBJECT {
            return Err(Error::Invalid);
        }
        payload = payload.checked_add(length as usize).ok_or(Error::Invalid)?;
        if payload > GET_BATCH_MAX_PAYLOAD {
            return Err(Error::Invalid);
        }
        total = total
            .checked_add(4 + 4 + RESPONSE_FIXED + RECEIPT_LEN)
            .and_then(|n| n.checked_add(length as usize))
            .ok_or(Error::Invalid)?;
        if total > GET_BATCH_MAX_RESPONSE {
            return Err(Error::Invalid);
        }
    }
    Ok(total)
}
pub fn get_batch_request(requests: &[Zeroizing<Vec<u8>>]) -> Result<Zeroizing<Vec<u8>>> {
    if requests.is_empty() || requests.len() > GET_BATCH_MAX_COUNT {
        return Err(Error::Invalid);
    }
    let capability_tag = requests[0].get(14..23).ok_or(Error::Invalid)?;
    let capacity = match capability_tag {
        b"PNDRS09C\x03" => Capacity::S28LocalV1,
        b"PNDRS09C\x04" => Capacity::DposI5LocalV1,
        _ => return Err(Error::Invalid),
    };
    let length = GET_BATCH_FIXED
        .checked_add(
            requests
                .len()
                .checked_mul(REQUEST_FIXED)
                .ok_or(Error::Invalid)?,
        )
        .ok_or(Error::Invalid)?;
    if length > capacity.max_body() {
        return Err(Error::Invalid);
    }
    let mut objects = std::collections::BTreeSet::new();
    for request in requests {
        if request.len() != REQUEST_FIXED + 4
            || u32::from_be_bytes(request[..4].try_into().map_err(|_| Error::Invalid)?) as usize
                != REQUEST_FIXED
            || &request[4..13] != b"PNDRS09Q\x01"
            || request[13] != 2
            || &request[14..23] != capability_tag
            || request[304..308] != [0; 4]
            || !objects.insert(request[272..304].to_vec())
        {
            return Err(Error::Invalid);
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(length + 4));
    out.extend((length as u32).to_be_bytes());
    out.extend(b"PNDRS28Q\x01");
    out.extend(capacity.identity());
    out.extend((requests.len() as u16).to_be_bytes());
    for request in requests {
        out.extend_from_slice(&request[4..]);
    }
    Ok(out)
}
pub(crate) fn parse_get_batch_header(
    declared: usize,
    raw: &[u8; GET_BATCH_FIXED],
) -> Result<(Capacity, usize)> {
    let capacity = [Capacity::S28LocalV1, Capacity::DposI5LocalV1]
        .into_iter()
        .find(|capacity| raw[9..41] == capacity.identity())
        .ok_or(Error::Invalid)?;
    let count = u16::from_be_bytes(raw[41..43].try_into().map_err(|_| Error::Invalid)?) as usize;
    if &raw[..9] != b"PNDRS28Q\x01"
        || !(1..=GET_BATCH_MAX_COUNT).contains(&count)
        || declared > capacity.max_body()
        || GET_BATCH_FIXED.checked_add(count.checked_mul(REQUEST_FIXED).ok_or(Error::Invalid)?)
            != Some(declared)
    {
        return Err(Error::Invalid);
    }
    Ok((capacity, count))
}
pub(crate) fn get_batch_response(
    requests: &[Header],
    values: Result<Vec<(Receipt, Vec<u8>)>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let length = match &values {
        Err(_) => GET_BATCH_RESPONSE_FIXED,
        Ok(values) => {
            if values.len() != requests.len() {
                return Err(Error::IntegrityFailure);
            }
            let lengths = values
                .iter()
                .map(|(_, bytes)| u32::try_from(bytes.len()).map_err(|_| Error::Invalid))
                .collect::<Result<Vec<_>>>()?;
            get_batch_response_length(&lengths)?
        }
    };
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    out.extend([0; 4]);
    out.extend(b"PNDRS28R\x01");
    match values {
        Err(error) => {
            out.push(error as u8);
            out.extend(0u16.to_be_bytes());
        }
        Ok(values) => {
            out.push(0);
            out.extend((values.len() as u16).to_be_bytes());
            for (request, value) in requests.iter().zip(values) {
                let inner_length = 4 + RESPONSE_FIXED + RECEIPT_LEN + value.1.len();
                out.extend((inner_length as u32).to_be_bytes());
                append_response(&mut out, 2, &request.request, Ok(value));
            }
        }
    }
    if out.len() != length || out.len() > GET_BATCH_MAX_RESPONSE {
        return Err(Error::Invalid);
    }
    let length = u32::try_from(out.len() - 4).map_err(|_| Error::Invalid)?;
    out[..4].copy_from_slice(&length.to_be_bytes());
    Ok(out)
}
pub fn verify_get_batch(
    raw: &[u8],
    queries: &[Id],
    namespace: &Id,
    objects: &[Id],
    pin: &Pin,
    metrics: &Metrics,
) -> Result<Vec<(Receipt, Vec<u8>)>> {
    if queries.is_empty()
        || queries.len() > GET_BATCH_MAX_COUNT
        || queries.len() != objects.len()
        || objects
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != objects.len()
        || raw.len() < GET_BATCH_RESPONSE_FIXED
        || raw.len() > GET_BATCH_MAX_RESPONSE
        || u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Invalid)?) as usize
            != raw.len() - 4
        || &raw[4..13] != b"PNDRS28R\x01"
    {
        return Err(Error::Invalid);
    }
    let count = u16::from_be_bytes(raw[14..16].try_into().map_err(|_| Error::Invalid)?) as usize;
    if raw[13] != 0 {
        if count != 0 || raw.len() != GET_BATCH_RESPONSE_FIXED {
            return Err(Error::Invalid);
        }
        return Err(Error::from_byte(raw[13]).ok_or(Error::Invalid)?);
    }
    if count != queries.len() {
        return Err(Error::Invalid);
    }
    let mut out = Vec::with_capacity(count);
    let mut at = GET_BATCH_RESPONSE_FIXED;
    let mut payload = 0usize;
    for (query, object) in queries.iter().zip(objects) {
        let end = at.checked_add(4).ok_or(Error::Invalid)?;
        let n = u32::from_be_bytes(
            raw.get(at..end)
                .ok_or(Error::Invalid)?
                .try_into()
                .map_err(|_| Error::Invalid)?,
        ) as usize;
        at = end;
        let end = at.checked_add(n).ok_or(Error::Invalid)?;
        let inner = raw.get(at..end).ok_or(Error::Invalid)?;
        let value = verify_get(inner, query, namespace, object, pin, metrics)?;
        payload = payload.checked_add(value.1.len()).ok_or(Error::Invalid)?;
        if payload > GET_BATCH_MAX_PAYLOAD {
            return Err(Error::Invalid);
        }
        out.push(value);
        at = end;
    }
    if at != raw.len() {
        return Err(Error::Invalid);
    }
    Ok(out)
}

// A finite current-local inventory, not a reusable session or authority token.
// Object frames are provisional until the final complete-audit frame. Each
// frame keeps the existing object/catalog/publication size limit.
pub(crate) const INVENTORY_REQUEST: usize =
    GET_BATCH_FIXED + 32 + super::catalog::HEADER + REQUEST_FIXED + super::publication::HEADER;
pub(crate) const INVENTORY_FRAME_FIXED: usize = 4 + 9 + 32 + 1;
pub(crate) const INVENTORY_OBJECT: u8 = 1;
pub(crate) const INVENTORY_HEAD: u8 = 2;
pub(crate) const INVENTORY_PAGE: u8 = 3;
pub(crate) const INVENTORY_TRANSACTION: u8 = 4;
pub(crate) const INVENTORY_COMPLETE: u8 = 5;
pub(crate) const INVENTORY_FRAME_MAX: usize = INVENTORY_FRAME_FIXED + 32 + RECEIPT_LEN + MAX_OBJECT;

pub fn startup_inventory_request(
    enrollment: &super::catalog::Enrollment,
    publication: &super::journal::Capability12,
    pair: &super::publication::wire::Pair,
    query: Id,
) -> Result<Zeroizing<Vec<u8>>> {
    if query == [0; 32] || enrollment.read().grant().capacity != pair.capacity {
        return Err(Error::Invalid);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(4 + INVENTORY_REQUEST));
    out.extend((INVENTORY_REQUEST as u32).to_be_bytes());
    out.extend(b"PNDRS28Q\x03");
    out.extend(pair.capacity.identity());
    out.extend(3u16.to_be_bytes());
    out.extend(pair.identity().map_err(|_| Error::Invalid)?);
    out.extend(&super::catalog::request(1, enrollment.discover(), query, &[])?[4..]);
    out.extend(&request(2, enrollment.read(), query, [0; 32], &[])?[4..]);
    out.extend(
        &super::publication::request_for_capacity(
            super::publication::CURRENT,
            publication,
            query,
            &[],
            pair.capacity,
        )?[4..],
    );
    Ok(out)
}
pub(crate) fn inventory_page_query(query: &Id, offset: u64, metrics: &Metrics) -> Id {
    let mut bytes = b"PNDRS28-INVENTORY-PAGE\x01".to_vec();
    bytes.extend(query);
    bytes.extend(offset.to_be_bytes());
    hash(&bytes, metrics)
}
pub(crate) fn inventory_frame(query: &Id, kind: u8, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bound = match kind {
        INVENTORY_OBJECT => 32 + RECEIPT_LEN + MAX_OBJECT,
        INVENTORY_HEAD => super::catalog::HEAD_LEN,
        INVENTORY_PAGE => super::catalog::MAX_RESPONSE11,
        INVENTORY_TRANSACTION => super::publication::wire::S28Local::MAX_BODY_BYTES,
        INVENTORY_COMPLETE => 16,
        _ => return Err(Error::Invalid),
    };
    if bytes.len() > bound {
        return Err(Error::Invalid);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(INVENTORY_FRAME_FIXED + bytes.len()));
    out.extend(((INVENTORY_FRAME_FIXED - 4 + bytes.len()) as u32).to_be_bytes());
    out.extend(b"PNDRS28R\x03");
    out.extend(query);
    out.push(kind);
    out.extend(bytes);
    Ok(out)
}
pub struct StartupInventory {
    pub catalog: super::catalog::VerifiedCatalogPrefix,
    pub fetched: Vec<Vec<u8>>,
    pub transactions: std::collections::BTreeMap<Id, super::publication::Transaction>,
    pub payload_bytes: u64,
}
/// No result escapes until complete physical/accounting/authority validation.
/// The callback must return one bounded frame or an error (including EOF).
pub(crate) fn read_startup_inventory(
    mut next: impl FnMut() -> Result<Zeroizing<Vec<u8>>>,
    enrollment: &super::catalog::Enrollment,
    pair: &super::publication::wire::Pair,
    query: Id,
    metrics: &Metrics,
) -> Result<StartupInventory> {
    use super::{catalog as c, publication as v};
    let mut objects = std::collections::BTreeMap::new();
    let mut transactions = std::collections::BTreeMap::new();
    let mut payload_bytes = 0u64;
    let mut verifier: Option<c::Verifier> = None;
    let mut offset = 0;
    let mut head_count = 0;
    let mut phase = 0;
    loop {
        let raw = next()?;
        if raw.len() < INVENTORY_FRAME_FIXED
            || raw.len() > INVENTORY_FRAME_MAX
            || u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize != raw.len() - 4
            || &raw[4..13] != b"PNDRS28R\x03"
            || raw[13..45] != query
        {
            return Err(Error::Invalid);
        }
        let body = &raw[INVENTORY_FRAME_FIXED..];
        match raw[45] {
            INVENTORY_OBJECT if phase == 0 => {
                if body.len() < 32 + RECEIPT_LEN
                    || body.len() > 32 + RECEIPT_LEN + MAX_OBJECT
                    || objects.len() >= v::wire::S28Local::NAMESPACE_OBJECTS as usize
                {
                    return Err(Error::Invalid);
                }
                let object: Id = body[..32].try_into().unwrap();
                let receipt = Receipt::verify(
                    &body[32..32 + RECEIPT_LEN],
                    enrollment.pin(),
                    enrollment.namespace(),
                    &object,
                    metrics,
                )?;
                let bytes = &body[32 + RECEIPT_LEN..];
                receipt.verify_bytes(bytes, metrics)?;
                payload_bytes = payload_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or(Error::Invalid)?;
                if payload_bytes > v::wire::S28Local::NAMESPACE_BYTES
                    || objects.insert(object, (receipt, bytes.to_vec())).is_some()
                {
                    return Err(Error::Invalid);
                }
            }
            INVENTORY_HEAD if phase == 0 => {
                let head = c::Head::verify(body, enrollment, &query, metrics)?;
                head_count = head.count();
                verifier = Some(
                    c::Verifier::begin(enrollment.clone(), body, query, None, metrics)
                        .map_err(|_| Error::Denied)?,
                );
                phase = 1;
            }
            INVENTORY_PAGE if phase == 1 && offset < head_count => {
                if body.len() > c::MAX_RESPONSE11 {
                    return Err(Error::Invalid);
                }
                let limit = enrollment.discover().max_page();
                verifier
                    .as_mut()
                    .ok_or(Error::Invalid)?
                    .accept(
                        body,
                        inventory_page_query(&query, offset, metrics),
                        limit,
                        metrics,
                    )
                    .map_err(|_| Error::Denied)?;
                offset = (offset + u64::from(limit)).min(head_count);
            }
            INVENTORY_TRANSACTION if phase >= 1 && offset == head_count => {
                if body.len() > pair.capacity.max_body()
                    || transactions.len() >= pair.capacity.max_transactions()
                {
                    return Err(Error::Invalid);
                }
                phase = 2;
                let transaction = v::Transaction::parse(body, pair)?;
                let id = transaction
                    .statement
                    .identity()
                    .map_err(|_| Error::Invalid)?;
                if transactions.insert(id, transaction).is_some() {
                    return Err(Error::Invalid);
                }
            }
            INVENTORY_COMPLETE if phase >= 1 && offset == head_count => {
                if body.len() != 16
                    || u32::from_be_bytes(body[..4].try_into().unwrap()) as usize != objects.len()
                    || u64::from_be_bytes(body[4..12].try_into().unwrap()) != payload_bytes
                    || u32::from_be_bytes(body[12..].try_into().unwrap()) as usize
                        != transactions.len()
                {
                    return Err(Error::Invalid);
                }
                let catalog = verifier
                    .ok_or(Error::Invalid)?
                    .finish()
                    .map_err(|_| Error::Denied)?;
                if catalog.objects().len() != objects.len() {
                    return Err(Error::IntegrityFailure);
                }
                let mut fetched = Vec::with_capacity(objects.len());
                for expected in catalog.objects() {
                    let (actual, bytes) = objects
                        .remove(&expected.fields().object)
                        .ok_or(Error::IntegrityFailure)?;
                    if actual.bytes() != expected.bytes() {
                        return Err(Error::IntegrityFailure);
                    }
                    fetched.push(bytes);
                }
                return Ok(StartupInventory {
                    catalog,
                    fetched,
                    transactions,
                    payload_bytes,
                });
            }
            _ => return Err(Error::Invalid),
        }
    }
}
