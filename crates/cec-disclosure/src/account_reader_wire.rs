//! Bounded seed-free request and signed-evidence codec for the independent reader.
//! No transport, cryptography verdict, owner paths, or financial authority.
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
pub const MAX_WIRE: usize = 4 * 1024 * 1024;
pub const ND1_BYTES: usize = 2048;
pub type Id = [u8; 32];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floor {
    pub count: u64,
    pub tail: Id,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub role: u8,
    pub domain: u8,
    pub service: Id,
    pub public_key: Id,
    pub path: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub milliseconds: u32,
    pub max_events: u32,
    pub max_objects: u32,
    pub max_bytes: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            milliseconds: 90_000,
            max_events: 512,
            max_objects: 128,
            max_bytes: MAX_WIRE as u32,
        }
    }
}
/// scopes contains the exact account_view_wire::encode_scopes projection.
pub struct Request {
    pub identity: Id,
    pub scopes: Zeroizing<Vec<u8>>,
    pub endpoints: Vec<Endpoint>,
    pub floors: Vec<Option<Floor>>,
    pub limits: Limits,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeEvidence {
    /// Outcome code: 0 complete, 1 unavailable, 2 refused, 3 incomplete,
    /// 4 known rollback, 5 known fork, 6 limit. Failure supplies no floor.
    pub status: u8,
    pub head: Vec<u8>,
    pub pages: Vec<Vec<u8>>,
    /// In exact verified catalog object order, only for 2048-byte objects.
    /// Empty means unavailable; nonempty contains the exact protocol GET response.
    pub gets: Vec<Vec<u8>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub request_digest: Id,
    pub scopes: Vec<ScopeEvidence>,
}
#[derive(Debug, Clone, Copy)]
pub struct Encoding;
impl std::fmt::Display for Encoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ACCOUNT_READER_ENCODING")
    }
}
impl std::error::Error for Encoding {}
type Result<T> = std::result::Result<T, Encoding>;
struct R<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Encoding)?;
        let v = self.raw.get(self.at..end).ok_or(Encoding)?;
        self.at = end;
        Ok(v)
    }
    fn a<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Encoding)
    }
    fn n(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.a()?))
    }
    fn blob(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.n()? as usize;
        if n > max {
            return Err(Encoding);
        }
        Ok(self.take(n)?.to_vec())
    }
    fn end(self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Encoding)
        }
    }
}
fn put(v: &mut Vec<u8>, b: &[u8]) {
    v.extend((b.len() as u32).to_be_bytes());
    v.extend(b);
}
fn bounded(v: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
    if v.len() > MAX_WIRE {
        Err(Encoding)
    } else {
        Ok(Zeroizing::new(v))
    }
}
pub fn encode_request(q: &Request) -> Result<Zeroizing<Vec<u8>>> {
    if q.identity == [0; 32]
        || q.scopes.len() > 32768
        || q.endpoints.len() != 4
        || q.floors.len() != 4
        || !(1..=120_000).contains(&q.limits.milliseconds)
        || !(1..=512).contains(&q.limits.max_events)
        || !(1..=128).contains(&q.limits.max_objects)
        || !(4096..=MAX_WIRE as u32).contains(&q.limits.max_bytes)
    {
        return Err(Encoding);
    }
    let mut v = b"AVREAD01".to_vec();
    v.extend(q.identity);
    put(&mut v, &q.scopes);
    for e in &q.endpoints {
        if e.path.len() > 1000
            || !e.path.starts_with('/')
            || e.path.as_bytes().contains(&0)
            || e.path[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err(Encoding);
        }
        v.extend([e.role, e.domain]);
        v.extend(e.service);
        v.extend(e.public_key);
        put(&mut v, e.path.as_bytes());
    }
    for f in &q.floors {
        v.push(f.is_some() as u8);
        if let Some(f) = f {
            v.extend(f.count.to_be_bytes());
            v.extend(f.tail);
        }
    }
    for n in [
        q.limits.milliseconds,
        q.limits.max_events,
        q.limits.max_objects,
        q.limits.max_bytes,
    ] {
        v.extend(n.to_be_bytes());
    }
    bounded(v)
}
pub fn decode_request(raw: &[u8]) -> Result<Request> {
    if raw.len() > 65536 {
        return Err(Encoding);
    }
    let mut r = R { raw, at: 0 };
    if r.take(8)? != b"AVREAD01" {
        return Err(Encoding);
    }
    let identity = r.a()?;
    let scopes = Zeroizing::new(r.blob(32768)?);
    let mut endpoints = Vec::new();
    let mut floors = Vec::new();
    for _ in 0..4 {
        endpoints.push(Endpoint {
            role: r.take(1)?[0],
            domain: r.take(1)?[0],
            service: r.a()?,
            public_key: r.a()?,
            path: String::from_utf8(r.blob(1000)?).map_err(|_| Encoding)?,
        });
    }
    for _ in 0..4 {
        floors.push(match r.take(1)?[0] {
            0 => None,
            1 => Some(Floor {
                count: u64::from_be_bytes(r.a()?),
                tail: r.a()?,
            }),
            _ => return Err(Encoding),
        });
    }
    let limits = Limits {
        milliseconds: r.n()?,
        max_events: r.n()?,
        max_objects: r.n()?,
        max_bytes: r.n()?,
    };
    r.end()?;
    let q = Request {
        identity,
        scopes,
        endpoints,
        floors,
        limits,
    };
    if encode_request(&q)?.as_slice() != raw {
        return Err(Encoding);
    }
    Ok(q)
}
pub fn request_digest(q: &Request) -> Result<Id> {
    let mut h = Sha256::new();
    h.update(b"CEC-ACCOUNT-READER-REQUEST-v1\0");
    h.update(encode_request(q)?.as_slice());
    Ok(h.finalize().into())
}
/// Fresh caller identity domain-separates every HEAD, PAGE, and GET exchange.
pub fn query(q: &Request, scope: usize, kind: u8, index: u64) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-ACCOUNT-READER-QUERY-v1\0");
    h.update(q.identity);
    h.update([scope as u8, kind]);
    h.update(index.to_be_bytes());
    h.finalize().into()
}
pub fn encode_evidence(e: &Evidence) -> Result<Zeroizing<Vec<u8>>> {
    if e.scopes.len() != 4 {
        return Err(Encoding);
    }
    let mut v = b"AVREVD01".to_vec();
    v.extend(e.request_digest);
    for s in &e.scopes {
        if s.status > 6 || s.pages.len() > 512 || s.gets.len() > 128 {
            return Err(Encoding);
        }
        v.push(s.status);
        put(&mut v, &s.head);
        v.extend((s.pages.len() as u32).to_be_bytes());
        for p in &s.pages {
            put(&mut v, p);
        }
        v.extend((s.gets.len() as u32).to_be_bytes());
        for g in &s.gets {
            put(&mut v, g);
        }
    }
    bounded(v)
}
pub fn decode_evidence(raw: &[u8]) -> Result<Evidence> {
    if raw.len() > MAX_WIRE {
        return Err(Encoding);
    }
    let mut r = R { raw, at: 0 };
    if r.take(8)? != b"AVREVD01" {
        return Err(Encoding);
    }
    let request_digest = r.a()?;
    let mut scopes = Vec::new();
    for _ in 0..4 {
        let status = r.take(1)?[0];
        let head = r.blob(16388)?;
        let n = r.n()?;
        if n > 512 {
            return Err(Encoding);
        }
        let mut pages = Vec::new();
        for _ in 0..n {
            pages.push(r.blob(16388)?);
        }
        let n = r.n()?;
        if n > 128 {
            return Err(Encoding);
        }
        let mut gets = Vec::new();
        for _ in 0..n {
            gets.push(r.blob(4096)?);
        }
        scopes.push(ScopeEvidence {
            status,
            head,
            pages,
            gets,
        });
    }
    r.end()?;
    let e = Evidence {
        request_digest,
        scopes,
    };
    if encode_evidence(&e)?.as_slice() != raw {
        return Err(Encoding);
    }
    Ok(e)
}
/// verify-mode input retains the exact original request rather than trusting a digest alone.
pub fn encode_verify(q: &Request, e: &Evidence) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = b"AVRVRF01".to_vec();
    put(&mut v, &encode_request(q)?);
    put(&mut v, &encode_evidence(e)?);
    bounded(v)
}
pub fn decode_verify(raw: &[u8]) -> Result<(Request, Evidence)> {
    if raw.len() > MAX_WIRE {
        return Err(Encoding);
    }
    let mut r = R { raw, at: 0 };
    if r.take(8)? != b"AVRVRF01" {
        return Err(Encoding);
    }
    let q = decode_request(&r.blob(65536)?)?;
    let e = decode_evidence(&r.blob(MAX_WIRE)?)?;
    r.end()?;
    Ok((q, e))
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub receipt: Vec<u8>,
    pub body: Vec<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    Complete = 0,
    Unavailable = 1,
    Refused = 2,
    Incomplete = 3,
    KnownRollback = 4,
    KnownFork = 5,
    Limit = 6,
}
impl Outcome {
    pub fn from_code(n: u8) -> Result<Self> {
        Ok(match n {
            0 => Self::Complete,
            1 => Self::Unavailable,
            2 => Self::Refused,
            3 => Self::Incomplete,
            4 => Self::KnownRollback,
            5 => Self::KnownFork,
            6 => Self::Limit,
            _ => return Err(Encoding),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeReport {
    pub outcome: Outcome,
    pub floor: Option<Floor>,
    pub objects: Vec<Object>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub request_digest: Id,
    pub evidence_digest: Id,
    pub scopes: Vec<ScopeReport>,
}
pub fn evidence_digest(e: &Evidence) -> Result<Id> {
    let mut h = Sha256::new();
    h.update(b"CEC-ACCOUNT-READER-EVIDENCE-v1\0");
    h.update(encode_evidence(e)?.as_slice());
    Ok(h.finalize().into())
}
pub fn encode_report(p: &Report) -> Result<Zeroizing<Vec<u8>>> {
    if p.scopes.len() != 4 {
        return Err(Encoding);
    }
    let mut v = b"AVRCHK01".to_vec();
    v.extend(p.request_digest);
    v.extend(p.evidence_digest);
    for s in &p.scopes {
        if s.objects.len() > 128
            || (s.floor.is_none() && !s.objects.is_empty())
            || (s.floor.is_some() != (s.outcome == Outcome::Complete))
        {
            return Err(Encoding);
        }
        v.push(s.outcome as u8);
        v.push(s.floor.is_some() as u8);
        if let Some(f) = s.floor {
            v.extend(f.count.to_be_bytes());
            v.extend(f.tail);
        }
        v.extend((s.objects.len() as u32).to_be_bytes());
        for o in &s.objects {
            if o.receipt.len() != 318 || (!o.body.is_empty() && o.body.len() != ND1_BYTES) {
                return Err(Encoding);
            }
            put(&mut v, &o.receipt);
            put(&mut v, &o.body);
        }
    }
    bounded(v)
}
pub fn decode_report(raw: &[u8]) -> Result<Report> {
    if raw.len() > MAX_WIRE {
        return Err(Encoding);
    }
    let mut r = R { raw, at: 0 };
    if r.take(8)? != b"AVRCHK01" {
        return Err(Encoding);
    }
    let request_digest = r.a()?;
    let evidence_digest = r.a()?;
    let mut scopes = Vec::new();
    for _ in 0..4 {
        let outcome = Outcome::from_code(r.take(1)?[0])?;
        let floor = match r.take(1)?[0] {
            0 => None,
            1 => Some(Floor {
                count: u64::from_be_bytes(r.a()?),
                tail: r.a()?,
            }),
            _ => return Err(Encoding),
        };
        let n = r.n()?;
        if n > 128 {
            return Err(Encoding);
        }
        let mut objects = Vec::new();
        for _ in 0..n {
            objects.push(Object {
                receipt: r.blob(318)?,
                body: r.blob(ND1_BYTES)?,
            });
        }
        scopes.push(ScopeReport {
            outcome,
            floor,
            objects,
        });
    }
    r.end()?;
    let p = Report {
        request_digest,
        evidence_digest,
        scopes,
    };
    if encode_report(&p)?.as_slice() != raw {
        return Err(Encoding);
    }
    Ok(p)
}
impl Object {
    /// Only objects borrowed from AuthenticatedRead have native authentication.
    pub fn signed_length(&self) -> u32 {
        u32::from_be_bytes(self.receipt[202..206].try_into().expect("checked receipt"))
    }
    pub fn object_id(&self) -> Id {
        self.receipt[170..202].try_into().expect("checked receipt")
    }
    pub fn object_digest(&self) -> Id {
        self.receipt[206..238].try_into().expect("checked receipt")
    }
}
