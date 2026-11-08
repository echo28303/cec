//! Bounded pure original READ projection and validation. No Store or transport.
#[path = "../../../crates/cec-disclosure/src/account_view_wire.rs"]
pub mod wire;
use crate::pndr_publication::{Capacity, Pair};
use crate::{Error, Metrics, Result, admission, catalog, journal, migration, protocol};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::{Component, Path},
};
use zeroize::Zeroizing;

pub const RECEIPT: &[u8; 8] = b"AVSCOP01";
const CAP: usize = 64 * 1024;
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let out = self.raw.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(out)
    }
    fn id(&mut self) -> Result<[u8; 32]> {
        self.take(32)?.try_into().map_err(|_| Error::Invalid)
    }
    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        if n > max {
            return Err(Error::Invalid);
        }
        self.take(n)
    }
    fn tag(&mut self, v: &[u8]) -> Result<()> {
        if self.take(v.len())? != v {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
/// Native decoded original, still requiring independently retained references.
/// Endpoint bytes are data only and never opened by this codec.
pub struct OriginalReadScope {
    pub endpoint: Vec<u8>,
    pub enrollment: catalog::Enrollment,
}
pub fn decode_original(raw: &[u8]) -> Result<(Capacity, Vec<OriginalReadScope>)> {
    if raw.len() > 8192 {
        return Err(Error::Invalid);
    }
    let mut r = Reader { raw, at: 0 };
    r.tag(b"PNDRS17RK\x01")?;
    let m = Metrics::default();
    let mut scopes = Vec::with_capacity(2);
    let mut capacity = None;
    for _ in 0..2 {
        let endpoint = r.blob(1000)?;
        let text = std::str::from_utf8(endpoint).map_err(|_| Error::Invalid)?;
        let path = Path::new(text);
        if !path.is_absolute()
            || path
                .components()
                .any(|p| matches!(p, Component::CurDir | Component::ParentDir))
        {
            return Err(Error::Invalid);
        }
        let pin = protocol::Pin::new(r.id()?, r.id()?, &m)?;
        let (ns, cat, config, account, policy) = (r.id()?, r.id()?, r.id()?, r.id()?, r.id()?);
        let (max, generation) = (r.number()?, r.number()?);
        let discover = catalog::Discover::parse(r.take(catalog::CAP_LEN11)?, &pin, &m)?;
        let read = protocol::Capability::parse(r.take(protocol::CAP_LEN)?, &pin, &m)?;
        let enrollment = catalog::Enrollment::new(
            pin, ns, cat, config, max, account, policy, generation, discover, read, &m,
        )?;
        let selected = enrollment.read().grant().capacity;
        if capacity.is_some_and(|prior| prior != selected) {
            return Err(Error::Denied);
        }
        capacity = Some(selected);
        scopes.push(OriginalReadScope {
            endpoint: endpoint.to_vec(),
            enrollment,
        });
    }
    r.end()?;
    Ok((capacity.ok_or(Error::Denied)?, scopes))
}
fn validate_scope(s: &wire::ReadScope, m: &Metrics) -> Result<catalog::Enrollment> {
    let pin = protocol::Pin::new(s.network, s.public_key, m)?;
    if *pin.service() != s.service || s.generation != 1 {
        return Err(Error::Denied);
    }
    let discover = catalog::Discover::parse(&s.discover, &pin, m)?;
    let read = protocol::Capability::parse(&s.read, &pin, m)?;
    if read.grant().generation != s.generation {
        return Err(Error::Denied);
    }
    let e = catalog::Enrollment::new(
        pin,
        s.namespace,
        s.catalog,
        s.configuration,
        s.max_events,
        s.account,
        s.policy,
        s.generation,
        discover,
        read,
        m,
    )?;
    // Real operation-boundary controls using the identical valid READ bytes.
    let get = protocol::request(2, e.read(), [1; 32], [2; 32], &[])?;
    let fixed: &[u8; protocol::REQUEST_FIXED] = get[4..].try_into().map_err(|_| Error::Invalid)?;
    protocol::Header::parse(protocol::REQUEST_FIXED, fixed, e.pin(), m)?;
    let put = protocol::request(1, e.read(), [1; 32], [2; 32], &[3])?;
    let fixed: &[u8; protocol::REQUEST_FIXED] = put[4..4 + protocol::REQUEST_FIXED]
        .try_into()
        .map_err(|_| Error::Invalid)?;
    if protocol::Header::parse(protocol::REQUEST_FIXED + 1, fixed, e.pin(), m).is_ok() {
        return Err(Error::Denied);
    }
    for credential in [e.read().bytes(), e.discover().bytes()] {
        if journal::Capability12::parse(credential, e.pin(), m).is_ok()
            || admission::Permission::verify(credential, e.pin(), m).is_ok()
            || migration::Capability13::parse(credential, e.pin()).is_ok()
        {
            return Err(Error::Denied);
        }
    }
    Ok(e)
}
fn ids(s: &wire::ReadScope) -> [[u8; 32]; 9] {
    [
        s.network,
        s.service,
        s.public_key,
        s.failure_domain,
        s.namespace,
        s.account,
        s.policy,
        s.catalog,
        s.configuration,
    ]
}
fn refs(scopes: &[wire::ReadScope]) -> ([u8; 32], [u8; 32]) {
    let mut directory = b"PNDRS17-CONTACT-DIRECTORY\x01".to_vec();
    let mut policy = b"PNDRS17-CONTACT-POLICY\x01".to_vec();
    for s in scopes {
        for id in ids(s) {
            directory.extend(id)
        }
        directory.extend(s.max_events.to_be_bytes());
        for id in [s.account, s.policy, s.configuration] {
            policy.extend(id)
        }
        policy.extend(s.max_events.to_be_bytes());
    }
    (
        Sha256::digest(directory).into(),
        Sha256::digest(policy).into(),
    )
}
pub fn validate(content: &wire::Content) -> Result<()> {
    let m = Metrics::default();
    let mut namespaces = BTreeSet::new();
    let mut capacity = None;
    for s in &content.scopes {
        let e = validate_scope(s, &m)?;
        if s.network != content.context.network
            || !namespaces.insert(s.namespace)
            || ids(s).iter().any(|id| *id == [0; 32])
            || capacity.is_some_and(|c| c != e.read().grant().capacity)
        {
            return Err(Error::Denied);
        }
        capacity = Some(e.read().grant().capacity);
    }
    for d in &content.deliveries {
        let start = (d.role as usize - 1) * 2;
        let pair = &content.scopes[start..start + 2];
        let (directory, policy) = refs(pair);
        // Public offsets are checked by the shared canonical bundle accessor;
        // the separate pinned crypto helper owns native signature verification.
        let public = wire::bundle_public_refs(&d.bundle).map_err(|_| Error::Invalid)?;
        if public.directory != directory
            || public.policy != policy
            || pair[0].service == pair[1].service
            || pair[0].public_key == pair[1].public_key
            || pair[0].failure_domain == pair[1].failure_domain
        {
            return Err(Error::Denied);
        }
    }
    for domain in 0..2 {
        let a = &content.scopes[domain];
        let b = &content.scopes[domain + 2];
        if (a.network, a.service, a.public_key, a.failure_domain)
            != (b.network, b.service, b.public_key, b.failure_domain)
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}
#[derive(Clone, PartialEq, Eq)]
struct Reference {
    ids: [[u8; 32]; 9],
    max: u64,
}
fn enrollment(raw: &[u8]) -> Result<(Pair, Pair, Vec<Reference>)> {
    let mut r = Reader { raw, at: 0 };
    r.tag(b"PNDRS17EN\x01")?;
    let sender = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Invalid)?;
    let receiver = Pair::parse_any(r.blob(4096)?).map_err(|_| Error::Invalid)?;
    let mut refs = Vec::new();
    for _ in 0..4 {
        let mut ids = [[0; 32]; 9];
        for id in &mut ids {
            *id = r.id()?
        }
        refs.push(Reference {
            ids,
            max: r.number()?,
        });
    }
    r.end()?;
    Ok((sender, receiver, refs))
}
fn project(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut r = Reader { raw, at: 0 };
    r.tag(b"AVPROJ01")?;
    let original = r.blob(160)?;
    let (sender, _, old) = enrollment(r.blob(16384)?)?;
    let (own_sender, receiver, own) = enrollment(r.blob(16384)?)?;
    let (receive_capacity, receive) = decode_original(r.blob(8192)?)?;
    let (change_capacity, change) = decode_original(r.blob(8192)?)?;
    let endpoints = [r.blob(1000)?, r.blob(1000)?, r.blob(1000)?, r.blob(1000)?];
    r.end()?;
    if original.len() != 160
        || sender != own_sender
        || sender.original.as_slice() != original
        || receiver.original.as_slice() != original
        || sender.capacity != receiver.capacity
        || sender.capacity != receive_capacity
        || sender.capacity != change_capacity
    {
        return Err(Error::Denied);
    }
    let mut scopes = Vec::new();
    let mut namespaces = BTreeSet::new();
    for role in 0..2 {
        for domain in 0..2 {
            let e = if role == 0 {
                &receive[domain]
            } else {
                &change[domain]
            };
            let reference = if role == 0 {
                &own[domain * 2]
            } else {
                &old[domain * 2 + 1]
            };
            let s = &sender.domains[domain];
            let q = &receiver.domains[domain];
            if old[domain * 2 + 1] != own[domain * 2 + 1]
                || own[domain * 2].ids[3] != old[domain * 2 + 1].ids[3]
                || q.service != s.service
                || q.key != s.key
                || reference.ids[0] != original[..32]
                || reference.ids[1] != s.service
                || reference.ids[2] != s.key
                || e.endpoint != endpoints[role * 2 + domain]
                || !namespaces.insert(*e.enrollment.namespace())
            {
                return Err(Error::Denied);
            }
            let e = &e.enrollment;
            let actual = [
                *e.pin().network(),
                *e.pin().service(),
                *e.pin().public_key(),
                reference.ids[3],
                *e.namespace(),
                *e.account(),
                *e.policy(),
                *e.catalog(),
                *e.config_digest(),
            ];
            if actual != reference.ids || e.max_events() != reference.max || e.generation() != 1 {
                return Err(Error::Denied);
            }
            let scope = wire::ReadScope {
                role: role as u8 + 1,
                domain: domain as u8,
                network: actual[0],
                service: actual[1],
                public_key: actual[2],
                failure_domain: actual[3],
                namespace: actual[4],
                account: actual[5],
                policy: actual[6],
                catalog: actual[7],
                configuration: actual[8],
                max_events: e.max_events(),
                generation: e.generation(),
                discover: e.discover().bytes().to_vec(),
                read: e.read().bytes().to_vec(),
            };
            validate_scope(&scope, &Metrics::default())?;
            scopes.push(scope);
        }
    }
    wire::encode_scopes(&scopes).map_err(|_| Error::Invalid)
}
pub fn run() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "validate".into());
    if std::env::args().count() > 2 || !matches!(mode.as_str(), "validate" | "project") {
        return Err(Error::Invalid);
    }
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take((CAP + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Invalid)?;
    if raw.len() > CAP {
        return Err(Error::Invalid);
    }
    let mut out = std::io::stdout().lock();
    if mode == "project" {
        let projected = project(&raw)?;
        out.write_all(b"AVPROJOK")
            .and_then(|_| out.write_all(&projected))
            .map_err(|_| Error::Invalid)
    } else {
        let content = wire::decode(&raw).map_err(|_| Error::Invalid)?;
        validate(&content)?;
        out.write_all(RECEIPT)
            .and_then(|_| out.write_all(&wire::content_digest(&raw)))
            .map_err(|_| Error::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[test]
    fn signed_read_operation_controls_and_original_codec() {
        let m = Arc::new(Metrics::default());
        let signer = protocol::ServiceSigner::from_seed(&[51; 32], [1; 32], m.clone()).unwrap();
        let mut originals = b"PNDRS17RK\x01".to_vec();
        let mut scopes = Vec::new();
        for domain in 0..2 {
            let namespace = [domain + 2; 32];
            let read = signer
                .capability(protocol::Grant {
                    capacity: Capacity::S28LocalV1,
                    namespace,
                    id: [8; 32],
                    right: 2,
                    max_object: 16,
                    max_bytes: 1024,
                    max_objects: 64,
                    generation: 1,
                })
                .unwrap();
            let discover = signer
                .catalog_capability(
                    catalog::DiscoverFields::new(namespace, [4; 32], [7; 32], 1, 8).unwrap(),
                )
                .unwrap();
            let s = wire::ReadScope {
                role: 1,
                domain,
                network: [1; 32],
                service: *signer.pin.service(),
                public_key: *signer.pin.public_key(),
                failure_domain: [domain + 10; 32],
                namespace,
                account: [5; 32],
                policy: [6; 32],
                catalog: [4; 32],
                configuration: [9; 32],
                max_events: 64,
                generation: 1,
                discover: discover.bytes().to_vec(),
                read: read.bytes().to_vec(),
            };
            validate_scope(&s, &m).unwrap();
            let endpoint = b"/nonexistent/s04/m.sock";
            originals.extend((endpoint.len() as u32).to_be_bytes());
            originals.extend(endpoint);
            for id in [
                s.network,
                s.public_key,
                s.namespace,
                s.catalog,
                s.configuration,
                s.account,
                s.policy,
            ] {
                originals.extend(id)
            }
            originals.extend(s.max_events.to_be_bytes());
            originals.extend(s.generation.to_be_bytes());
            originals.extend(&s.discover);
            originals.extend(&s.read);
            scopes.push(s);
        }
        assert_eq!(decode_original(&originals).unwrap().1.len(), 2);
        originals.push(0);
        assert!(decode_original(&originals).is_err());
        originals.pop();
        *originals.last_mut().unwrap() ^= 1;
        assert!(decode_original(&originals).is_err());
        scopes[0].read = scopes[1].read.clone();
        assert!(validate_scope(&scopes[0], &m).is_err());
    }
}
