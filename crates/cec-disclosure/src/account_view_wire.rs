//! Canonical S04 account-view plaintext. This module is source-included by the
//! two native helpers: keep dependencies to std, sha2, and zeroize only.
//! Every secret-bearing value remains explicitly unvalidated here.
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const INNER_TAG: &[u8; 8] = b"CECAVI01";
pub const VERSION: u16 = 1;
pub const PURPOSE: u16 = 1;
pub const MAX_PLAINTEXT_BYTES: usize = 32 * 1024;
pub const BUNDLE_BYTES: usize = 2908;
pub const DISCOVER_BYTES: usize = 243;
pub const READ_BYTES: usize = 226;
pub const DIGEST_DOMAIN: &[u8] = b"CEC-W03-ACCOUNT-VIEW-CONTENT-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeContext {
    pub network: [u8; 32],
    pub configuration: [u8; 32],
    pub profile: [u8; 32],
    pub genesis: [u8; 32],
}
/// Credential-bearing projection, not a validated key or signed policy.
pub struct Delivery {
    pub role: u8,
    pub generation: u64,
    pub seed: Zeroizing<[u8; 32]>,
    pub contact_root: [u8; 32],
    pub bundle: Vec<u8>,
}
/// Exact original signed READ/DISCOVER authority plus its public relationship
/// fields. This type cannot represent PUT, journal, or owner containers.
pub struct ReadScope {
    pub role: u8,
    pub domain: u8,
    pub network: [u8; 32],
    pub service: [u8; 32],
    pub public_key: [u8; 32],
    pub failure_domain: [u8; 32],
    pub namespace: [u8; 32],
    pub account: [u8; 32],
    pub policy: [u8; 32],
    pub catalog: [u8; 32],
    pub configuration: [u8; 32],
    pub max_events: u64,
    pub generation: u64,
    pub discover: Vec<u8>,
    pub read: Vec<u8>,
}
impl Drop for ReadScope {
    fn drop(&mut self) {
        self.discover.zeroize();
        self.read.zeroize();
    }
}
/// Public references only, still unvalidated. The crypto helper must separately
/// authenticate the complete exact bundle before any association is trusted.
pub struct BundlePublicRefs {
    pub directory: [u8; 32],
    pub policy: [u8; 32],
}
pub fn bundle_public_refs(bundle: &[u8]) -> Result<BundlePublicRefs, WireError> {
    if bundle.len() != BUNDLE_BYTES || !bundle.starts_with(b"PNDRS08B\x02") {
        return Err(WireError::Encoding);
    }
    Ok(BundlePublicRefs {
        directory: bundle[2715..2747]
            .try_into()
            .map_err(|_| WireError::Encoding)?,
        policy: bundle[2779..2811]
            .try_into()
            .map_err(|_| WireError::Encoding)?,
    })
}
/// No Debug, Clone, or Serialize: raw seed-bearing data has an explicit lifetime.
pub struct Content {
    pub owner: [u8; 32],
    pub context: NativeContext,
    pub deliveries: Vec<Delivery>,
    pub scopes: Vec<ReadScope>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Length,
    Encoding,
    Unsupported,
}
impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ACCOUNT_VIEW_WIRE_{self:?}")
    }
}
impl std::error::Error for WireError {}

struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.cursor.checked_add(n).ok_or(WireError::Length)?;
        let value = self
            .bytes
            .get(self.cursor..end)
            .ok_or(WireError::Encoding)?;
        self.cursor = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        self.take(N)?.try_into().map_err(|_| WireError::Encoding)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn blob(&mut self, expected: usize) -> Result<Vec<u8>, WireError> {
        if usize::from(self.u16()?) != expected {
            return Err(WireError::Length);
        }
        Ok(self.take(expected)?.to_vec())
    }
    fn end(&self) -> Result<(), WireError> {
        if self.cursor != self.bytes.len() {
            Err(WireError::Encoding)
        } else {
            Ok(())
        }
    }
}
fn blob(out: &mut Vec<u8>, value: &[u8], expected: usize) -> Result<(), WireError> {
    if value.len() != expected {
        return Err(WireError::Length);
    }
    out.extend_from_slice(&(expected as u16).to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}
fn scopes_into(out: &mut Vec<u8>, scopes: &[ReadScope]) -> Result<(), WireError> {
    if scopes.len() != 4 {
        return Err(WireError::Unsupported);
    }
    out.extend_from_slice(&4u16.to_be_bytes());
    for (i, s) in scopes.iter().enumerate() {
        if (s.role, s.domain) != (1 + (i / 2) as u8, (i % 2) as u8)
            || s.generation == 0
            || s.max_events == 0
        {
            return Err(WireError::Unsupported);
        }
        out.push(s.role);
        out.push(s.domain);
        for id in [
            &s.network,
            &s.service,
            &s.public_key,
            &s.failure_domain,
            &s.namespace,
            &s.account,
            &s.policy,
            &s.catalog,
            &s.configuration,
        ] {
            out.extend_from_slice(id)
        }
        out.extend_from_slice(&s.max_events.to_be_bytes());
        out.extend_from_slice(&s.generation.to_be_bytes());
        blob(out, &s.discover, DISCOVER_BYTES)?;
        blob(out, &s.read, READ_BYTES)?;
    }
    Ok(())
}
fn scopes_from(r: &mut Reader<'_>) -> Result<Vec<ReadScope>, WireError> {
    if r.u16()? != 4 {
        return Err(WireError::Unsupported);
    }
    let mut scopes = Vec::with_capacity(4);
    for i in 0..4 {
        let role = r.u8()?;
        let domain = r.u8()?;
        if (role, domain) != (1 + (i / 2) as u8, (i % 2) as u8) {
            return Err(WireError::Unsupported);
        }
        let s = ReadScope {
            role,
            domain,
            network: r.array()?,
            service: r.array()?,
            public_key: r.array()?,
            failure_domain: r.array()?,
            namespace: r.array()?,
            account: r.array()?,
            policy: r.array()?,
            catalog: r.array()?,
            configuration: r.array()?,
            max_events: r.u64()?,
            generation: r.u64()?,
            discover: r.blob(DISCOVER_BYTES)?,
            read: r.blob(READ_BYTES)?,
        };
        if s.max_events == 0 || s.generation == 0 {
            return Err(WireError::Unsupported);
        }
        scopes.push(s);
    }
    Ok(scopes)
}
pub fn encode_scopes(scopes: &[ReadScope]) -> Result<Zeroizing<Vec<u8>>, WireError> {
    let mut out = Zeroizing::new(Vec::new());
    scopes_into(&mut out, scopes)?;
    Ok(out)
}
pub fn decode_scopes(bytes: &[u8]) -> Result<Vec<ReadScope>, WireError> {
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(WireError::Length);
    }
    let mut r = Reader { bytes, cursor: 0 };
    let scopes = scopes_from(&mut r)?;
    r.end()?;
    Ok(scopes)
}

pub fn encode(content: &Content) -> Result<Zeroizing<Vec<u8>>, WireError> {
    if content
        .scopes
        .iter()
        .any(|s| s.network != content.context.network)
    {
        return Err(WireError::Encoding);
    }
    if content.deliveries.len() != 2 {
        return Err(WireError::Unsupported);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(10_000));
    out.extend_from_slice(INNER_TAG);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&PURPOSE.to_be_bytes());
    out.extend_from_slice(&content.owner);
    for id in [
        &content.context.network,
        &content.context.configuration,
        &content.context.profile,
        &content.context.genesis,
    ] {
        out.extend_from_slice(id)
    }
    out.extend_from_slice(&2u16.to_be_bytes());
    for (i, d) in content.deliveries.iter().enumerate() {
        if d.role != (i + 1) as u8 || d.generation != 1 {
            return Err(WireError::Unsupported);
        }
        out.push(d.role);
        out.extend_from_slice(&d.generation.to_be_bytes());
        out.extend_from_slice(d.seed.as_ref());
        out.extend_from_slice(&d.contact_root);
        blob(&mut out, &d.bundle, BUNDLE_BYTES)?;
    }
    scopes_into(&mut out, &content.scopes)?;
    if out.len() > MAX_PLAINTEXT_BYTES {
        return Err(WireError::Length);
    }
    Ok(out)
}
pub fn decode(bytes: &[u8]) -> Result<Content, WireError> {
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(WireError::Length);
    }
    let mut r = Reader { bytes, cursor: 0 };
    if r.take(8)? != INNER_TAG || r.u16()? != VERSION || r.u16()? != PURPOSE {
        return Err(WireError::Unsupported);
    }
    let owner = r.array()?;
    let context = NativeContext {
        network: r.array()?,
        configuration: r.array()?,
        profile: r.array()?,
        genesis: r.array()?,
    };
    if r.u16()? != 2 {
        return Err(WireError::Unsupported);
    }
    let mut deliveries = Vec::with_capacity(2);
    for i in 0..2 {
        let role = r.u8()?;
        let generation = r.u64()?;
        if role != (i + 1) as u8 || generation != 1 {
            return Err(WireError::Unsupported);
        }
        deliveries.push(Delivery {
            role,
            generation,
            seed: Zeroizing::new(r.array()?),
            contact_root: r.array()?,
            bundle: r.blob(BUNDLE_BYTES)?,
        });
    }
    let scopes = scopes_from(&mut r)?;
    r.end()?;
    if scopes.iter().any(|s| s.network != context.network) {
        return Err(WireError::Encoding);
    }
    let content = Content {
        owner,
        context,
        deliveries,
        scopes,
    };
    // Keep encode and decode in exact agreement; no alternate representation.
    if encode(&content)?.as_slice() != bytes {
        return Err(WireError::Encoding);
    }
    Ok(content)
}
pub fn content_digest(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DIGEST_DOMAIN);
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn content() -> Content {
        let context = NativeContext {
            network: [1; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        Content {
            owner: [5; 32],
            context,
            deliveries: (1..=2)
                .map(|role| Delivery {
                    role,
                    generation: 1,
                    seed: Zeroizing::new([role; 32]),
                    contact_root: [role + 2; 32],
                    bundle: vec![role; BUNDLE_BYTES],
                })
                .collect(),
            scopes: (0..4)
                .map(|i| ReadScope {
                    role: 1 + i / 2,
                    domain: i % 2,
                    network: context.network,
                    service: [10 + i; 32],
                    public_key: [11 + i; 32],
                    failure_domain: [12 + i; 32],
                    namespace: [13 + i; 32],
                    account: [14 + i; 32],
                    policy: [15 + i; 32],
                    catalog: [16 + i; 32],
                    configuration: [17 + i; 32],
                    max_events: 8,
                    generation: 1,
                    discover: vec![i; DISCOVER_BYTES],
                    read: vec![i; READ_BYTES],
                })
                .collect(),
        }
    }
    #[test]
    fn canonical_roundtrip_and_domain_identity() {
        let c = content();
        let raw = encode(&c).unwrap();
        let decoded = decode(&raw).unwrap();
        assert_eq!(encode(&decoded).unwrap().as_slice(), raw.as_slice());
        assert_eq!(
            decode_scopes(&encode_scopes(&c.scopes).unwrap())
                .unwrap()
                .len(),
            4
        );
        assert_ne!(content_digest(&raw), Sha256::digest(&raw).as_slice());
    }
    #[test]
    fn every_truncation_trailing_unknown_and_overbroad_refuse() {
        let raw = encode(&content()).unwrap();
        for end in 0..raw.len() {
            assert!(decode(&raw[..end]).is_err(), "truncation {end}");
        }
        let mut malformed = Zeroizing::new(raw.to_vec());
        malformed.push(0);
        assert!(decode(&malformed).is_err());
        malformed = Zeroizing::new(raw.to_vec());
        malformed[11] ^= 1;
        assert!(decode(&malformed).is_err());
        malformed = Zeroizing::new(vec![0; MAX_PLAINTEXT_BYTES + 1]);
        assert!(decode(&malformed).is_err());
        let mut c = content();
        c.deliveries[0].generation = 2;
        assert!(encode(&c).is_err());
        c = content();
        c.scopes.swap(0, 1);
        assert!(encode(&c).is_err());
        c = content();
        c.scopes[1].domain = 0;
        assert!(encode(&c).is_err());
        c = content();
        c.scopes[2].network = [9; 32];
        assert!(encode(&c).is_err());
        c = content();
        c.scopes[2].read.push(0);
        assert!(encode(&c).is_err());
    }
}
