//! Prospective, default-off private endpoint DATA, independent of payment wire formats.
//!
//! The original owner-authenticated enrollment must retain `Binding` and the exact
//! initial signed manifest before deposits. A fetched manifest cannot install its
//! own authority. This module grants no spending, quota, writer or contact authority.
//! It is standalone so the isolated mailbox graph can include the same source.
//!
//! Onion validation here is syntax and v3 version only. C Tor remains responsible
//! for the upstream onion checksum and protocol validation; no onion cryptography
//! is implemented here. A caller must also compare a route's service key with its
//! independently enrolled application pin and enforce the exact operation ID.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub type Id = [u8; 32];
pub const VERSION: u16 = 1;
pub const MAX_MANIFEST_BYTES: usize = 8192;
pub const MAX_ROUTES: usize = 16;
// Six existing provider frame families have 43 operations; keep one finite
// provider route capable of covering that complete authenticated API.
pub const MAX_OPERATIONS: usize = 64;
pub const MAX_ALIAS_BYTES: usize = 32;
pub const MAX_LIFETIME_SECONDS: u64 = 30 * 24 * 60 * 60;
const MAGIC: &[u8] = b"PNDRROUTE\0";
const ZERO: Id = [0; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Bounds,
    Version,
    Policy,
    Role,
    Key,
    Context,
    Signature,
    Duplicate,
    Endpoint,
    Operation,
    Freshness,
    Rollback,
    Conflict,
    Predecessor,
    Missing,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Explicit selection only; compiling this module never activates transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    PrivateTorV1 = 1,
}

/// Only remotely callable public/provider roles have wire values. Local owner,
/// signing, decryption, archive and consensus-control roles cannot be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum RouteRole {
    Directory = 1,
    ReceivingBundle = 2,
    Provider = 3,
    Submission = 4,
    PublicHistory = 5,
}
impl RouteRole {
    fn parse(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Directory),
            2 => Ok(Self::ReceivingBundle),
            3 => Ok(Self::Provider),
            4 => Ok(Self::Submission),
            5 => Ok(Self::PublicHistory),
            _ => Err(Error::Role),
        }
    }
}

fn strict_key(bytes: &Id) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::Key)?;
    if key.is_weak()
        || key.to_edwards().compress().to_bytes() != *bytes
        || !key.to_edwards().is_torsion_free()
    {
        return Err(Error::Key);
    }
    Ok(key)
}

/// Authenticated original context, supplied out of band, never from a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub network: Id,
    pub context: Id,
    pub enrollment: Id,
    pub directory_key: Id,
}
impl Binding {
    pub fn new(network: Id, context: Id, enrollment: Id, directory_key: Id) -> Result<Self> {
        let value = Self {
            network,
            context,
            enrollment,
            directory_key,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.network == ZERO || self.context == ZERO || self.enrollment == ZERO {
            return Err(Error::Context);
        }
        strict_key(&self.directory_key)?;
        Ok(())
    }
}

/// No URL parser, IP literal, DNS resolution, path, credentials or query syntax.
/// The 56 lower-case base32 characters encode 35 bytes, whose version must be 3.
/// Checksum correctness is deliberately delegated to the selected upstream Tor.
pub fn validate_onion(host: &str) -> Result<()> {
    onion_identity(host).map(|_| ())
}

/// The key encoded in a syntactically valid v3 onion address. Actual Tor
/// verifies the checksum and authenticates possession on connection.
pub fn onion_identity(host: &str) -> Result<Id> {
    let bytes = host.as_bytes();
    if bytes.len() != 62 || bytes.get(56..) != Some(b".onion") {
        return Err(Error::Endpoint);
    }
    let mut accumulator = 0u16;
    let mut bits = 0;
    let mut decoded = [0u8; 35];
    let mut at = 0;
    for byte in &bytes[..56] {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(Error::Endpoint),
        };
        accumulator = (accumulator << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded[at] = (accumulator >> bits) as u8;
            at += 1;
            accumulator &= (1 << bits) - 1;
        }
    }
    if at != decoded.len() || bits != 0 || decoded[34] != 3 {
        return Err(Error::Endpoint);
    }
    decoded[..32].try_into().map_err(|_| Error::Endpoint)
}

/// Operations are exact, role-scoped protocol IDs defined by the application
/// adapter. They are not prefixes, wildcard paths or arbitrary proxy commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub role: RouteRole,
    pub service_key: Id,
    pub alias: String,
    pub onion: String,
    pub port: u16,
    pub operations: Vec<u16>,
}
impl Route {
    pub fn new(
        role: RouteRole,
        service_key: Id,
        alias: String,
        onion: String,
        port: u16,
        operations: Vec<u16>,
    ) -> Result<Self> {
        let value = Self {
            role,
            service_key,
            alias,
            onion,
            port,
            operations,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        strict_key(&self.service_key)?;
        if self.alias.is_empty()
            || self.alias.len() > MAX_ALIAS_BYTES
            || !self
                .alias
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !self.alias.as_bytes()[0].is_ascii_lowercase()
            || self.alias.ends_with('-')
        {
            return Err(Error::Endpoint);
        }
        validate_onion(&self.onion)?;
        if self.port == 0 {
            return Err(Error::Endpoint);
        }
        if self.operations.is_empty() || self.operations.len() > MAX_OPERATIONS {
            return Err(Error::Bounds);
        }
        if self.operations[0] == 0 || self.operations.windows(2).any(|p| p[0] >= p[1]) {
            return Err(Error::Operation);
        }
        Ok(())
    }
    pub fn allows(&self, operation: u16) -> bool {
        self.operations.binary_search(&operation).is_ok()
    }
}

/// Unsigned construction DATA. Authentication is represented only by a
/// `VerifiedManifest` returned from `Trust`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub binding: Binding,
    pub policy: Policy,
    pub sequence: u64,
    pub predecessor: Id,
    pub not_before: u64,
    pub expires_at: u64,
    pub routes: Vec<Route>,
}
impl Manifest {
    pub fn new(
        binding: Binding,
        sequence: u64,
        predecessor: Id,
        not_before: u64,
        expires_at: u64,
        mut routes: Vec<Route>,
    ) -> Result<Self> {
        routes.sort_by(|a, b| {
            (a.role, &a.service_key, &a.alias).cmp(&(b.role, &b.service_key, &b.alias))
        });
        let value = Self {
            binding,
            policy: Policy::PrivateTorV1,
            sequence,
            predecessor,
            not_before,
            expires_at,
            routes,
        };
        value.encode()?;
        Ok(value)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.binding.validate()?;
        if self.sequence == 0
            || (self.sequence == 1) != (self.predecessor == ZERO)
            || self.expires_at <= self.not_before
            || self.expires_at - self.not_before > MAX_LIFETIME_SECONDS
            || self.routes.is_empty()
            || self.routes.len() > MAX_ROUTES
        {
            return Err(Error::Bounds);
        }
        let mut aliases = BTreeSet::new();
        let mut destinations = std::collections::BTreeMap::new();
        let mut previous = None;
        let mut out = MAGIC.to_vec();
        out.extend(VERSION.to_be_bytes());
        out.push(self.policy as u8);
        for id in [
            &self.binding.network,
            &self.binding.context,
            &self.binding.enrollment,
            &self.binding.directory_key,
        ] {
            out.extend(id);
        }
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.predecessor);
        out.extend(self.not_before.to_be_bytes());
        out.extend(self.expires_at.to_be_bytes());
        out.push(self.routes.len() as u8);
        for route in &self.routes {
            route.validate()?;
            let order = (route.role, &route.service_key, &route.alias);
            if previous.is_some_and(|p| p >= order) || !aliases.insert(&route.alias) {
                return Err(Error::Duplicate);
            }
            previous = Some(order);
            if destinations
                .insert((&route.onion, route.port), route.service_key)
                .is_some_and(|key| key != route.service_key)
            {
                return Err(Error::Duplicate);
            }
            out.push(route.role as u8);
            out.extend(route.service_key);
            out.push(route.alias.len() as u8);
            out.extend(route.alias.as_bytes());
            out.extend(route.onion.as_bytes());
            out.extend(route.port.to_be_bytes());
            out.push(route.operations.len() as u8);
            for operation in &route.operations {
                out.extend(operation.to_be_bytes());
            }
        }
        if out.len() > MAX_MANIFEST_BYTES - 64 {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn parse(body: &[u8]) -> Result<Self> {
        if body.len() > MAX_MANIFEST_BYTES - 64 {
            return Err(Error::Bounds);
        }
        let mut r = Reader { bytes: body, at: 0 };
        if r.take(MAGIC.len())? != MAGIC {
            return Err(Error::Encoding);
        }
        if r.u16()? != VERSION {
            return Err(Error::Version);
        }
        if r.byte()? != Policy::PrivateTorV1 as u8 {
            return Err(Error::Policy);
        }
        let binding = Binding::new(r.array()?, r.array()?, r.array()?, r.array()?)?;
        let sequence = r.u64()?;
        let predecessor = r.array()?;
        let not_before = r.u64()?;
        let expires_at = r.u64()?;
        let count = r.byte()? as usize;
        if count == 0 || count > MAX_ROUTES {
            return Err(Error::Bounds);
        }
        let mut routes = Vec::with_capacity(count);
        for _ in 0..count {
            let role = RouteRole::parse(r.byte()?)?;
            let service_key = r.array()?;
            let len = r.byte()? as usize;
            if len == 0 || len > MAX_ALIAS_BYTES {
                return Err(Error::Bounds);
            }
            let alias = r.text(len)?;
            let onion = r.text(62)?;
            let port = r.u16()?;
            let count = r.byte()? as usize;
            if count == 0 || count > MAX_OPERATIONS {
                return Err(Error::Bounds);
            }
            let mut operations = Vec::with_capacity(count);
            for _ in 0..count {
                operations.push(r.u16()?);
            }
            routes.push(Route::new(
                role,
                service_key,
                alias,
                onion,
                port,
                operations,
            )?);
        }
        if r.at != body.len() {
            return Err(Error::Encoding);
        }
        let value = Self {
            binding,
            policy: Policy::PrivateTorV1,
            sequence,
            predecessor,
            not_before,
            expires_at,
            routes,
        };
        if value.encode()? != body {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
}

/// Sign externally with the existing original directory signer. No key is
/// generated, imported or retained by this module.
pub fn signature_message(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > MAX_MANIFEST_BYTES - 64 {
        return Err(Error::Bounds);
    }
    let mut out = b"CEC-PNDR-PRIVATE-ROUTES-AUTH\x01".to_vec();
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(body);
    Ok(out)
}

/// Identity includes exact signed bytes, so a predecessor cannot be substituted.
pub fn signed_digest(raw: &[u8]) -> Result<Id> {
    if raw.len() < 64 || raw.len() > MAX_MANIFEST_BYTES {
        return Err(Error::Bounds);
    }
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-PRIVATE-ROUTES-ID\x01");
    hash.update((raw.len() as u32).to_be_bytes());
    hash.update(raw);
    Ok(hash.finalize().into())
}

pub struct VerifiedManifest {
    manifest: Manifest,
    raw: Vec<u8>,
    digest: Id,
}
impl VerifiedManifest {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn accepted_bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn digest(&self) -> Id {
        self.digest
    }
    /// Selects the exact signed alias as well as role and independently pinned
    /// key. One service may authenticate multiple namespace endpoints; a key
    /// alone never chooses between their distinct aliases, ports or allowlists.
    /// Rechecks freshness at use; an old handle never extends route validity.
    pub fn route(
        &self,
        role: RouteRole,
        service_key: &Id,
        alias: &str,
        operation: u16,
        now: u64,
    ) -> Result<&Route> {
        self.fresh(now)?;
        let route = self
            .manifest
            .routes
            .iter()
            .find(|r| r.role == role && &r.service_key == service_key && r.alias == alias)
            .ok_or(Error::Missing)?;
        if !route.allows(operation) {
            return Err(Error::Operation);
        }
        Ok(route)
    }
    fn fresh(&self, now: u64) -> Result<()> {
        if now < self.manifest.not_before || now >= self.manifest.expires_at {
            return Err(Error::Freshness);
        }
        Ok(())
    }
}

/// The owner persists exact accepted bytes before using a newly accepted route.
/// Restart must use `from_retained` on that trusted durable floor. Missing state
/// cannot be reconstructed from a bare latest answer. An expired floor remains
/// useful for rollback checks, but does not authorize a connection.
pub struct Trust {
    binding: Binding,
    floor: Option<VerifiedManifest>,
}
impl Trust {
    pub fn new(binding: Binding) -> Result<Self> {
        binding.validate()?;
        Ok(Self {
            binding,
            floor: None,
        })
    }
    /// `raw` must be the exact original authenticated bootstrap or previously
    /// persisted floor, not an untrusted fetched record claiming to be retained.
    pub fn from_retained(binding: Binding, raw: &[u8]) -> Result<Self> {
        let mut trust = Self::new(binding)?;
        trust.floor = Some(trust.authenticate(raw)?);
        Ok(trust)
    }
    pub fn retained_bytes(&self) -> Option<&[u8]> {
        self.floor.as_ref().map(VerifiedManifest::accepted_bytes)
    }
    pub fn sequence_floor(&self) -> Option<u64> {
        self.floor.as_ref().map(|v| v.manifest.sequence)
    }
    pub fn verify(&mut self, raw: &[u8], now: u64) -> Result<&VerifiedManifest> {
        self.verify_chain(&[raw], now)
    }
    /// Authenticate a bounded consecutive update chain atomically. Expired
    /// ancestry establishes continuity only; only the fresh final record may
    /// become a usable route. Failure leaves the previous durable floor intact.
    pub fn verify_chain(&mut self, chain: &[&[u8]], now: u64) -> Result<&VerifiedManifest> {
        let candidate = self.authenticate_chain(chain)?;
        candidate.fresh(now)?;
        self.floor = Some(candidate);
        Ok(self.floor.as_ref().expect("accepted route floor"))
    }
    /// Authenticate an exact original-rooted chain as retained DATA, including
    /// expired ancestry. The caller independently pins its original first bytes.
    /// This grants no usable route: verify/route still require real freshness.
    pub fn from_original_chain(binding: Binding, chain: &[&[u8]]) -> Result<Self> {
        let mut trust = Self::new(binding)?;
        trust.floor = Some(trust.authenticate_chain(chain)?);
        Ok(trust)
    }
    fn authenticate_chain(&self, chain: &[&[u8]]) -> Result<VerifiedManifest> {
        if chain.is_empty() || chain.len() > 64 {
            return Err(Error::Bounds);
        }
        let mut candidates = Vec::with_capacity(chain.len());
        for raw in chain {
            let candidate = self.authenticate(raw)?;
            let old = candidates.last().or(self.floor.as_ref());
            Self::successor(old, &candidate)?;
            candidates.push(candidate);
        }
        candidates.pop().ok_or(Error::Bounds)
    }
    fn successor(old: Option<&VerifiedManifest>, candidate: &VerifiedManifest) -> Result<()> {
        if let Some(old) = old {
            if candidate.manifest.sequence < old.manifest.sequence {
                return Err(Error::Rollback);
            }
            if candidate.manifest.sequence == old.manifest.sequence {
                if candidate.raw != old.raw {
                    return Err(Error::Conflict);
                }
            } else if old.manifest.sequence.checked_add(1) != Some(candidate.manifest.sequence)
                || candidate.manifest.predecessor != old.digest
            {
                return Err(Error::Predecessor);
            }
        } else if candidate.manifest.sequence != 1 || candidate.manifest.predecessor != ZERO {
            return Err(Error::Predecessor);
        }
        Ok(())
    }
    fn authenticate(&self, raw: &[u8]) -> Result<VerifiedManifest> {
        if raw.len() < 64 || raw.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Bounds);
        }
        let (body, signature) = raw.split_at(raw.len() - 64);
        let manifest = Manifest::parse(body)?;
        if manifest.binding != self.binding {
            return Err(Error::Context);
        }
        let signature: [u8; 64] = signature.try_into().map_err(|_| Error::Encoding)?;
        strict_key(&self.binding.directory_key)?
            .verify_strict(
                &signature_message(body)?,
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| Error::Signature)?;
        Ok(VerifiedManifest {
            manifest,
            raw: raw.to_vec(),
            digest: signed_digest(raw)?,
        })
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(count).ok_or(Error::Bounds)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn text(&mut self, count: usize) -> Result<String> {
        Ok(std::str::from_utf8(self.take(count)?)
            .map_err(|_| Error::Encoding)?
            .to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn binding() -> Binding {
        Binding::new([1; 32], [2; 32], [3; 32], key(4).verifying_key().to_bytes()).unwrap()
    }
    fn route() -> Route {
        // A syntax fixture only; upstream Tor, not this module, checks checksum.
        Route::new(
            RouteRole::Provider,
            key(5).verifying_key().to_bytes(),
            "provider-a".into(),
            format!("{}d.onion", "a".repeat(55)),
            80,
            vec![1, 2, 7],
        )
        .unwrap()
    }
    fn manifest() -> Manifest {
        Manifest::new(binding(), 1, ZERO, 100, 200, vec![route()]).unwrap()
    }
    fn signed(m: &Manifest) -> Vec<u8> {
        let mut raw = m.encode().unwrap();
        raw.extend(key(4).sign(&signature_message(&raw).unwrap()).to_bytes());
        raw
    }
    #[test]
    fn exact_signed_route_and_application_binding() {
        let raw = signed(&manifest());
        let mut trust = Trust::new(binding()).unwrap();
        let accepted = trust.verify(&raw, 100).unwrap();
        assert_eq!(accepted.accepted_bytes(), raw);
        assert!(
            accepted
                .route(
                    RouteRole::Provider,
                    &route().service_key,
                    "provider-a",
                    7,
                    199
                )
                .is_ok()
        );
        assert!(matches!(
            accepted.route(
                RouteRole::Provider,
                &route().service_key,
                "provider-a",
                3,
                150
            ),
            Err(Error::Operation)
        ));
        assert!(matches!(
            accepted.route(
                RouteRole::Submission,
                &route().service_key,
                "provider-a",
                7,
                150
            ),
            Err(Error::Missing)
        ));
        assert!(matches!(
            accepted.route(
                RouteRole::Provider,
                &key(6).verifying_key().to_bytes(),
                "provider-a",
                7,
                150
            ),
            Err(Error::Missing)
        ));
        assert!(matches!(
            accepted.route(
                RouteRole::Provider,
                &route().service_key,
                "provider-a",
                7,
                200
            ),
            Err(Error::Freshness)
        ));
    }
    #[test]
    fn same_service_namespaces_require_exact_signed_alias_and_operation() {
        let sender = route();
        let mut recipient = sender.clone();
        recipient.alias = "provider-b".into();
        recipient.port = 81;
        recipient.operations = vec![2];
        // Construction canonicalizes the complete (role, key, alias) tuple.
        let m = Manifest::new(
            binding(),
            1,
            ZERO,
            100,
            200,
            vec![recipient.clone(), sender.clone()],
        )
        .unwrap();
        assert_eq!(m.routes, vec![sender.clone(), recipient.clone()]);
        assert_eq!(Manifest::parse(&m.encode().unwrap()).unwrap(), m);
        let raw = signed(&m);
        let mut trust = Trust::new(binding()).unwrap();
        let accepted = trust.verify(&raw, 150).unwrap();
        for expected in [&sender, &recipient] {
            assert_eq!(
                accepted
                    .route(
                        expected.role,
                        &expected.service_key,
                        &expected.alias,
                        2,
                        150,
                    )
                    .unwrap(),
                expected
            );
        }
        assert!(matches!(
            accepted.route(sender.role, &sender.service_key, "provider-c", 2, 150),
            Err(Error::Missing)
        ));
        assert!(matches!(
            accepted.route(
                sender.role,
                &key(6).verifying_key().to_bytes(),
                &recipient.alias,
                2,
                150,
            ),
            Err(Error::Missing)
        ));
        // A sibling namespace's allowlist never grants this alias authority.
        assert!(matches!(
            accepted.route(sender.role, &sender.service_key, &recipient.alias, 7, 150),
            Err(Error::Operation)
        ));
        let mut unordered = m;
        unordered.routes.reverse();
        assert_eq!(unordered.encode(), Err(Error::Duplicate));
    }
    #[test]
    fn alias_key_and_port_substitution_do_not_reuse_a_signed_route() {
        let mut sibling = route();
        sibling.alias = "provider-b".into();
        sibling.port = 81;
        let original = Manifest::new(binding(), 1, ZERO, 100, 200, vec![route(), sibling]).unwrap();
        let raw = signed(&original);
        for field in 0..3 {
            let mut substituted = original.clone();
            match field {
                0 => substituted.routes[1].alias = "provider-c".into(),
                1 => substituted.routes[1].service_key = key(6).verifying_key().to_bytes(),
                // A valid sibling port is still covered by the exact signature.
                _ => substituted.routes[1].port = substituted.routes[0].port,
            }
            substituted.routes.sort_by(|a, b| {
                (a.role, &a.service_key, &a.alias).cmp(&(b.role, &b.service_key, &b.alias))
            });
            let mut altered = substituted.encode().unwrap();
            altered.extend_from_slice(&raw[raw.len() - 64..]);
            assert!(matches!(
                Trust::new(binding()).unwrap().verify(&altered, 150),
                Err(Error::Signature)
            ));
            assert!(matches!(
                Trust::from_retained(binding(), &raw)
                    .unwrap()
                    .verify(&signed(&substituted), 150),
                Err(Error::Conflict)
            ));
        }
    }
    #[test]
    fn duplicate_alias_is_rejected_across_service_keys_and_roles() {
        let first = route();
        for role in [RouteRole::Provider, RouteRole::PublicHistory] {
            let mut second = first.clone();
            second.role = role;
            second.service_key = key(6).verifying_key().to_bytes();
            second.port = 81;
            assert_eq!(
                Manifest::new(binding(), 1, ZERO, 100, 200, vec![first.clone(), second]),
                Err(Error::Duplicate)
            );
        }
    }
    #[test]
    fn signed_context_signature_and_wire_are_not_installed_as_trust() {
        let mut m = manifest();
        m.binding.context = [9; 32];
        assert!(matches!(
            Trust::new(binding()).unwrap().verify(&signed(&m), 150),
            Err(Error::Context)
        ));
        let mut raw = signed(&manifest());
        let end = raw.len() - 1;
        raw[end] ^= 1;
        assert!(matches!(
            Trust::new(binding()).unwrap().verify(&raw, 150),
            Err(Error::Signature)
        ));
        let mut body = manifest().encode().unwrap();
        body[MAGIC.len() + 2] = 0;
        assert_eq!(Manifest::parse(&body), Err(Error::Policy));
        assert_eq!(RouteRole::parse(6), Err(Error::Role));
        let body = manifest().encode().unwrap();
        for len in 0..body.len() {
            assert!(Manifest::parse(&body[..len]).is_err());
        }
        let mut trailing = body;
        trailing.push(0);
        assert_eq!(Manifest::parse(&trailing), Err(Error::Encoding));
    }
    #[test]
    fn retained_floor_rejects_conflict_rewind_and_missing_predecessor() {
        let initial = signed(&manifest());
        let mut trust = Trust::from_retained(binding(), &initial).unwrap();
        let mut conflict = manifest();
        conflict.routes[0].port = 81;
        assert!(matches!(
            trust.verify(&signed(&conflict), 150),
            Err(Error::Conflict)
        ));
        let mut next = manifest();
        next.sequence = 2;
        next.predecessor = signed_digest(&initial).unwrap();
        let next_raw = signed(&next);
        trust.verify(&next_raw, 150).unwrap();
        assert!(matches!(trust.verify(&initial, 150), Err(Error::Rollback)));
        let mut wrong = next.clone();
        wrong.sequence = 3;
        wrong.predecessor = [8; 32];
        assert!(matches!(
            trust.verify(&signed(&wrong), 150),
            Err(Error::Predecessor)
        ));
        wrong.sequence = 4;
        wrong.predecessor = signed_digest(&next_raw).unwrap();
        assert!(matches!(
            trust.verify(&signed(&wrong), 150),
            Err(Error::Predecessor)
        ));
        assert_eq!(trust.retained_bytes(), Some(next_raw.as_slice()));
        assert!(matches!(
            Trust::new(binding()).unwrap().verify(&next_raw, 150),
            Err(Error::Predecessor)
        ));
        assert!(matches!(
            Trust::from_retained(binding(), &next_raw)
                .unwrap()
                .verify(&next_raw, 200),
            Err(Error::Freshness)
        ));
    }
    #[test]
    fn expired_ancestry_catches_up_atomically_to_fresh_route() {
        let first = signed(&manifest());
        let mut middle = manifest();
        middle.sequence = 2;
        middle.predecessor = signed_digest(&first).unwrap();
        let second = signed(&middle);
        let mut last = middle.clone();
        last.sequence = 3;
        last.predecessor = signed_digest(&second).unwrap();
        last.not_before = 200;
        last.expires_at = 300;
        let third = signed(&last);
        let mut trust = Trust::from_retained(binding(), &first).unwrap();
        assert!(matches!(
            trust.verify_chain(&[&second, &third], 300),
            Err(Error::Freshness)
        ));
        assert_eq!(trust.retained_bytes(), Some(first.as_slice()));
        assert!(matches!(
            trust.verify_chain(&[&third], 250),
            Err(Error::Predecessor)
        ));
        assert_eq!(trust.retained_bytes(), Some(first.as_slice()));
        trust.verify_chain(&[&second, &third], 250).unwrap();
        assert_eq!(trust.sequence_floor(), Some(3));
        assert_eq!(trust.retained_bytes(), Some(third.as_slice()));
    }
    #[test]
    fn canonical_endpoint_and_exact_allowlists_refuse_ambiguity() {
        for bad in [
            "127.0.0.1",
            "::1",
            "localhost",
            "example.com",
            "http://example.onion",
            "user@example.onion",
        ] {
            assert_eq!(validate_onion(bad), Err(Error::Endpoint));
        }
        let good = route().onion;
        assert_eq!(validate_onion(&good.to_uppercase()), Err(Error::Endpoint));
        assert_eq!(
            validate_onion(&(good.clone() + ":80")),
            Err(Error::Endpoint)
        );
        assert_eq!(
            validate_onion(&format!("{}a.onion", "a".repeat(55))),
            Err(Error::Endpoint)
        );
        let mut m = manifest();
        m.routes[0].operations = vec![1, 1];
        assert_eq!(m.encode(), Err(Error::Operation));
        m.routes[0] = route();
        m.routes.push(route());
        assert_eq!(m.encode(), Err(Error::Duplicate));
        let mut other = route();
        other.alias = "provider-b".into();
        other.service_key = key(6).verifying_key().to_bytes();
        assert_eq!(
            Manifest::new(binding(), 1, ZERO, 100, 200, vec![route(), other]),
            Err(Error::Duplicate)
        );
        let mut m = manifest();
        m.routes[0].port = 0;
        assert_eq!(m.encode(), Err(Error::Endpoint));
    }
}
