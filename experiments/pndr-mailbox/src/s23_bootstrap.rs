//! Typed prospective S23 owner payload. Only the local owner carrier worker may
//! seal/open these bytes. Gateways receive their individual public/config portion,
//! never the original owner factors, backend, or full scoped recovery kit.
use crate::{
    Error, Result, migration::pndr_directory as d, private_gateway as g, publication::wire as w,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const TAG: &[u8] = b"PNDRS23B\x01";
pub const RECIPIENT_TAG: &[u8] = b"PNDRS23R\x01";
pub const MAX_BYTES: usize = 32595;
pub const MAX_CONFIG: usize = 4096;
pub const PROVIDER_ALIASES: [&str; 4] =
    ["provider-sa", "provider-ra", "provider-sb", "provider-rb"];
/// Directory services A/B are selected, each serving two owner namespaces.
/// Services C/D are real enrolled standbys, with no selected transport route.
pub const DIRECTORY_PROVIDER_ALIASES: [&str; 4] =
    ["provider-sa", "provider-sb", "provider-sc", "provider-sd"];
pub const SUBMISSION_ALIAS: &str = "native-submit";
pub const HISTORY_ALIAS: &str = "native-history";
pub const DIRECTORY_ALIAS: &str = "service-directory";
pub const RECEIVING_ALIAS: &str = "receiving-bundle";

pub struct Bootstrap {
    pub engine_sha256: [u8; 32],
    pub native_service_key: [u8; 32],
    pub contact_roots: [[u8; 32]; 2],
    pub contact_generations: [u64; 2],
    original_kit: Zeroizing<Vec<u8>>,
    pub configs: Vec<g::Config>,
    pub directory: Vec<u8>,
}
pub struct OriginalInfo {
    pub sender: w::Pair,
    pub recipient: w::Pair,
    pub services: [(PathBuf, [u8; 32]); 4],
    pub enrollment: Vec<u8>,
    pub recipient_kit: Zeroizing<Vec<u8>>,
}
/// Map the two original provider domains to directory slots0/1. The four
/// namespace endpoints remain separately pinned by the original route configs.
pub fn active_directory_keys(sender: &w::Pair, recipient: &w::Pair) -> Result<[[u8; 32]; 2]> {
    sender.encode().map_err(|_| Error::Denied)?;
    recipient.encode().map_err(|_| Error::Denied)?;
    if sender.capacity != w::Capacity::S18LabV1
        || recipient.capacity != sender.capacity
        || sender.original[..128] != recipient.original[..128]
        || sender.original == recipient.original
    {
        return Err(Error::Denied);
    }
    for domain in 0..2 {
        let a = &sender.domains[domain];
        let b = &recipient.domains[domain];
        if a.key != b.key || a.service != b.service || a.service != d::service_id(&a.key) {
            return Err(Error::Denied);
        }
    }
    Ok(sender.domains.clone().map(|domain| domain.key))
}
/// Structural association after the existing directory verifier authenticates
/// the complete fixed4 roster. No availability or admission is inferred for C/D.
pub fn check_directory_association(
    roster: &d::Roster,
    sender: &w::Pair,
    recipient: &w::Pair,
) -> Result<()> {
    let active = active_directory_keys(sender, recipient)?;
    if roster.network != sender.original[..32] {
        return Err(Error::Denied);
    }
    for (slot, service) in roster.services.iter().enumerate() {
        if service.slot as usize != slot
            || service.endpoint != DIRECTORY_PROVIDER_ALIASES[slot]
            || (slot < 2 && service.public_key != active[slot])
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}
pub fn native_context(original: &[u8; 160], engine_sha256: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S23-NATIVE-HTTP-CONTEXT-v1\0");
    hash.update(&original[..128]);
    hash.update(engine_sha256);
    hash.finalize().into()
}
pub fn enrollment_identity(kit: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S23-ORIGINAL-SERVICE-KIT-v1\0");
    hash.update((kit.len() as u32).to_be_bytes());
    hash.update(kit);
    hash.finalize().into()
}
impl Bootstrap {
    pub fn new(
        engine_sha256: [u8; 32],
        native_service_key: [u8; 32],
        contact_roots: [[u8; 32]; 2],
        contact_generations: [u64; 2],
        original_kit: &[u8],
        configs: Vec<g::Config>,
        directory: Vec<u8>,
    ) -> Result<Self> {
        let value = Self {
            engine_sha256,
            native_service_key,
            contact_roots,
            contact_generations,
            original_kit: Zeroizing::new(original_kit.to_vec()),
            configs,
            directory,
        };
        value.encode()?;
        Ok(value)
    }
    pub fn original_kit(&self) -> &[u8] {
        &self.original_kit
    }
    pub fn info(&self) -> Result<OriginalInfo> {
        original_info(&self.original_kit)
    }
    /// Exact maintained PNDRS17EN1 original projection, without current state.
    pub fn original_enrollment(&self) -> Result<Vec<u8>> {
        Ok(self.info()?.enrollment)
    }
    /// Owner2 carrier payload. Shares public original route authority and only
    /// owner2's catalog/read discovery scope; no sender journal or repair grants,
    /// sender recovery backend, or full sender service kit are exported.
    pub fn recipient_payload(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let info = self.info()?;
        let config = &self.configs[0];
        let mut out = Zeroizing::new(RECIPIENT_TAG.to_vec());
        out.extend(self.engine_sha256);
        out.extend(self.native_service_key);
        for root in self.contact_roots {
            out.extend(root);
        }
        for generation in self.contact_generations {
            out.extend(generation.to_be_bytes());
        }
        for id in [
            config.binding.network,
            config.binding.context,
            config.binding.enrollment,
            config.binding.directory_key,
            config.expected_manifest_digest,
        ] {
            out.extend(id);
        }
        let socks = config
            .socks_socket
            .to_str()
            .ok_or(Error::Invalid)?
            .as_bytes();
        out.extend(
            u16::try_from(socks.len())
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
        out.extend(socks);
        out.extend(
            u32::try_from(config.handshake_timeout.as_millis())
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
        for bytes in [
            config.manifest.as_slice(),
            info.enrollment.as_slice(),
            info.recipient_kit.as_slice(),
            self.directory.as_slice(),
        ] {
            blob(&mut out, bytes)?;
        }
        if out.len() > MAX_BYTES || info.recipient_kit.len() > 4096 {
            return Err(Error::Invalid);
        }
        Ok(out)
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut out = Zeroizing::new(TAG.to_vec());
        out.extend(self.engine_sha256);
        out.extend(self.native_service_key);
        for root in self.contact_roots {
            out.extend(root);
        }
        for generation in self.contact_generations {
            out.extend(generation.to_be_bytes());
        }
        blob(&mut out, &self.original_kit)?;
        for config in &self.configs {
            blob(&mut out, &config.encode().map_err(|_| Error::Denied)?)?;
        }
        blob(&mut out, &self.directory)?;
        if out.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let mut r = Reader { raw, at: 0 };
        if r.take(TAG.len())? != TAG {
            return Err(Error::Invalid);
        }
        let engine_sha256 = r.array()?;
        let native_service_key = r.array()?;
        let contact_roots = [r.array()?, r.array()?];
        let contact_generations = [r.u64()?, r.u64()?];
        let original_kit = Zeroizing::new(r.blob(16384)?.to_vec());
        let mut configs = Vec::new();
        for _ in 0..4 {
            configs.push(g::Config::decode(r.blob(MAX_CONFIG)?).map_err(|_| Error::Denied)?);
        }
        let directory = r.blob(d::MAX_ROSTER_BYTES)?.to_vec();
        if r.at != raw.len() {
            return Err(Error::Invalid);
        }
        let value = Self {
            engine_sha256,
            native_service_key,
            contact_roots,
            contact_generations,
            original_kit,
            configs,
            directory,
        };
        if value.encode()?.as_slice() != raw {
            return Err(Error::Invalid);
        }
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.engine_sha256 == [0; 32]
            || self.native_service_key == [0; 32]
            || self.contact_roots.iter().any(|key| *key == [0; 32])
            || self.contact_roots[0] == self.contact_roots[1]
            || self.contact_generations != [1, 1]
            || self.configs.len() != 4
        {
            return Err(Error::Denied);
        }
        let info = self.info()?;
        let context = native_context(&info.sender.original, &self.engine_sha256);
        let enrollment = enrollment_identity(&self.original_kit);
        let first = &self.configs[0];
        let mut sockets = std::collections::BTreeSet::new();
        for (slot, config) in self.configs.iter().enumerate() {
            let encoded = config.encode().map_err(|_| Error::Denied)?;
            if encoded.len() > MAX_CONFIG
                || config.manifest != first.manifest
                || config.expected_manifest_digest != first.expected_manifest_digest
                || config.binding != first.binding
                || config.socks_socket != first.socks_socket
                || config.binding.network != info.sender.original[..32]
                || config.binding.context != context
                || config.binding.enrollment != enrollment
                || config.capacity != w::Capacity::S18LabV1
                || config.service_key != info.services[slot].1
                || config.listen_socket != info.services[slot].0
                || config.alias != PROVIDER_ALIASES[slot]
                || !sockets.insert(&config.listen_socket)
            {
                return Err(Error::Denied);
            }
        }
        let manifest = g::routes::Manifest::parse(&first.manifest[..first.manifest.len() - 64])
            .map_err(|_| Error::Denied)?;
        if manifest.sequence != 1 || manifest.predecessor != [0; 32] || manifest.routes.len() != 8 {
            return Err(Error::Denied);
        }
        let onion = &manifest.routes[0].onion;
        for (slot, (alias, key, role, port, operations)) in [
            (
                PROVIDER_ALIASES[0],
                info.services[0].1,
                g::routes::RouteRole::Provider,
                81,
                None,
            ),
            (
                PROVIDER_ALIASES[1],
                info.services[1].1,
                g::routes::RouteRole::Provider,
                82,
                None,
            ),
            (
                PROVIDER_ALIASES[2],
                info.services[2].1,
                g::routes::RouteRole::Provider,
                83,
                None,
            ),
            (
                PROVIDER_ALIASES[3],
                info.services[3].1,
                g::routes::RouteRole::Provider,
                84,
                None,
            ),
            (
                SUBMISSION_ALIAS,
                self.native_service_key,
                g::routes::RouteRole::Submission,
                85,
                None,
            ),
            (
                HISTORY_ALIAS,
                self.native_service_key,
                g::routes::RouteRole::PublicHistory,
                85,
                None,
            ),
            (
                RECEIVING_ALIAS,
                first.binding.directory_key,
                g::routes::RouteRole::ReceivingBundle,
                86,
                Some(&[1u16, 2][..]),
            ),
            (
                DIRECTORY_ALIAS,
                first.binding.directory_key,
                g::routes::RouteRole::Directory,
                86,
                Some(&[3u16][..]),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let route = manifest
                .routes
                .iter()
                .find(|r| r.alias == alias)
                .ok_or(Error::Denied)?;
            if route.role != role
                || route.service_key != key
                || route.onion != *onion
                || route.port != port
                || operations.is_some_and(|expected| route.operations.as_slice() != expected)
                || (slot < 4
                    && route
                        .operations
                        .iter()
                        .any(|op| g::operation_id((op >> 8) as u8, *op as u8) != Some(*op)))
            {
                return Err(Error::Denied);
            }
        }
        d::DirectoryTrust::from_retained(
            first.binding.network,
            first.binding.directory_key,
            &self.directory,
        )
        .map_err(|_| Error::Denied)?;
        if self.directory.len() < 64 {
            return Err(Error::Invalid);
        }
        let roster = d::Roster::parse(&self.directory[..self.directory.len() - 64])
            .map_err(|_| Error::Denied)?;
        check_directory_association(&roster, &info.sender, &info.recipient)?;
        for standby in &roster.services[2..] {
            if manifest.routes.iter().any(|route| {
                route.role == g::routes::RouteRole::Provider
                    && (route.service_key == standby.public_key || route.alias == standby.endpoint)
            }) {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }
}
/// Structural projection only; S19's maintained decoder independently parses
/// every capability before recovery. This pins all four endpoint/key associations
/// to the exact original kit, never to a current locator or controller map.
pub fn original_info(raw: &[u8]) -> Result<OriginalInfo> {
    if raw.len() > 16384 {
        return Err(Error::Invalid);
    }
    let mut r = Reader { raw, at: 0 };
    if r.take(10)? != b"PNDRS19SK\x01" {
        return Err(Error::Invalid);
    }
    let sender = w::Pair::parse_for_capacity(r.blob(4096)?, w::Capacity::S18LabV1)
        .map_err(|_| Error::Denied)?;
    let recipient =
        w::Pair::parse_for_capacity(r.blob(4096)?, sender.capacity).map_err(|_| Error::Denied)?;
    if sender.original[..128] != recipient.original[..128] || sender.original == recipient.original
    {
        return Err(Error::Denied);
    }
    let mut services = Vec::new();
    let mut recipient_kit = Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    let mut enrollment = b"PNDRS17EN\x01".to_vec();
    blob(
        &mut enrollment,
        &sender.encode().map_err(|_| Error::Invalid)?,
    )?;
    blob(
        &mut enrollment,
        &recipient.encode().map_err(|_| Error::Invalid)?,
    )?;
    for slot in 0..2 {
        let domain = r.array::<32>()?;
        let path = r.path()?;
        let (key, sender_row) = catalog_key(&mut r, &sender, slot, domain)?;
        r.take(444 + 2 * 370)?;
        if r.byte()? != 3 {
            return Err(Error::Invalid);
        }
        r.take(3 * 226)?;
        let count = usize::from(r.byte()?);
        if !(1..=16).contains(&count) {
            return Err(Error::Invalid);
        }
        r.take(count * 338)?;
        services.push((path, key));
        let recipient_at = r.at;
        let path = r.path()?;
        let (key, recipient_row) = catalog_key(&mut r, &recipient, slot, domain)?;
        recipient_kit.extend(&raw[recipient_at..r.at]);
        r.take(226 + 2 * 338)?;
        services.push((path, key));
        enrollment.extend(recipient_row);
        enrollment.extend(sender_row);
    }
    if r.at != raw.len() {
        return Err(Error::Invalid);
    }
    Ok(OriginalInfo {
        sender,
        recipient,
        services: services.try_into().map_err(|_| Error::Invalid)?,
        enrollment,
        recipient_kit,
    })
}
fn catalog_key(
    r: &mut Reader<'_>,
    pair: &w::Pair,
    slot: usize,
    domain: [u8; 32],
) -> Result<([u8; 32], Vec<u8>)> {
    let network = r.array::<32>()?;
    if network != pair.original[..32] {
        return Err(Error::Denied);
    }
    let key = r.array()?;
    if key != pair.domains[slot].key {
        return Err(Error::Denied);
    }
    let namespace = r.array::<32>()?;
    let catalog = r.array::<32>()?;
    let config = r.array::<32>()?;
    let account = r.array::<32>()?;
    let policy = r.array::<32>()?;
    let max_events = r.array::<8>()?;
    r.take(8 + 243 + 226)?;
    let pin = crate::protocol::Pin::new(network, key, &crate::Metrics::default())?;
    let mut row = Vec::new();
    for id in [
        &network,
        pin.service(),
        &key,
        &domain,
        &namespace,
        &account,
        &policy,
        &catalog,
        &config,
    ] {
        row.extend(id);
    }
    row.extend(max_events);
    Ok((key, row))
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
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(len).ok_or(Error::Invalid)?;
        let raw = self.raw.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(raw)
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
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = u32::from_be_bytes(self.array()?) as usize;
        if len > max {
            return Err(Error::Invalid);
        }
        self.take(len)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let path = PathBuf::from(std::str::from_utf8(self.blob(100)?).map_err(|_| Error::Invalid)?);
        if !crate::laboratory::is_s23_path(&path) {
            return Err(Error::Denied);
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn directory_pins_two_active_services_and_keeps_two_unselected_standbys() -> Result<()> {
        // Public deterministic codec/signature fixture only; no provider Store,
        // native state, owner factor, sockets or filesystem are involved.
        let keys = [11, 12, 13, 14].map(|seed| {
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
        });
        let pair = |owner: u8| {
            let mut original = [5; 160];
            original[128..].fill(owner);
            w::Pair {
                capacity: w::Capacity::S18LabV1,
                original,
                domains: std::array::from_fn(|slot| w::Domain {
                    service: d::service_id(&keys[slot]),
                    key: keys[slot],
                    enrollment: [owner + slot as u8; 32],
                }),
            }
        };
        let sender = pair(21);
        let recipient = pair(31);
        assert_eq!(
            active_directory_keys(&sender, &recipient)?,
            [keys[0], keys[1]]
        );
        let authority = SigningKey::from_bytes(&[15; 32]);
        let roster = d::Roster {
            network: [5; 32],
            directory_key: authority.verifying_key().to_bytes(),
            generation: 1,
            not_before: 100,
            expires_at: 1000,
            services: std::array::from_fn(|slot| d::Descriptor {
                slot: slot as u8,
                service: d::service_id(&keys[slot]),
                public_key: keys[slot],
                protocol: d::MAILBOX_PROTOCOL,
                suite: d::ED25519_SHA256_SUITE,
                operator: format!("local-domain-{slot}"),
                failure_domain: format!("domain-{slot}"),
                endpoint: DIRECTORY_PROVIDER_ALIASES[slot].to_owned(),
                limits: d::Limits {
                    objects: 64,
                    bytes: 1048576,
                    object_bytes: 65536,
                    catalog_records: 256,
                    control_records: 64,
                    migration_records: 64,
                    completion_objects: 8,
                    completion_bytes: 524288,
                    retention_seconds: 1000,
                },
            }),
        };
        let mut signed = roster.encode().map_err(|_| Error::Invalid)?;
        signed.extend(
            authority
                .sign(&d::signature_message(&signed).map_err(|_| Error::Invalid)?)
                .to_bytes(),
        );
        let mut trust = d::DirectoryTrust::new(roster.network, roster.directory_key)
            .map_err(|_| Error::Denied)?;
        trust.verify(&signed, 101).map_err(|_| Error::Denied)?;
        check_directory_association(&roster, &sender, &recipient)?;
        let mut changed = recipient.clone();
        changed.domains[0].key = keys[2];
        changed.domains[0].service = d::service_id(&keys[2]);
        assert!(active_directory_keys(&sender, &changed).is_err());
        // An otherwise valid roster cannot substitute standby C for active A.
        let mut changed = roster.clone();
        for (slot, key) in [(0, keys[2]), (2, keys[0])] {
            changed.services[slot].public_key = key;
            changed.services[slot].service = d::service_id(&key);
        }
        changed.encode().map_err(|_| Error::Invalid)?;
        assert!(check_directory_association(&changed, &sender, &recipient).is_err());
        let mut changed = roster;
        changed.services[2].endpoint = PROVIDER_ALIASES[1].to_owned();
        assert!(check_directory_association(&changed, &sender, &recipient).is_err());
        Ok(())
    }
}
