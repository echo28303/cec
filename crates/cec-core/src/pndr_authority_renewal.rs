//! Same-root transport lifetime renewal DATA. Original enrollment remains the
//! trust anchor; these records confer no writer, funding or payment authority.
use super::{pndr_directory as directory, pndr_private_routes as routes};

pub const MAX_BYTES: usize =
    64 * (routes::MAX_MANIFEST_BYTES + 4) + directory::MAX_ROSTER_BYTES + 32;
const TAG: &[u8] = b"PNDRAUTH\x01";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub chain: Vec<Vec<u8>>,
    pub directory: Vec<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Routes,
    Directory,
    Policy,
    Floor,
}
pub type Result<T> = std::result::Result<T, Error>;
impl Bundle {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.chain.is_empty()
            || self.chain.len() > 64
            || self.directory.len() > directory::MAX_ROSTER_BYTES
        {
            return Err(Error::Encoding);
        }
        let mut out = TAG.to_vec();
        out.push(self.chain.len() as u8);
        for (index, raw) in self
            .chain
            .iter()
            .chain(std::iter::once(&self.directory))
            .enumerate()
        {
            if raw.len() < 64
                || raw.len()
                    > (if index == self.chain.len() {
                        directory::MAX_ROSTER_BYTES
                    } else {
                        routes::MAX_MANIFEST_BYTES
                    })
            {
                return Err(Error::Encoding);
            }
            out.extend((raw.len() as u32).to_be_bytes());
            out.extend(raw);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_BYTES || !raw.starts_with(TAG) {
            return Err(Error::Encoding);
        }
        let count = *raw.get(TAG.len()).ok_or(Error::Encoding)? as usize;
        if count == 0 || count > 64 {
            return Err(Error::Encoding);
        }
        let mut at = TAG.len() + 1;
        let mut parts = Vec::new();
        for _ in 0..=count {
            let n = u32::from_be_bytes(
                raw.get(at..at + 4)
                    .ok_or(Error::Encoding)?
                    .try_into()
                    .map_err(|_| Error::Encoding)?,
            ) as usize;
            at += 4;
            let end = at.checked_add(n).ok_or(Error::Encoding)?;
            parts.push(raw.get(at..end).ok_or(Error::Encoding)?.to_vec());
            at = end;
        }
        if at != raw.len() {
            return Err(Error::Encoding);
        }
        let value = Self {
            directory: parts.pop().ok_or(Error::Encoding)?,
            chain: parts,
        };
        if value.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    pub fn terminal(&self) -> Result<&[u8]> {
        self.chain.last().map(Vec::as_slice).ok_or(Error::Encoding)
    }
}
fn manifest(raw: &[u8]) -> Result<routes::Manifest> {
    routes::Manifest::parse(
        raw.get(..raw.len().checked_sub(64).ok_or(Error::Encoding)?)
            .ok_or(Error::Encoding)?,
    )
    .map_err(|_| Error::Routes)
}
fn roster(raw: &[u8]) -> Result<directory::Roster> {
    directory::Roster::parse(
        raw.get(..raw.len().checked_sub(64).ok_or(Error::Encoding)?)
            .ok_or(Error::Encoding)?,
    )
    .map_err(|_| Error::Directory)
}
/// Authenticate original DATA without treating its historical time window as a
/// current capability. Only the dedicated metadata bootstrap may use its address.
pub fn original(binding: &routes::Binding, route: &[u8], dir: &[u8]) -> Result<()> {
    routes::Trust::from_retained(binding.clone(), route).map_err(|_| Error::Routes)?;
    directory::DirectoryTrust::from_retained(binding.network, binding.directory_key, dir)
        .map_err(|_| Error::Directory)?;
    let m = manifest(route)?;
    if m.sequence != 1 || m.predecessor != [0; 32] || roster(dir)?.generation != 1 {
        return Err(Error::Policy);
    }
    Ok(())
}
/// Validate a full rooted chain and independently retained roster floor. Failure
/// mutates nothing. Persist the exact candidate before selecting either member.
pub fn check(
    binding: &routes::Binding,
    route: &[u8],
    dir: &[u8],
    retained: Option<&Bundle>,
    candidate: &Bundle,
    now: u64,
) -> Result<()> {
    let (mut rt, current_d) = authenticate_bundle(binding, route, dir, candidate)?;
    rt.verify(candidate.terminal()?, now)
        .map_err(|_| Error::Routes)?;
    let floor_d = if let Some(old) = retained {
        // Authenticate retained history including expired ancestry. Never trust a
        // controller-created floor flag. Authenticate expired DATA without a
        // synthetic time; enforce exact prefix and monotonic directory grammar.
        authenticate_bundle(binding, route, dir, old)?;
        if candidate.chain.len() < old.chain.len()
            || candidate.chain[..old.chain.len()] != old.chain
        {
            return Err(Error::Floor);
        }
        if candidate.chain.len() > old.chain.len()
            && current_d.generation <= roster(&old.directory)?.generation
        {
            return Err(Error::Floor);
        }
        &old.directory
    } else {
        dir
    };
    let mut dt =
        directory::DirectoryTrust::from_retained(binding.network, binding.directory_key, floor_d)
            .map_err(|_| Error::Directory)?;
    dt.verify(&candidate.directory, now)
        .map_err(|_| Error::Directory)?;
    Ok(())
}

fn authenticate_bundle(
    binding: &routes::Binding,
    route: &[u8],
    dir: &[u8],
    candidate: &Bundle,
) -> Result<(routes::Trust, directory::Roster)> {
    original(binding, route, dir)?;
    candidate.encode()?;
    if candidate.chain.first().map(Vec::as_slice) != Some(route) {
        return Err(Error::Policy);
    }
    let old_m = manifest(route)?;
    let old_d = roster(dir)?;
    for (index, raw) in candidate.chain.iter().enumerate() {
        let value = manifest(raw)?;
        if value.sequence != index as u64 + 1 || value.routes != old_m.routes {
            return Err(Error::Policy);
        }
    }
    let rt = routes::Trust::from_original_chain(
        binding.clone(),
        &candidate
            .chain
            .iter()
            .map(Vec::as_slice)
            .collect::<Vec<_>>(),
    )
    .map_err(|_| Error::Routes)?;
    let terminal = manifest(candidate.terminal()?)?;
    directory::DirectoryTrust::from_retained(
        binding.network,
        binding.directory_key,
        &candidate.directory,
    )
    .map_err(|_| Error::Directory)?;
    let current_d = roster(&candidate.directory)?;
    let original_pair = candidate.chain.len() == 1 && candidate.directory == dir;
    if current_d.services != old_d.services
        || (!original_pair
            && (candidate.chain.len() == 1
                || current_d.not_before != terminal.not_before
                || current_d.expires_at != terminal.expires_at
                || terminal
                    .expires_at
                    .checked_sub(terminal.not_before)
                    .is_none_or(|life| life > directory::MAX_DIRECTORY_LIFETIME_SECONDS)))
    {
        return Err(Error::Policy);
    }
    Ok((rt, current_d))
}

/// Create a same-root successor using an explicitly supplied original issuer.
/// Callers must stage the returned bytes once and reuse them after interruption.
pub fn issue(
    binding: &routes::Binding,
    route: &[u8],
    dir: &[u8],
    retained: Option<&Bundle>,
    issuer: &ed25519_dalek::SigningKey,
    now: u64,
    lifetime: u64,
) -> Result<Bundle> {
    use ed25519_dalek::Signer;
    if issuer.verifying_key().to_bytes() != binding.directory_key
        || lifetime == 0
        || lifetime > directory::MAX_DIRECTORY_LIFETIME_SECONDS
    {
        return Err(Error::Policy);
    }
    let mut bundle = retained.cloned().unwrap_or(Bundle {
        chain: vec![route.to_vec()],
        directory: dir.to_vec(),
    });
    let raw = bundle.terminal()?;
    let mut m = manifest(raw)?;
    if retained.is_some() {
        authenticate_bundle(binding, route, dir, &bundle)?;
    } else {
        original(binding, route, dir)?;
    }
    let mut d = roster(&bundle.directory)?;
    m.predecessor = routes::signed_digest(raw).map_err(|_| Error::Routes)?;
    m.sequence = m.sequence.checked_add(1).ok_or(Error::Policy)?;
    d.generation = d.generation.checked_add(1).ok_or(Error::Policy)?;
    m.not_before = now;
    m.expires_at = now.checked_add(lifetime).ok_or(Error::Policy)?;
    d.not_before = now;
    d.expires_at = m.expires_at;
    let mut signed = m.encode().map_err(|_| Error::Routes)?;
    let signature = issuer.sign(&routes::signature_message(&signed).map_err(|_| Error::Routes)?);
    signed.extend(signature.to_bytes());
    bundle.chain.push(signed);
    let mut signed = d.encode().map_err(|_| Error::Directory)?;
    let signature =
        issuer.sign(&directory::signature_message(&signed).map_err(|_| Error::Directory)?);
    signed.extend(signature.to_bytes());
    bundle.directory = signed;
    check(binding, route, dir, retained, &bundle, now)?;
    Ok(bundle)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    pub(crate) fn fixture() -> (routes::Binding, Vec<u8>, Vec<u8>) {
        let binding =
            routes::Binding::new([7; 32], [8; 32], [9; 32], key(1).verifying_key().to_bytes())
                .unwrap();
        let onion = format!("{}d.onion", "a".repeat(55));
        let route = routes::Route::new(
            routes::RouteRole::Directory,
            binding.directory_key,
            "service-directory".into(),
            onion,
            86,
            vec![3],
        )
        .unwrap();
        let m = routes::Manifest::new(binding.clone(), 1, [0; 32], 100, 200, vec![route]).unwrap();
        let mut signed = m.encode().unwrap();
        let sig = key(1).sign(&routes::signature_message(&signed).unwrap());
        signed.extend(sig.to_bytes());
        let d = directory::Roster {
            network: binding.network,
            directory_key: binding.directory_key,
            generation: 1,
            not_before: 100,
            expires_at: 200,
            services: std::array::from_fn(|slot| {
                let public_key = key(slot as u8 + 2).verifying_key().to_bytes();
                directory::Descriptor {
                    slot: slot as u8,
                    service: directory::service_id(&public_key),
                    public_key,
                    protocol: directory::MAILBOX_PROTOCOL,
                    suite: directory::ED25519_SHA256_SUITE,
                    operator: "laboratory".into(),
                    failure_domain: format!("domain-{slot}"),
                    endpoint: format!("provider-{slot}"),
                    limits: directory::Limits {
                        objects: 64,
                        bytes: 262144,
                        object_bytes: 65536,
                        catalog_records: 128,
                        control_records: 64,
                        migration_records: 32,
                        completion_objects: 16,
                        completion_bytes: 65536,
                        retention_seconds: 3600,
                    },
                }
            }),
        };
        let mut dir = d.encode().unwrap();
        let sig = key(1).sign(&directory::signature_message(&dir).unwrap());
        dir.extend(sig.to_bytes());
        (binding, signed, dir)
    }
    #[test]
    fn expired_original_renewal_retained_floor_and_policy_negatives() {
        let (b, r, d) = fixture();
        let mut legacy = routes::Trust::new(b.clone()).unwrap();
        assert!(legacy.verify(&r, 250).is_err());
        let first = issue(&b, &r, &d, None, &key(1), 250, 100).unwrap();
        check(&b, &r, &d, None, &first, 250).unwrap();
        let reopened = Bundle::decode(&first.encode().unwrap()).unwrap();
        let second = issue(&b, &r, &d, Some(&reopened), &key(1), 300, 100).unwrap();
        check(&b, &r, &d, Some(&reopened), &second, 300).unwrap();
        assert!(check(&b, &r, &d, Some(&second), &first, 300).is_err());
        let fork = issue(&b, &r, &d, None, &key(1), 251, 100).unwrap();
        assert!(check(&b, &r, &d, Some(&first), &fork, 300).is_err());
        assert!(issue(&b, &r, &d, None, &key(9), 250, 100).is_err());
        assert!(issue(&b, &r, &d, None, &key(1), 250, 86401).is_err());
        assert!(check(&b, &r, &d, None, &first, 249).is_err());
        assert!(check(&b, &r, &d, None, &first, 350).is_err());
        let mut foreign = b.clone();
        foreign.context = [10; 32];
        assert!(check(&foreign, &r, &d, None, &first, 250).is_err());
        let mut changed = second.clone();
        let mut m = manifest(changed.chain.last().unwrap()).unwrap();
        m.routes[0].port = 87;
        let mut raw = m.encode().unwrap();
        let sig = key(1).sign(&routes::signature_message(&raw).unwrap());
        raw.extend(sig.to_bytes());
        *changed.chain.last_mut().unwrap() = raw;
        assert_eq!(
            check(&b, &r, &d, Some(&first), &changed, 300),
            Err(Error::Policy)
        );
        let mut tamper = first.clone();
        *tamper.directory.last_mut().unwrap() ^= 1;
        assert!(check(&b, &r, &d, None, &tamper, 250).is_err());
        assert_eq!(reopened, first);
        // The original route and roster retain their independent historical
        // format windows; only newly coordinated terminal metadata is aligned.
        let mut m = manifest(&r).unwrap();
        m.expires_at = m.not_before + routes::MAX_LIFETIME_SECONDS;
        let mut long_route = m.encode().unwrap();
        let sig = key(1).sign(&routes::signature_message(&long_route).unwrap());
        long_route.extend(sig.to_bytes());
        assert!(issue(&b, &long_route, &d, None, &key(1), 250, 100).is_ok());
    }
}
