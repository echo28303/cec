//! Original-kit replacement bindings shared by restore and the owner runtime.
//! A selected directory or copied payload is DATA until the original enrollment,
//! complete migration ancestry, native replay and real owner FENCE agree.
use crate::{Result, WalletError, pndr_send_protection as protection};
use cec_core::{
    pndr_arrangement::{AnchorProof, Arrangement, Enrollment, NativeAnchor},
    pndr_directory::DirectoryTrust,
    pndr_publication::Pair,
};
use std::path::Path;
use zeroize::Zeroizing;

pub(crate) const MAX_BOOTSTRAP: usize = 262_144;
const BOOTSTRAP: &[u8] = b"PNDRS30BOOT\x01";
const DISCOVERY: &[u8] = b"PNDRS30DISC\x01";
const NAMES: [&[u8]; 5] = [b"q/s", b"p/r", b"q/r", b"r/s", b"p/s"];

fn checked<T>(r: std::result::Result<T, impl Sized>) -> Result<T> {
    r.map_err(|_| WalletError::RecoveryGuarded)
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(WalletError::Limit)?;
        let bytes = self.raw.get(self.at..end).ok_or(WalletError::Artifact)?;
        self.at = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n == 0 || n > maximum {
            return Err(WalletError::Limit);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(WalletError::Artifact)
        }
    }
}
struct Catalog {
    failure: [u8; 32],
    network: [u8; 32],
    key: [u8; 32],
    namespace: [u8; 32],
    catalog: [u8; 32],
    config: [u8; 32],
    account: [u8; 32],
    policy: [u8; 32],
    max_events: u64,
}
struct Scope<'a> {
    enrollment: Enrollment,
    directory: &'a [u8],
    catalogs: [Catalog; 4],
}
struct Bootstrap<'a> {
    primary: usize,
    scopes: [Scope<'a>; 5],
}
fn bootstrap(raw: &[u8]) -> Result<Bootstrap<'_>> {
    if raw.len() > MAX_BOOTSTRAP {
        return Err(WalletError::Limit);
    }
    let mut r = Reader { raw, at: 0 };
    if r.take(BOOTSTRAP.len())? != BOOTSTRAP {
        return Err(WalletError::Artifact);
    }
    let primary = checked(Enrollment::parse(r.blob(4096)?))?;
    // Exact original home-service credentials, authenticated by the kit.
    r.blob(16_384)?;
    if r.take(1)? != [5] {
        return Err(WalletError::Artifact);
    }
    let mut scopes = Vec::new();
    for name in NAMES {
        if r.blob(32)? != name {
            return Err(WalletError::Artifact);
        }
        let enrollment = checked(Enrollment::parse(r.blob(4096)?))?;
        if enrollment.original[..128] != primary.original[..128]
            || enrollment.capacity != primary.capacity
            || enrollment.retention_until != primary.retention_until
        {
            return Err(WalletError::Network);
        }
        let directory = r.blob(4096)?;
        let mut catalogs = Vec::new();
        for slot in 0..4 {
            let failure = r.array()?;
            let service = r.blob(16_384)?;
            let mut s = Reader {
                raw: service,
                at: 0,
            };
            let endpoint = std::str::from_utf8(s.blob(1000)?).map_err(|_| WalletError::Artifact)?;
            if !Path::new(endpoint).is_absolute() || failure == [0; 32] {
                return Err(WalletError::Artifact);
            }
            let catalog = Catalog {
                failure,
                network: s.array()?,
                key: s.array()?,
                namespace: s.array()?,
                catalog: s.array()?,
                config: s.array()?,
                account: s.array()?,
                policy: s.array()?,
                max_events: u64::from_be_bytes(s.array()?),
            };
            if catalog.network != enrollment.network
                || catalog.key != enrollment.domains[slot].key
                || catalog.namespace != enrollment.namespaces[slot]
                || catalog.max_events == 0
                || catalog.max_events > enrollment.capacity.max_catalog_events() as u64
                || [
                    catalog.catalog,
                    catalog.config,
                    catalog.account,
                    catalog.policy,
                ]
                .contains(&[0; 32])
            {
                return Err(WalletError::Network);
            }
            // The maintained service reader authenticates the remaining scoped
            // capabilities. They remain part of the original kit commitment.
            if service.len() <= s.at {
                return Err(WalletError::Artifact);
            }
            r.blob(16_384)?;
            let projection = r.blob(65_536)?;
            let tag: &[u8] = if enrollment == primary {
                b"PNDRS30CF1"
            } else {
                b"PNDRS30BF1"
            };
            if !projection.starts_with(tag) {
                return Err(WalletError::Artifact);
            }
            catalogs.push(catalog);
        }
        if catalogs
            .iter()
            .enumerate()
            .any(|(i, a)| catalogs[..i].iter().any(|b| a.failure == b.failure))
        {
            return Err(WalletError::Network);
        }
        scopes.push(Scope {
            enrollment,
            directory,
            catalogs: catalogs.try_into().map_err(|_| WalletError::Artifact)?,
        });
    }
    r.end()?;
    let primary_index = [0, 3]
        .into_iter()
        .find(|i| scopes[*i].enrollment == primary)
        .ok_or(WalletError::Network)?;
    let incoming = if primary_index == 0 { 1 } else { 2 };
    if scopes[incoming].enrollment.original != primary.original {
        return Err(WalletError::Network);
    }
    Ok(Bootstrap {
        primary: primary_index,
        scopes: scopes.try_into().map_err(|_| WalletError::Artifact)?,
    })
}

pub(crate) fn check_original(raw: &[u8], pair: &Pair, required_until: u64) -> Result<()> {
    let b = bootstrap(raw)?;
    let e = &b.scopes[b.primary].enrollment;
    if checked(checked(Arrangement::genesis(e))?.pair(e))? != *pair
        || e.retention_until < required_until
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

fn encode_catalog(out: &mut Vec<u8>, c: &Catalog, service: [u8; 32]) {
    for id in [
        c.network,
        service,
        c.key,
        c.failure,
        c.namespace,
        c.account,
        c.policy,
        c.catalog,
        c.config,
    ] {
        out.extend(id);
    }
    out.extend(c.max_events.to_be_bytes());
}
fn blob(out: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(raw.len())
            .map_err(|_| WalletError::Limit)?
            .to_be_bytes(),
    );
    out.extend(raw);
    Ok(())
}
fn outgoing(b: &Bootstrap<'_>, pairs: [&Pair; 2]) -> Result<Vec<u8>> {
    let mut out = b"PNDRS17EN\x01".to_vec();
    for pair in pairs {
        blob(&mut out, &checked(pair.encode())?)?;
    }
    for domain in 0..2 {
        for (index, pair) in [(2, pairs[1]), (b.primary, pairs[0])] {
            let scope = &b.scopes[index];
            let slot = scope
                .enrollment
                .domains
                .iter()
                .position(|d| *d == pair.domains[domain])
                .ok_or(WalletError::Network)?;
            encode_catalog(
                &mut out,
                &scope.catalogs[slot],
                pair.domains[domain].service,
            );
        }
    }
    Ok(out)
}

pub(crate) struct SelectedArrangement {
    pub anchor: NativeAnchor,
    pub enrollment: Vec<u8>,
    /// Original outgoing contact references remain tied to the saved grants.
    pub original_enrollment: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Authenticate the frozen selected arrangement, including every service scope
/// used by incoming recovery and onward release, against original kit material.
pub(crate) fn decode_selection(
    original_bootstrap: &[u8],
    raw: &[u8],
    now: u64,
    discovery: bool,
) -> Result<(SelectedArrangement, Option<Vec<u8>>)> {
    let b = bootstrap(original_bootstrap)?;
    let mut r = Reader { raw, at: 0 };
    if r.take(DISCOVERY.len())? != DISCOVERY {
        return Err(WalletError::Artifact);
    }
    let primary_proof = r
        .blob(cec_core::pndr_arrangement::MAX_PROOF_BYTES)?
        .to_vec();
    let enrollment = r.blob(16_384)?.to_vec();
    if r.take(1)? != [4] {
        return Err(WalletError::Artifact);
    }
    let mut proofs: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::new());
    proofs[b.primary] = primary_proof.clone();
    for (i, name) in NAMES.iter().enumerate().filter(|(i, _)| *i != b.primary) {
        if r.blob(32)? != *name {
            return Err(WalletError::Artifact);
        }
        proofs[i] = r
            .blob(cec_core::pndr_arrangement::MAX_PROOF_BYTES)?
            .to_vec();
    }
    let objects = if discovery {
        Some(
            r.blob(
                if b.scopes[b.primary].enrollment.capacity
                    == cec_core::pndr_publication::Capacity::S28LocalV1
                {
                    cec_core::pndr_publication::S28Local::MAX_INVENTORY_BYTES
                } else {
                    b.scopes[b.primary].enrollment.capacity.max_body()
                },
            )?
            .to_vec(),
        )
    } else {
        None
    };
    r.end()?;
    let mut anchors = Vec::new();
    for (scope, raw) in b.scopes.iter().zip(proofs) {
        let proof = checked(AnchorProof::parse(&raw))?;
        // This finite original bootstrap preauthorizes one directory. A later
        // roster is not silently installed without its retained floor contract.
        if proof.directory != scope.directory {
            return Err(WalletError::JournalRollback);
        }
        let mut trust = checked(DirectoryTrust::from_retained(
            scope.enrollment.network,
            scope.enrollment.directory_key,
            scope.directory,
        ))?;
        let anchor = checked(proof.verify(&scope.enrollment, &mut trust, now))?;
        checked(anchor.activation_state())?;
        anchors.push(anchor);
    }
    let expected = outgoing(&b, [anchors[b.primary].pair(), anchors[2].pair()])?;
    if expected != enrollment {
        return Err(WalletError::Network);
    }
    // Two different service identities are checked by Pair. All closure scopes
    // must use the same independently enrolled selected physical provider pair.
    for anchor in &anchors[1..] {
        for domain in 0..2 {
            if anchor.pair().domains[domain].service != anchors[0].pair().domains[domain].service {
                return Err(WalletError::Network);
            }
        }
    }
    let original_sender = checked(
        checked(Arrangement::genesis(&b.scopes[b.primary].enrollment))?
            .pair(&b.scopes[b.primary].enrollment),
    )?;
    let original_recipient = checked(
        checked(Arrangement::genesis(&b.scopes[2].enrollment))?.pair(&b.scopes[2].enrollment),
    )?;
    let original_enrollment = outgoing(&b, [&original_sender, &original_recipient])?;
    Ok((
        SelectedArrangement {
            anchor: anchors.remove(b.primary),
            enrollment,
            original_enrollment,
            proof: primary_proof,
        },
        objects,
    ))
}

pub(crate) fn selection(
    bootstrap_path: &Path,
    endpoint: &Path,
    clock: &Path,
) -> Result<SelectedArrangement> {
    let original = Zeroizing::new(crate::secret_store::read_private(
        bootstrap_path,
        MAX_BOOTSTRAP,
    )?);
    let b = bootstrap(&original)?;
    let now = u64::from_be_bytes(
        crate::secret_store::read_private(clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    let raw = Zeroizing::new(checked(protection::coordinator_request_for_capacity(
        endpoint,
        42,
        &[],
        b.scopes[b.primary].enrollment.capacity,
    ))?);
    Ok(decode_selection(&original, &raw, now, false)?.0)
}
