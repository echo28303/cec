//! Closed, bounded, big-endian recovery-purpose framing. Only original opaque
//! checkpoint/kit/card blobs are nested. No paths, commands or executable pins.
use super::*;
use cec_wallet_keys::{DerivationVersion, Purpose};
const MAGIC: &[u8; 10] = b"CECW03RC\x00\x01";
const PORTABLE_MAGIC: &[u8; 10] = b"CECW05RB\x00\x01";
const CURRENT_MAGIC: &[u8; 10] = b"CECW05RB\x00\x03";
const MAX_IMPORT_RECEIPT: usize = 16384;
pub(crate) struct CurrentPayload {
    pub derived: Payload,
    pub imports: Vec<ImportedFactor>,
    pub personal: crate::personal_records::PersonalSnapshot,
}
pub(crate) struct ImportedFactor {
    pub receipt: cec_wallet_catalog::ImportReceipt,
    pub minimum_required_until: u64,
    pub material: Zeroizing<Vec<u8>>,
}
pub(crate) struct Payload {
    pub root: Zeroizing<[u8; 32]>,
    pub key: Zeroizing<[u8; 32]>,
    pub catalog: Expectation,
    pub recipient: [u8; 32],
    pub checkpoint: Zeroizing<Vec<u8>>,
    pub factors: Vec<Factor>,
}
pub(crate) struct Factor {
    pub path: DerivationPath,
    pub association: [u8; 32],
    pub kit: Zeroizing<Vec<u8>>,
    pub card: Zeroizing<Vec<u8>>,
}
pub(crate) fn path_bytes(path: DerivationPath) -> [u8; 40] {
    let mut b = [0; 40];
    b[..2].copy_from_slice(&path.version.as_u16().to_be_bytes());
    b[2..34].copy_from_slice(&path.network_namespace);
    b[34..38].copy_from_slice(&path.account_index.to_be_bytes());
    b[38..].copy_from_slice(&path.purpose.as_u16().to_be_bytes());
    b
}
fn blob(out: &mut Vec<u8>, bytes: &[u8], cap: usize) -> Result<()> {
    require(!bytes.is_empty() && bytes.len() <= cap)?;
    require(
        out.len()
            .checked_add(4)
            .and_then(|n| n.checked_add(bytes.len()))
            .is_some_and(|n| n <= MAX_PLAINTEXT),
    )?;
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
    Ok(())
}
pub(crate) fn encode(p: &Payload) -> Result<Zeroizing<Vec<u8>>> {
    encode_with(p, MAGIC, false)
}
#[cfg(test)]
pub(crate) fn encode_portable(p: &Payload) -> Result<Zeroizing<Vec<u8>>> {
    encode_with(p, PORTABLE_MAGIC, false)
}
fn encode_with(p: &Payload, magic: &[u8; 10], allow_empty: bool) -> Result<Zeroizing<Vec<u8>>> {
    require((allow_empty || !p.factors.is_empty()) && p.factors.len() <= MAX_ACCOUNTS)?;
    let mut out = Zeroizing::new(magic.to_vec());
    out.extend(p.recipient);
    out.extend(p.catalog.scope.wallet_id);
    out.extend(p.catalog.scope.root_ref);
    out.extend(p.catalog.generation.to_be_bytes());
    out.extend(p.catalog.digest);
    out.extend(p.root.iter());
    out.extend(p.key.iter());
    blob(
        &mut out,
        &p.checkpoint,
        cec_wallet_catalog::MAX_CHECKPOINT_CIPHERTEXT_BYTES,
    )?;
    out.extend((p.factors.len() as u16).to_be_bytes());
    let mut previous = None;
    for f in &p.factors {
        let path = path_bytes(f.path);
        require(previous.as_ref().is_none_or(|p| p < &path))?;
        previous = Some(path);
        out.extend(path);
        out.extend(f.association);
        blob(&mut out, &f.kit, MAX_KIT)?;
        blob(&mut out, &f.card, MAX_CARD)?;
    }
    require(out.len() <= MAX_PLAINTEXT)?;
    Ok(out)
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&end| end <= self.raw.len())
            .ok_or(WalletError::Artifact)?;
        let bytes = &self.raw[self.at..end];
        self.at = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    fn blob(&mut self, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        require(n > 0 && n <= cap)?;
        // Bounds checked against remaining input before allocation.
        Ok(Zeroizing::new(self.take(n)?.to_vec()))
    }
}
pub(crate) fn decode(raw: &[u8]) -> Result<Payload> {
    decode_with(raw, MAGIC, false, true).map(|(p, _)| p)
}
pub(crate) fn decode_portable(raw: &[u8]) -> Result<Payload> {
    decode_with(raw, PORTABLE_MAGIC, false, true).map(|(p, _)| p)
}
fn decode_with(
    raw: &[u8],
    magic: &[u8; 10],
    allow_empty: bool,
    eof: bool,
) -> Result<(Payload, usize)> {
    require(raw.len() <= MAX_PLAINTEXT)?;
    let mut r = Reader { raw, at: 0 };
    require(r.take(magic.len())? == magic)?;
    let recipient = r.array()?;
    let scope = cec_wallet_catalog::Scope {
        wallet_id: r.array()?,
        root_ref: r.array()?,
    };
    let catalog = Expectation {
        scope,
        generation: u64::from_be_bytes(r.array()?),
        digest: r.array()?,
    };
    let root = Zeroizing::new(r.array()?);
    let key = Zeroizing::new(r.array()?);
    let checkpoint = r.blob(cec_wallet_catalog::MAX_CHECKPOINT_CIPHERTEXT_BYTES)?;
    let count = u16::from_be_bytes(r.array()?) as usize;
    require((allow_empty || count > 0) && count <= MAX_ACCOUNTS)?;
    require(count.checked_mul(82).is_some_and(|n| n <= raw.len() - r.at))?;
    let mut factors = Vec::with_capacity(count);
    let mut previous = None;
    for _ in 0..count {
        let version = DerivationVersion::try_from(u16::from_be_bytes(r.array()?))
            .map_err(|_| WalletError::Artifact)?;
        let network_namespace = r.array()?;
        let account_index = u32::from_be_bytes(r.array()?);
        require(u16::from_be_bytes(r.array()?) == Purpose::FinancialSeed.as_u16())?;
        let path = DerivationPath {
            version,
            network_namespace,
            account_index,
            purpose: Purpose::FinancialSeed,
        };
        let order = path_bytes(path);
        require(previous.as_ref().is_none_or(|p| p < &order))?;
        previous = Some(order);
        let association = r.array()?;
        require(association != [0; 32])?;
        let kit = r.blob(MAX_KIT)?;
        let card = r.blob(MAX_CARD)?;
        factors.push(Factor {
            path,
            association,
            kit,
            card,
        });
    }
    require(!eof || r.at == raw.len())?;
    Ok((
        Payload {
            root,
            key,
            catalog,
            recipient,
            checkpoint,
            factors,
        },
        r.at,
    ))
}

/// Version dispatch is deliberately confined to FullWallet protection. Historical
/// decoders keep their positive-factor and exact-purpose checks unchanged.
pub(crate) fn portable_context(raw: &[u8]) -> Result<[u8; 32]> {
    if is_current(raw) {
        Ok(decode_current(raw)?.derived.recipient)
    } else {
        Ok(decode_portable(raw)?.recipient)
    }
}
pub(crate) fn is_current(raw: &[u8]) -> bool {
    raw.starts_with(CURRENT_MAGIC)
}
pub(crate) fn encode_current(p: &CurrentPayload) -> Result<Zeroizing<Vec<u8>>> {
    require(
        (!p.imports.is_empty() || !p.derived.factors.is_empty())
            && p.imports.len() <= MAX_IMPORTED_FACTORS,
    )?;
    let mut out = encode_with(&p.derived, CURRENT_MAGIC, true)?;
    out.extend((p.imports.len() as u16).to_be_bytes());
    let mut previous = None;
    for imported in &p.imports {
        let order = imported.receipt.command.metadata.identity.digest();
        require(previous.is_none_or(|p| p < order))?;
        previous = Some(order);
        let receipt = serde_json::to_vec(&imported.receipt).map_err(|_| WalletError::Artifact)?;
        blob(&mut out, &receipt, MAX_IMPORT_RECEIPT)?;
        out.extend(imported.minimum_required_until.to_be_bytes());
        blob(&mut out, &imported.material, MAX_IMPORTED_MATERIAL)?;
    }
    let personal = Zeroizing::new(p.personal.canonical_bytes()?);
    // Decode against independent Catalog scope before publishing any body.
    let decoded =
        crate::personal_records::PersonalSnapshot::decode(&personal, p.derived.catalog.scope)?;
    require(decoded == p.personal)?;
    blob(
        &mut out,
        &personal,
        crate::personal_records::MAX_SNAPSHOT_BYTES,
    )?;
    require(out.len() <= MAX_PLAINTEXT)?;
    Ok(out)
}
pub(crate) fn decode_current(raw: &[u8]) -> Result<CurrentPayload> {
    let (derived, at) = decode_with(raw, CURRENT_MAGIC, true, false)?;
    let mut reader = Reader { raw, at };
    let count = u16::from_be_bytes(reader.array()?) as usize;
    require((count > 0 || !derived.factors.is_empty()) && count <= MAX_IMPORTED_FACTORS)?;
    let mut imports = Vec::with_capacity(count);
    let mut previous = None;
    for _ in 0..count {
        let encoded = reader.blob(MAX_IMPORT_RECEIPT)?;
        let receipt: cec_wallet_catalog::ImportReceipt =
            serde_json::from_slice(&encoded).map_err(|_| WalletError::Artifact)?;
        // One representation and ordering, including the original immutable receipt.
        require(serde_json::to_vec(&receipt).map_err(|_| WalletError::Artifact)? == *encoded)?;
        let order = receipt.command.metadata.identity.digest();
        require(previous.is_none_or(|p| p < order))?;
        previous = Some(order);
        let minimum_required_until = u64::from_be_bytes(reader.array()?);
        let material = reader.blob(MAX_IMPORTED_MATERIAL)?;
        imports.push(ImportedFactor {
            receipt,
            minimum_required_until,
            material,
        });
    }
    let personal = reader.blob(crate::personal_records::MAX_SNAPSHOT_BYTES)?;
    let personal =
        crate::personal_records::PersonalSnapshot::decode(&personal, derived.catalog.scope)?;
    require(reader.at == raw.len())?;
    Ok(CurrentPayload {
        derived,
        imports,
        personal,
    })
}
