//! Canonical fixed-order authority-only projection. Transport metadata has no
//! representation in this grammar. Original kit/card bytes are preserved.
use super::*;
const MAGIC: &[u8; 10] = b"CECW06SA\0\x01";
pub(super) fn identity_bytes(id: ImportedIdentity) -> [u8; 160] {
    let mut raw = [0; 160];
    for (dst, src) in raw.chunks_exact_mut(32).zip([
        id.owner,
        id.network,
        id.configuration,
        id.profile,
        id.genesis,
    ]) {
        dst.copy_from_slice(&src);
    }
    raw
}
pub(super) fn encode(value: &SelectedSpending) -> Result<Zeroizing<Vec<u8>>> {
    require(
        !value.kit.is_empty()
            && value.kit.len() <= 3 * 1024 * 1024
            && !value.card.is_empty()
            && value.card.len() <= 4096,
    )?;
    let mut out = Zeroizing::new(MAGIC.to_vec());
    out.extend(value.leaf.iter());
    out.extend(identity_bytes(value.identity()));
    out.extend(value.expected.association);
    // Trust is independently cross-checked against the exact card, so only one
    // canonical representation is needed in the authority projection.
    for blob in [value.kit.as_slice(), value.card.as_slice()] {
        out.extend((blob.len() as u32).to_be_bytes());
        out.extend(blob);
    }
    require(out.len() <= MAX_AUTHORITY_BYTES)?;
    Ok(out)
}
pub(super) struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    pub fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&n| n <= self.raw.len())
            .ok_or(WalletError::Artifact)?;
        let out = &self.raw[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    fn blob(&mut self, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        require(n > 0 && n <= cap)?;
        Ok(Zeroizing::new(self.take(n)?.to_vec()))
    }
    pub fn remaining(&self) -> &'a [u8] {
        &self.raw[self.at..]
    }
}
pub(super) fn decode(raw: &[u8]) -> Result<SelectedSpending> {
    require(raw.len() <= MAX_AUTHORITY_BYTES)?;
    let mut r = Reader::new(raw);
    require(r.take(10)? == MAGIC)?;
    let leaf = Zeroizing::new(r.array()?);
    let expected = ExpectedKitAccount {
        owner: r.array()?,
        network: r.array()?,
        config: r.array()?,
        profile: r.array()?,
        genesis: r.array()?,
        association: r.array()?,
    };
    let kit = r.blob(3 * 1024 * 1024)?;
    let card = r.blob(4096)?;
    require(r.remaining().is_empty())?;
    let trust = parse_card(&card)?;
    Ok(SelectedSpending {
        leaf,
        expected,
        trust,
        kit,
        card,
        digest: [0; 32],
    })
}
