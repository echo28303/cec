//! Current NAM monetary proofs, supply reducer and authenticated initialization.
//! Parsing and authorization convey no monetary verification/ledger eligibility.
//! The common runtime joins checked effects; default network admission stays off.
pub mod amount;
mod circuit;
#[cfg(test)]
mod constraint_tests;
pub mod dpos;
pub mod fee_selection;
pub mod fees;
pub mod genesis;
pub mod genesis_partition;
pub mod genesis_publication;
pub mod vesting;
pub mod note;
pub mod operation;
pub mod private;
pub mod proof;
pub mod registry;
pub mod supply;
pub mod swap;

pub type Id = [u8; 32];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Encoding,
    Bounds,
    Context,
    Shape,
    Authorization,
    Overflow,
    Proof,
    Artifact,
}
impl std::fmt::Display for Reject {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "NAM_{self:?}")
    }
}
impl std::error::Error for Reject {}
pub type Result<T> = std::result::Result<T, Reject>;

/// Length framing is part of the hash: concatenations cannot alias.
pub fn digest(domain: &[u8], parts: &[&[u8]]) -> Id {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_le_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.offset.checked_add(N).ok_or(Reject::Bounds)?;
        let out = self
            .bytes
            .get(self.offset..end)
            .ok_or(Reject::Encoding)?
            .try_into()
            .map_err(|_| Reject::Encoding)?;
        self.offset = end;
        Ok(out)
    }
    pub(crate) fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub(crate) fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.array()?))
    }
    pub(crate) fn bytes(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Reject::Bounds);
        }
        let end = self.offset.checked_add(n).ok_or(Reject::Bounds)?;
        let out = self
            .bytes
            .get(self.offset..end)
            .ok_or(Reject::Encoding)?
            .to_vec();
        self.offset = end;
        Ok(out)
    }
    pub(crate) fn end(&self) -> Result<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(Reject::Encoding)
        }
    }
}
pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| Reject::Bounds)?;
    out.extend(n.to_le_bytes());
    out.extend(bytes);
    Ok(())
}
