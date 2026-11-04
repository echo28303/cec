//! Document 05 wire primitives; no Serde/bincode in signed binary encodings.
use crate::{Error, Id, Result};
use sha2::{Digest, Sha256};

pub const HEADER_SIZE: usize = 115;
pub const VOTE_STATEMENT_SIZE: usize = 148;
pub const TAGS: &[&str] = &[
    "NETWORK",
    "BOOT",
    "GENESIS",
    "CONFIG",
    "PROFILE",
    "WALLET-AUTH",
    "GENESIS-AUTH",
    "TX-ID",
    #[cfg(feature = "pndr-ledger-candidate")]
    "PNDR-PUBLIC-TXID-v1",
    "HISTORY",
    "NAM-HISTORY",
    "NAM-STATE-v1",
    "CEC-DPOS-STATE-v1",
    "STATE",
    "KEY-POSSESSION",
    "SWAP-CONTROL-v1",
    "SWAP-TIMED-STATE-v1",
    "SWAP-PUBLIC-INDEX-v1",
];

pub fn hash(tag: &str, fields: &[&[u8]]) -> Result<Id> {
    if !TAGS.contains(&tag) || fields.len() > u16::MAX as usize {
        return Err(Error::Malformed);
    }
    let mut h = Sha256::new();
    h.update(b"CEC\0");
    h.update((tag.len() as u16).to_le_bytes());
    h.update(tag.as_bytes());
    h.update((fields.len() as u16).to_le_bytes());
    for field in fields {
        h.update(
            u64::try_from(field.len())
                .map_err(|_| Error::LimitExceeded)?
                .to_le_bytes(),
        );
        h.update(field);
    }
    Ok(h.finalize().into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub network: Id,
    pub config: Id,
    pub profile: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Phase {
    Reserve = 1,
    Publish = 2,
    Recover = 3,
    ConditionalPublish = 4,
}

impl TryFrom<u8> for Phase {
    type Error = Error;
    fn try_from(n: u8) -> Result<Self> {
        match n {
            1 => Ok(Self::Reserve),
            2 => Ok(Self::Publish),
            3 => Ok(Self::Recover),
            4 => Ok(Self::ConditionalPublish),
            _ => Err(Error::Malformed),
        }
    }
}

impl Context {
    pub fn header(&self, fee: u64) -> [u8; HEADER_SIZE] {
        let mut out = [0; HEADER_SIZE];
        out[2..34].copy_from_slice(&self.network);
        out[34..66].copy_from_slice(&self.config);
        out[66..98].copy_from_slice(&self.profile);
        out[106..114].copy_from_slice(&fee.to_le_bytes());
        out[114] = 1;
        out
    }

    /// Consumes only the header; the native adapter owns bounded body decoding.
    pub fn check_header(&self, reader: &mut Reader<'_>, fee: u64) -> Result<()> {
        self.check_header_for(reader, fee, 1)
    }
    pub fn check_header_for(&self, reader: &mut Reader<'_>, fee: u64, kind: u8) -> Result<()> {
        if !matches!(kind, 1 | 2) {
            return Err(Error::Malformed);
        }
        if reader.u16()? != 0 {
            return Err(Error::Malformed);
        }
        if reader.fixed::<32>()? != self.network || reader.fixed::<32>()? != self.config {
            return Err(Error::WrongNetwork);
        }
        if reader.fixed::<32>()? != self.profile {
            return Err(Error::WrongProfile);
        }
        if reader.u64()? != 0 {
            return Err(Error::WrongEpoch);
        }
        if reader.u64()? != fee {
            return Err(Error::InvalidFee);
        }
        if reader.u8()? != kind {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    pub fn statement(&self, phase: Phase, tx: Id) -> [u8; VOTE_STATEMENT_SIZE] {
        let mut out = [0; VOTE_STATEMENT_SIZE];
        out[..9].copy_from_slice(b"CEC-VOTE\0");
        out[11] = phase as u8;
        out[12..44].copy_from_slice(&self.network);
        out[44..76].copy_from_slice(&self.config);
        out[76..108].copy_from_slice(&self.profile);
        out[116..148].copy_from_slice(&tx);
        out
    }
}

/// Borrowed bounded decoder. Length fields never cause an allocation.
pub struct Reader<'a> {
    rest: &'a [u8],
}
impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8], max: usize) -> Result<Self> {
        if input.len() > max {
            return Err(Error::LimitExceeded);
        }
        Ok(Self { rest: input })
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.rest.len() {
            return Err(Error::Malformed);
        }
        let (value, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(value)
    }
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.fixed()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.fixed()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.fixed()?))
    }
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::LimitExceeded);
        }
        self.take(n)
    }
    pub fn finish(self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

pub fn put_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(value.len())
            .map_err(|_| Error::LimitExceeded)?
            .to_le_bytes(),
    );
    out.extend(value);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    pub message_type: u8,
    pub request_id: [u8; 16],
    pub body: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Parse a complete length-framed packet. Stream readers must enforce the
    /// same bound on the prefix before reading/allocating the payload.
    pub fn decode(raw: &'a [u8], context: &Context, max_frame: usize) -> Result<Self> {
        let mut outer = Reader::new(raw, max_frame.checked_add(4).ok_or(Error::LimitExceeded)?)?;
        let payload = outer.bytes(max_frame)?;
        outer.finish()?;
        let mut r = Reader::new(payload, max_frame)?;
        if r.u16()? != 0 {
            return Err(Error::Malformed);
        }
        let message_type = r.u8()?;
        if !(1..=16).contains(&message_type) {
            return Err(Error::Malformed);
        }
        if r.fixed::<32>()? != context.network || r.fixed::<32>()? != context.config {
            return Err(Error::WrongNetwork);
        }
        let request_id = r.fixed()?;
        Ok(Self {
            message_type,
            request_id,
            body: r.rest,
        })
    }
}
