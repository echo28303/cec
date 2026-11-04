//! Current conditional fee publication and native group framing. Parsing these
//! values authenticates nothing; callers verify funds, live exclusion and authority.
use crate::{
    Error, Id, Result,
    certificate::VerifiedCertificate,
    wire::{Phase, Reader, put_bytes},
};

pub const MAX_CONTRIBUTIONS: usize = cec_nam::fees::MAX_CONTRIBUTIONS;
pub const MAX_PAYMENT_BYTES: usize = 131_072;
pub const MAX_CERTIFICATE_BYTES: usize = cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES;
pub const MAX_GROUP_BYTES: usize = 2 * 1024 * 1024;
const GROUP_MAGIC: &[u8] = b"CEC-NAM-FEE-GROUP\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConditionalBinding {
    pub context: Id,
    pub target: Id,
    pub contribution: Id,
    pub exclusion: Id,
    pub slot: u8,
}
impl ConditionalBinding {
    pub const SIZE: usize = 129;
    pub fn check(&self) -> Result<()> {
        if self.slot as usize >= MAX_CONTRIBUTIONS
            || self.target == self.contribution
            || [self.context, self.target, self.contribution, self.exclusion].contains(&[0; 32])
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
    /// Exact selected conditional statement, independent of the allocation slot.
    pub fn conditional_id(&self) -> Result<Id> {
        self.check()?;
        Ok(cec_nam::digest(
            b"CEC-NAM-conditional-publish",
            &[
                &self.context,
                &self.target,
                &self.contribution,
                &self.exclusion,
            ],
        ))
    }
    /// The quorum votes on this slot-bound statement under ConditionalPublish,
    /// never on the contribution ID under ordinary Publish.
    pub fn statement_id(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC-NAM-conditional-slot",
            &[&self.conditional_id()?, &[self.slot]],
        ))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(Self::SIZE);
        for value in [self.context, self.target, self.contribution, self.exclusion] {
            out.extend(value);
        }
        out.push(self.slot);
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, Self::SIZE)?;
        let value = Self {
            context: r.fixed()?,
            target: r.fixed()?,
            contribution: r.fixed()?,
            exclusion: r.fixed()?,
            slot: r.u8()?,
        };
        r.finish()?;
        value.check()?;
        Ok(value)
    }
    pub fn matches(&self, certificate: &VerifiedCertificate) -> bool {
        certificate.phase() == Phase::ConditionalPublish
            && self.statement_id().ok() == Some(certificate.tx_id())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalEntry {
    pub payment: Vec<u8>,
    pub binding: ConditionalBinding,
    pub certificate: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeGroup {
    pub target: Vec<u8>,
    pub reserve: Vec<u8>,
    pub publish: Option<Vec<u8>>,
    pub additions: Vec<ConditionalEntry>,
}
impl FeeGroup {
    pub fn is_group(raw: &[u8]) -> bool {
        raw.starts_with(GROUP_MAGIC)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.target.is_empty()
            || self.target.len() > MAX_PAYMENT_BYTES
            || self.reserve.is_empty()
            || self.reserve.len() > MAX_CERTIFICATE_BYTES
            || self.additions.len() > MAX_CONTRIBUTIONS
            || self
                .publish
                .as_ref()
                .is_some_and(|p| p.is_empty() || p.len() > MAX_CERTIFICATE_BYTES)
            || self
                .additions
                .windows(2)
                .any(|w| w[0].binding.contribution >= w[1].binding.contribution)
        {
            return Err(Error::LimitExceeded);
        }
        let mut out = GROUP_MAGIC.to_vec();
        put_bytes(&mut out, &self.target)?;
        put_bytes(&mut out, &self.reserve)?;
        put_bytes(&mut out, self.publish.as_deref().unwrap_or_default())?;
        out.push(self.additions.len() as u8);
        for a in &self.additions {
            if a.payment.is_empty()
                || a.payment.len() > MAX_PAYMENT_BYTES
                || a.certificate.is_empty()
                || a.certificate.len() > MAX_CERTIFICATE_BYTES
            {
                return Err(Error::LimitExceeded);
            }
            out.extend(a.binding.encode()?);
            put_bytes(&mut out, &a.payment)?;
            put_bytes(&mut out, &a.certificate)?;
        }
        if out.len() > MAX_GROUP_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, MAX_GROUP_BYTES)?;
        if r.take(GROUP_MAGIC.len())? != GROUP_MAGIC {
            return Err(Error::Malformed);
        }
        let target = r.bytes(MAX_PAYMENT_BYTES)?.to_vec();
        let reserve = r.bytes(MAX_CERTIFICATE_BYTES)?.to_vec();
        let publish = r.bytes(MAX_CERTIFICATE_BYTES)?.to_vec();
        let n = r.u8()? as usize;
        if n > MAX_CONTRIBUTIONS {
            return Err(Error::LimitExceeded);
        }
        let mut additions = Vec::with_capacity(n);
        for _ in 0..n {
            let binding = ConditionalBinding::decode(r.take(ConditionalBinding::SIZE)?)?;
            let payment = r.bytes(MAX_PAYMENT_BYTES)?.to_vec();
            let certificate = r.bytes(MAX_CERTIFICATE_BYTES)?.to_vec();
            additions.push(ConditionalEntry {
                payment,
                binding,
                certificate,
            });
        }
        r.finish()?;
        let value = Self {
            target,
            reserve,
            publish: (!publish.is_empty()).then_some(publish),
            additions,
        };
        if value.encode()? != raw {
            return Err(Error::Malformed);
        }
        Ok(value)
    }
}
