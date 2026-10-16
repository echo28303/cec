//! Exact, dependency-free framing of the immutable S14 public payment profile.
//! This performs no monetary proof or authorization verification.
use crate::{
    Error, Id, Result,
    wire::{Context, HEADER_SIZE, Reader, hash},
};

pub const TRANSACTION_TAG: &[u8; 15] = b"CEC-PNDR-PUB-T\x01";
pub const EFFECTS_TAG: &[u8; 15] = b"CEC-PNDR-PUB-E\x01";
pub const NATIVE_SELECTOR: u8 = 3;
pub const FLAGS: u8 = 7;
pub const ACTION_COUNT: usize = 2;
pub const PROOF_BYTES: usize = 7264;
pub const ACTION_BYTES: usize = 128;
pub const AUTHORIZATION_BYTES: usize = 64 * (ACTION_COUNT + 1);
pub const HEADER_OFFSET: usize = TRANSACTION_TAG.len() + EFFECTS_TAG.len() + 1;
pub const FLAGS_OFFSET: usize = HEADER_OFFSET + HEADER_SIZE + 32;
pub const ACTION_COUNT_OFFSET: usize = FLAGS_OFFSET + 1;
pub const EFFECTS_BYTES: usize =
    EFFECTS_TAG.len() + 1 + HEADER_SIZE + 32 + 1 + 1 + 8 + 32 + ACTION_BYTES * ACTION_COUNT;
pub const PROOF_LENGTH_OFFSET: usize = TRANSACTION_TAG.len() + EFFECTS_BYTES;
pub const TRANSACTION_BYTES: usize = PROOF_LENGTH_OFFSET + 4 + PROOF_BYTES + AUTHORIZATION_BYTES;

/// Selected-profile framing and context only. Certificate validity cannot
/// replace the native monetary verifier after this check.
pub(crate) fn receipt_identity(payment: &[u8], context: &Context) -> Result<Id> {
    if payment.len() != TRANSACTION_BYTES {
        return Err(Error::Malformed);
    }
    let mut reader = Reader::new(payment, TRANSACTION_BYTES)?;
    if reader.take(TRANSACTION_TAG.len())? != TRANSACTION_TAG
        || reader.take(EFFECTS_TAG.len())? != EFFECTS_TAG
        || reader.u8()? != NATIVE_SELECTOR
    {
        return Err(Error::Malformed);
    }
    let header = reader.take(HEADER_SIZE)?;
    let fee = u64::from_le_bytes(header[106..114].try_into().map_err(|_| Error::Malformed)?);
    i64::try_from(fee).map_err(|_| Error::InvalidFee)?;
    context.check_header(&mut Reader::new(header, HEADER_SIZE)?, fee)?;
    reader.take(32)?; // Bound genesis; its trusted binding is checked natively.
    if reader.u8()? != FLAGS || usize::from(reader.u8()?) != ACTION_COUNT {
        return Err(Error::Malformed);
    }
    reader.take(8 + 32 + ACTION_BYTES * ACTION_COUNT)?;
    if usize::try_from(reader.u32()?).map_err(|_| Error::LimitExceeded)? != PROOF_BYTES {
        return Err(Error::Malformed);
    }
    reader.take(PROOF_BYTES)?;
    reader.take(AUTHORIZATION_BYTES)?;
    reader.finish()?;
    hash("PNDR-PUBLIC-TXID-v1", &[payment])
}
