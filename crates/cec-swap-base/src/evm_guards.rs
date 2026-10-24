//! Equivalent local EVM guards and single-transaction recognition. Adapter
//! policy, fixture gates, RPC order and durable scan cadence remain at callers.
use crate::{Address, Hash, hash_secret};
use cec_swap_core::{
    Error, Result, Secret,
    adapter::{Action, ExposurePermit, FundingPermit, PublicDisclosure},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn funding_guard(
    action: Action,
    intent: Hash,
    agreement: Hash,
    permit: Option<&FundingPermit>,
) -> Result<()> {
    if action == Action::FundExternal {
        let p = permit.ok_or(Error::State)?;
        if p.action() != action || p.intent() != intent || p.agreement_digest() != agreement {
            return Err(Error::Terms);
        }
        p.check_funding_time()?;
    }
    Ok(())
}

pub fn disclosure_guard(
    action: Action,
    intent: Hash,
    agreement: Hash,
    hashlock: Hash,
    permit: Option<&ExposurePermit<'_>>,
) -> Result<()> {
    if action == Action::ClaimExternal {
        let p = permit.ok_or(Error::State)?;
        if p.intent() != intent
            || p.agreement_digest() != agreement
            || hash_secret(p.secret()).map_err(|_| Error::Adapter)? != hashlock
        {
            return Err(Error::Terms);
        }
        p.check_disclosure_time()?;
    }
    Ok(())
}

/// Evaluate at the actual RPC body-write boundary, never cache this result.
pub fn disclosure_body_allowed(action: Action, permit: Option<&ExposurePermit<'_>>) -> bool {
    action != Action::ClaimExternal || permit.is_some_and(|p| p.check_disclosure_time().is_ok())
}
pub fn funding_body_allowed(action: Action, permit: Option<&FundingPermit>) -> bool {
    action != Action::FundExternal || permit.is_some_and(|p| p.check_funding_time().is_ok())
}

pub fn recognize_claim(
    transaction: &Value,
    escrow: Address,
    prefix: &[u8],
    hashlock: Hash,
) -> Result<Option<PublicDisclosure>> {
    if transaction["to"].as_str().map(|s| s.to_lowercase())
        != Some(format!("0x{}", hex::encode(escrow)))
    {
        return Ok(None);
    }
    let input = hex::decode(
        transaction["input"]
            .as_str()
            .ok_or(Error::Adapter)?
            .strip_prefix("0x")
            .ok_or(Error::Adapter)?,
    )
    .map_err(|_| Error::Adapter)?;
    if input.len() != 68
        || input[..36] != *prefix
        || hash_secret(&input[36..]).map_err(|_| Error::Adapter)? != hashlock
    {
        return Ok(None);
    }
    Ok(Some(PublicDisclosure {
        secret: Secret::from_bytes(input[36..].try_into().map_err(|_| Error::Adapter)?),
        evidence_digest: Sha256::digest(&input).into(),
        transaction: input,
    }))
}

#[cfg(test)]
#[path = "evm_guards_tests.rs"]
mod tests;
