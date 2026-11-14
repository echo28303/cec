//! Complete canonical network-genesis publication around the NAM input bundle.
//!
//! The inner finalizer adopts allocations, instruction receipts and the selected
//! synthetic coordinates. It does not appoint a consensus roster or resource
//! limits. The existing independently supplied `InitializationTrust` pins the
//! complete network descriptor and genesis; no trust pin comes from this wrapper.
//! Reconstructing this artifact is initialization evidence, not activation authority.
use crate::{InitializationTrust, Ledger, LedgerError, NativeCrypto, Result, descriptor};
use cec_core::{
    Id, cj,
    wire::{Reader, put_bytes},
};
use cec_nam::{genesis_publication as nam, proof::Artifacts};
use std::sync::Arc;

const TAG: &[u8; 6] = b"CECGP1";
pub const MAX_BUNDLE_BYTES: usize =
    TAG.len() + 8 + nam::MAX_BUNDLE_BYTES + descriptor::MAX_DESCRIPTOR_BYTES;

/// Canonically package the complete inputs. Construction grants no trust: the
/// independent verifier checks the inner adoption and both initialization pins.
pub fn encode(nam_publication: &[u8], descriptor: &[u8]) -> Result<Vec<u8>> {
    if nam_publication.len() > nam::MAX_BUNDLE_BYTES {
        return Err(LedgerError::ResourceLimit);
    }
    cj::parse(descriptor, descriptor::MAX_DESCRIPTOR_BYTES)?;
    let mut bytes = TAG.to_vec();
    put_bytes(&mut bytes, nam_publication)?;
    put_bytes(&mut bytes, descriptor)?;
    Ok(bytes)
}

pub struct Reconstructed {
    pub ledger: Ledger,
    pub parameters: nam::Parameters,
    pub receipts: Vec<nam::Receipt>,
    pub nam_publication_identity: Id,
    pub publication_identity: Id,
}

/// Independently rebuild the full ordinary ledger from only this complete
/// wrapper, externally selected trust and the selected proof implementation.
/// The NAM verifier's checked immutable genesis is reused by the same initializer
/// as `Ledger::initialize_nam`, after matching the receiving independent pins.
/// No producer ledger or serialized authentication flag is accepted.
pub fn reconstruct(
    bytes: &[u8],
    publication_trust: &nam::Trust,
    initialization_trust: &InitializationTrust,
    _crypto: &NativeCrypto,
    artifacts: Arc<Artifacts>,
) -> Result<Reconstructed> {
    let mut reader = Reader::new(bytes, MAX_BUNDLE_BYTES)?;
    if &reader.fixed::<6>()? != TAG {
        return Err(LedgerError::Genesis);
    }
    let nam_bytes = reader.bytes(nam::MAX_BUNDLE_BYTES)?;
    let descriptor_bytes = reader.bytes(descriptor::MAX_DESCRIPTOR_BYTES)?;
    reader.finish()?;
    // Check the external descriptor and proof/policy selectors before expensive
    // owner verification. Canonical descriptor parsing stays with its owner.
    if crate::descriptor_digest(descriptor_bytes) != initialization_trust.descriptor {
        return Err(LedgerError::Descriptor);
    }
    if publication_trust.proof != initialization_trust.genesis.proof
        || publication_trust.policy != initialization_trust.genesis.policy
    {
        return Err(LedgerError::Genesis);
    }
    let publication = nam::reconstruct(nam_bytes, publication_trust).map_err(LedgerError::Nam)?;
    let ledger = Ledger::initialize_checked_nam(
        artifacts,
        descriptor_bytes,
        publication.genesis,
        initialization_trust,
    )?;
    let config = ledger
        .descriptor()
        .staking_config()
        .ok_or(LedgerError::Descriptor)?;
    if publication.parameters.profile != config.local_profile
        || publication.parameters.initial_height != config.initial_height
    {
        return Err(LedgerError::Descriptor);
    }
    Ok(Reconstructed {
        ledger,
        parameters: publication.parameters,
        receipts: publication.receipts,
        nam_publication_identity: publication.publication_identity,
        publication_identity: cec_nam::digest(b"CEC/genesis-publication/v1", &[bytes]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_wrapper_refuses_missing_and_noncanonical_descriptor() {
        let descriptor = cj::encode(&serde_json::json!({"complete":"input"})).unwrap();
        let bytes = encode(b"inner", &descriptor).unwrap();
        let mut reader = Reader::new(&bytes, MAX_BUNDLE_BYTES).unwrap();
        assert_eq!(reader.fixed::<6>().unwrap(), *TAG);
        assert_eq!(reader.bytes(nam::MAX_BUNDLE_BYTES).unwrap(), b"inner");
        assert_eq!(
            reader.bytes(descriptor::MAX_DESCRIPTOR_BYTES).unwrap(),
            descriptor
        );
        reader.finish().unwrap();
        assert!(encode(b"inner", b"{ \"complete\":\"input\"}").is_err());
        for truncate in [1, descriptor.len()] {
            let mut reader =
                Reader::new(&bytes[..bytes.len() - truncate], MAX_BUNDLE_BYTES).unwrap();
            reader.fixed::<6>().unwrap();
            reader.bytes(nam::MAX_BUNDLE_BYTES).unwrap();
            assert!(reader.bytes(descriptor::MAX_DESCRIPTOR_BYTES).is_err());
        }
        // These framing-only checks make no cryptographic/network claim. The
        // native B08 fixture exercises the genuine shared initializer and pins.
    }
}
