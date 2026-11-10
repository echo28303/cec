//! Sequence2 immutable original-operator authorization. Current-key eligibility
//! belongs to the mutable canonical operation fold, never bootstrap mutation.
use super::Context;
use crate::{Id, Reader, Reject, Result, digest, genesis_partition::Registration};
use ed25519_dalek::{Signature, VerifyingKey};
const TAG: &[u8; 8] = b"CECRRM01";
pub const REMOVAL_AFTER_ROTATION_BYTES: usize = 337;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveAfterRotation {
    pub context: Context,
    pub pool: Id,
    pub consensus: Id,
    /// Bounded client request identity, signed at the single supported sequence.
    pub request_id: Id,
    pub sequence: u64,
    pub signature: [u8; 64],
}

/// No public constructor: a decoded request alone cannot become checked admin.
#[derive(Clone)]
pub struct CheckedRemoveAfterRotation(RemoveAfterRotation);
impl CheckedRemoveAfterRotation {
    pub fn request(&self) -> &RemoveAfterRotation {
        &self.0
    }
}
impl RemoveAfterRotation {
    pub fn is_request(bytes: &[u8]) -> bool {
        bytes.starts_with(TAG)
    }
    fn body(&self) -> Result<Vec<u8>> {
        let ids = [
            self.context.network,
            self.context.genesis,
            self.context.configuration,
            self.context.profile,
            self.context.state_binding,
            self.pool,
            self.consensus,
            self.request_id,
        ];
        if self.sequence != 2 || ids.contains(&[0; 32]) {
            return Err(Reject::Shape);
        }
        let mut out = TAG.to_vec();
        for id in ids {
            out.extend(id);
        }
        out.push(3); // Only original-operator emergency eligibility removal.
        out.extend(self.sequence.to_le_bytes());
        Ok(out)
    }
    pub fn message(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/operator-rotation-removal/v1",
            &[&self.body()?],
        ))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REMOVAL_AFTER_ROTATION_BYTES {
            return Err(Reject::Encoding);
        }
        let mut r = Reader::new(bytes);
        if &r.array::<8>()? != TAG {
            return Err(Reject::Encoding);
        }
        let context = Context {
            network: r.array()?,
            genesis: r.array()?,
            configuration: r.array()?,
            profile: r.array()?,
            state_binding: r.array()?,
        };
        let pool = r.array()?;
        let consensus = r.array()?;
        let request_id = r.array()?;
        if r.byte()? != 3 {
            return Err(Reject::Shape);
        }
        let request = Self {
            context,
            pool,
            consensus,
            request_id,
            sequence: r.u64()?,
            signature: r.array()?,
        };
        if request.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(request)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/rotation-removal-request/v1",
            &[&self.encode()?],
        ))
    }
    pub fn verify(
        &self,
        expected: Context,
        registration: &Registration,
    ) -> Result<CheckedRemoveAfterRotation> {
        if self.context != expected
            || self.pool != registration.pool
            || registration.sequence != 0
            || registration.retired
            || registration.operator == registration.consensus
        {
            return Err(Reject::Context);
        }
        VerifyingKey::from_bytes(&registration.operator)
            .map_err(|_| Reject::Authorization)?
            .verify_strict(&self.message()?, &Signature::from_bytes(&self.signature))
            .map_err(|_| Reject::Authorization)?;
        Ok(CheckedRemoveAfterRotation(self.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn rotation_removal_genuine_original_operator_has_mutable_key_binding_and_distinct_encoding() {
        let (retire, registration, admin) = super::super::tests::fixture();
        let successor = SigningKey::from_bytes(&[44; 32]);
        let mut request = RemoveAfterRotation {
            context: retire.context,
            pool: registration.pool,
            consensus: successor.verifying_key().to_bytes(),
            request_id: [8; 32],
            sequence: 2,
            signature: [0; 64],
        };
        request.signature = admin.sign(&request.message().unwrap()).to_bytes();
        // This authenticates immutable operator and context; the common mutable
        // fold separately determines whether the successor is current.
        assert!(request.verify(request.context, &registration).is_ok());
        let bytes = request.encode().unwrap();
        assert_eq!(bytes.len(), REMOVAL_AFTER_ROTATION_BYTES);
        assert_eq!(RemoveAfterRotation::decode(&bytes).unwrap(), request);
        assert!(super::super::EmergencyRemove::decode(&bytes).is_err());
        for n in 0..bytes.len() {
            assert!(RemoveAfterRotation::decode(&bytes[..n]).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(RemoveAfterRotation::decode(&extra).is_err());
        for offset in [0, 7, 8 + 8 * 32] {
            let mut bad = bytes.clone();
            bad[offset] ^= 1;
            assert!(RemoveAfterRotation::decode(&bad).is_err());
        }
        for sequence in [0, 1, 3] {
            let mut bad = request.clone();
            bad.sequence = sequence;
            assert!(bad.encode().is_err());
        }
        for field in 0..8 {
            let mut bad = request.clone();
            let id = match field {
                0 => &mut bad.context.network,
                1 => &mut bad.context.genesis,
                2 => &mut bad.context.configuration,
                3 => &mut bad.context.profile,
                4 => &mut bad.context.state_binding,
                5 => &mut bad.pool,
                6 => &mut bad.consensus,
                _ => &mut bad.request_id,
            };
            id[0] ^= 1;
            assert!(bad.verify(request.context, &registration).is_err());
        }
        for key in [successor, SigningKey::from_bytes(&[42; 32])] {
            let mut bad = request.clone();
            bad.signature = key.sign(&bad.message().unwrap()).to_bytes();
            assert!(bad.verify(request.context, &registration).is_err());
        }
        let mut crossed = super::super::EmergencyRemove {
            context: request.context,
            pool: request.pool,
            consensus: registration.consensus,
            request_id: request.request_id,
            sequence: 1,
            signature: [0; 64],
        };
        crossed.signature = admin.sign(&crossed.message().unwrap()).to_bytes();
        assert!(RemoveAfterRotation::decode(&crossed.encode().unwrap()).is_err());
        let mut bad = request.clone();
        bad.signature = crossed.signature;
        assert!(bad.verify(request.context, &registration).is_err());
    }
}
