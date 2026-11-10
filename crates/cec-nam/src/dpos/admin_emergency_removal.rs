//! Separate original-operator emergency removal authority. Parsing is DATA.
use super::Context;
use crate::{Id, Reader, Reject, Result, digest, genesis_partition::Registration};
use ed25519_dalek::{Signature, VerifyingKey};
const TAG: &[u8; 8] = b"CECERM01";
pub const EMERGENCY_REMOVAL_BYTES: usize = 337;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyRemove {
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
pub struct CheckedEmergencyRemove(EmergencyRemove);
impl CheckedEmergencyRemove {
    pub fn request(&self) -> &EmergencyRemove {
        &self.0
    }
}
impl EmergencyRemove {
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
        if self.sequence != 1 || ids.contains(&[0; 32]) {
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
            b"CEC/DPoS/operator-emergency-removal/v1",
            &[&self.body()?],
        ))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EMERGENCY_REMOVAL_BYTES {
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
            b"CEC/DPoS/emergency-removal-request/v1",
            &[&self.encode()?],
        ))
    }
    pub fn verify(
        &self,
        expected: Context,
        registration: &Registration,
    ) -> Result<CheckedEmergencyRemove> {
        if self.context != expected
            || self.pool != registration.pool
            || self.consensus != registration.consensus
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
        Ok(CheckedEmergencyRemove(self.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn emergency_removal_genuine_original_admin_and_distinct_domains() {
        let (retire, registration, admin) = crate::dpos::admin::tests::fixture();
        let mut r = EmergencyRemove {
            context: retire.context,
            pool: retire.pool,
            consensus: retire.consensus,
            request_id: retire.request_id,
            sequence: 1,
            signature: [0; 64],
        };
        r.signature = admin.sign(&r.message().unwrap()).to_bytes();
        assert!(r.verify(r.context, &registration).is_ok());
        for seed in [42, 44, 45] {
            let mut bad = r.clone();
            bad.signature = SigningKey::from_bytes(&[seed; 32])
                .sign(&bad.message().unwrap())
                .to_bytes();
            assert!(bad.verify(r.context, &registration).is_err());
        }
        let mut bad = r.clone();
        bad.signature = retire.signature;
        assert!(bad.verify(r.context, &registration).is_err());
        assert_ne!(r.message().unwrap(), retire.message().unwrap());
        assert_ne!(r.identity().unwrap(), retire.identity().unwrap());
        for field in 0..8 {
            let mut bad = r.clone();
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
            assert!(bad.verify(r.context, &registration).is_err());
        }
        bad = r.clone();
        bad.sequence = 2;
        assert!(bad.verify(r.context, &registration).is_err());
        let b = r.encode().unwrap();
        assert_eq!(b.len(), EMERGENCY_REMOVAL_BYTES);
        assert_eq!(EmergencyRemove::decode(&b).unwrap(), r);
        for end in 0..b.len() {
            assert!(EmergencyRemove::decode(&b[..end]).is_err());
        }
        let mut extra = b.clone();
        extra.push(0);
        assert!(EmergencyRemove::decode(&extra).is_err());
        for offset in [0, 7, 264, 265] {
            let mut bad = b.clone();
            bad[offset] ^= 2;
            assert!(EmergencyRemove::decode(&bad).is_err());
        }
    }
}
