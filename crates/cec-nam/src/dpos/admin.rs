//! Bounded operator administration. Parsing is DATA; only the original committed
//! administrator's strict signature and an exact trusted context yield authority.
//! This has no owner, consensus, asset-issuer, recovery or monetary authority.
use crate::{Id, Reader, Reject, Result, digest, genesis_partition::Registration};
use ed25519_dalek::{Signature, VerifyingKey};
#[path = "admin_emergency_removal.rs"]
mod emergency_removal;
#[path = "admin_rotation.rs"]
mod rotation;
pub use emergency_removal::{CheckedEmergencyRemove, EMERGENCY_REMOVAL_BYTES, EmergencyRemove};
pub use rotation::{CheckedRotate, ROTATION_BYTES, Rotate};

#[path = "admin_rotation_removal.rs"]
mod rotation_removal;
pub use rotation_removal::{
    CheckedRemoveAfterRotation, REMOVAL_AFTER_ROTATION_BYTES, RemoveAfterRotation,
};

const TAG: &[u8; 8] = b"CECRET01";
pub const REQUEST_BYTES: usize = 8 + 8 * 32 + 1 + 8 + 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context {
    pub network: Id,
    pub genesis: Id,
    pub configuration: Id,
    pub profile: Id,
    /// Immutable staking genesis, partition, configuration and semantic profile.
    pub state_binding: Id,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::FieldBytes;
    use ed25519_dalek::{Signer, SigningKey};

    pub(super) fn fixture() -> (Retire, Registration, SigningKey) {
        let admin = SigningKey::from_bytes(&[41; 32]);
        let consensus = SigningKey::from_bytes(&[42; 32]);
        let r = Registration {
            pool: [43; 32],
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: FieldBytes::new([1; 32]).unwrap(),
            initial_commission: 0,
            commission: 0,
            maximum_commission: 0,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let mut request = Retire {
            context: Context {
                network: [1; 32],
                genesis: [2; 32],
                configuration: [3; 32],
                profile: [4; 32],
                state_binding: [5; 32],
            },
            pool: r.pool,
            consensus: r.consensus,
            request_id: [6; 32],
            sequence: 1,
            signature: [0; 64],
        };
        request.signature = admin.sign(&request.message().unwrap()).to_bytes();
        (request, r, admin)
    }
    #[test]
    fn retirement_admin_genuine_authority_and_context_refusals() {
        let (request, registration, _) = fixture();
        assert!(request.verify(request.context, &registration).is_ok());
        for seed in [42, 44] {
            // consensus, independent financial-owner authority
            let mut bad = request.clone();
            bad.signature = SigningKey::from_bytes(&[seed; 32])
                .sign(&bad.message().unwrap())
                .to_bytes();
            assert!(bad.verify(request.context, &registration).is_err());
        }
        for field in 0..7 {
            let mut bad = request.clone();
            let id = match field {
                0 => &mut bad.context.network,
                1 => &mut bad.context.genesis,
                2 => &mut bad.context.configuration,
                3 => &mut bad.context.profile,
                4 => &mut bad.context.state_binding,
                5 => &mut bad.pool,
                _ => &mut bad.consensus,
            };
            id[0] ^= 1;
            assert!(bad.verify(request.context, &registration).is_err());
        }
        let mut bad = request.clone();
        bad.sequence = 2;
        assert!(bad.verify(request.context, &registration).is_err());
        let mut bad = request.clone();
        bad.signature[0] ^= 1;
        assert!(bad.verify(request.context, &registration).is_err());
        // The request cannot appoint an administrator by changing its bytes.
        let mut wrong = registration.clone();
        wrong.operator = wrong.consensus;
        assert!(request.verify(request.context, &wrong).is_err());
    }
    #[test]
    fn retirement_admin_bounded_current_encoding_and_domain() {
        let (request, registration, admin) = fixture();
        let bytes = request.encode().unwrap();
        assert_eq!(bytes.len(), REQUEST_BYTES);
        assert_eq!(Retire::decode(&bytes).unwrap(), request);
        for end in 0..bytes.len() {
            assert!(Retire::decode(&bytes[..end]).is_err());
        }
        let mut appended = bytes.clone();
        appended.push(0);
        assert!(Retire::decode(&appended).is_err());
        for offset in [0, 7, 8 + 8 * 32, 8 + 8 * 32 + 1] {
            let mut altered = bytes.clone();
            altered[offset] ^= 2;
            assert!(Retire::decode(&altered).is_err());
        }
        let mut bad = request.clone();
        bad.signature = admin
            .sign(&digest(b"NAM/issuer-rotate", &[&request.body().unwrap()]))
            .to_bytes();
        assert!(bad.verify(request.context, &registration).is_err());
        assert_ne!(bad.identity().unwrap(), request.identity().unwrap());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retire {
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
pub struct CheckedRetire(Retire);
impl CheckedRetire {
    pub fn request(&self) -> &Retire {
        &self.0
    }
}
impl Retire {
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
        out.push(1); // Retire; no pause, rotation, unretire or recovery action.
        out.extend(self.sequence.to_le_bytes());
        Ok(out)
    }
    pub fn message(&self) -> Result<Id> {
        Ok(digest(b"CEC/DPoS/operator-retirement/v1", &[&self.body()?]))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        out.extend(self.signature);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REQUEST_BYTES {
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
        if r.byte()? != 1 {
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
            b"CEC/DPoS/retirement-request/v1",
            &[&self.encode()?],
        ))
    }
    pub fn verify(&self, expected: Context, registration: &Registration) -> Result<CheckedRetire> {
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
        Ok(CheckedRetire(self.clone()))
    }
}

#[path = "admin_control.rs"]
mod control;
pub use control::{CheckedControl, ControlAction, ControlRequest, MAX_CONTROL_BYTES};
