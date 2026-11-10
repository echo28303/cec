//! One original-operator authorization plus distinct successor possession proof.
//! Neither parsing nor either signature alone establishes checked rotation.
use super::{Context, Id, Reader, Registration, Reject, Result, Signature, VerifyingKey, digest};

const TAG: &[u8; 8] = b"CECROT01";
pub const ROTATION_BYTES: usize = 8 + 9 * 32 + 1 + 8 + 2 * 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rotate {
    pub context: Context,
    pub pool: Id,
    pub old_key: Id,
    pub new_key: Id,
    pub request_id: Id,
    pub sequence: u64,
    pub admin_signature: [u8; 64],
    pub possession: [u8; 64],
}
#[derive(Clone)]
pub struct CheckedRotate(Rotate);
impl CheckedRotate {
    pub fn request(&self) -> &Rotate {
        &self.0
    }
}
impl Rotate {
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
            self.old_key,
            self.new_key,
            self.request_id,
        ];
        if self.sequence != 1 || ids.contains(&[0; 32]) || self.old_key == self.new_key {
            return Err(Reject::Shape);
        }
        let mut b = TAG.to_vec();
        for id in ids {
            b.extend(id);
        }
        b.push(2); // only routine consensus rotation
        b.extend(self.sequence.to_le_bytes());
        Ok(b)
    }
    pub fn admin_message(&self) -> Result<Id> {
        Ok(digest(b"CEC/DPoS/operator-rotation/v1", &[&self.body()?]))
    }
    pub fn possession_message(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/rotation-new-key-possession/v1",
            &[&self.body()?],
        ))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = self.body()?;
        b.extend(self.admin_signature);
        b.extend(self.possession);
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROTATION_BYTES {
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
        let old_key = r.array()?;
        let new_key = r.array()?;
        let request_id = r.array()?;
        if r.byte()? != 2 {
            return Err(Reject::Shape);
        }
        let request = Self {
            context,
            pool,
            old_key,
            new_key,
            request_id,
            sequence: r.u64()?,
            admin_signature: r.array()?,
            possession: r.array()?,
        };
        if request.encode()? != bytes {
            return Err(Reject::Encoding);
        }
        Ok(request)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"CEC/DPoS/rotation-request/v1", &[&self.encode()?]))
    }
    pub fn verify(&self, expected: Context, registration: &Registration) -> Result<CheckedRotate> {
        if self.context != expected
            || self.pool != registration.pool
            || self.old_key != registration.consensus
            || registration.sequence != 0
            || registration.retired
            || self.new_key == registration.operator
            || registration.operator == registration.consensus
        {
            return Err(Reject::Context);
        }
        VerifyingKey::from_bytes(&registration.operator)
            .map_err(|_| Reject::Authorization)?
            .verify_strict(
                &self.admin_message()?,
                &Signature::from_bytes(&self.admin_signature),
            )
            .map_err(|_| Reject::Authorization)?;
        VerifyingKey::from_bytes(&self.new_key)
            .map_err(|_| Reject::Authorization)?
            .verify_strict(
                &self.possession_message()?,
                &Signature::from_bytes(&self.possession),
            )
            .map_err(|_| Reject::Authorization)?;
        Ok(CheckedRotate(self.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture() -> (Rotate, Registration, SigningKey, SigningKey) {
        let (retire, registration, admin) = super::super::tests::fixture();
        let new = SigningKey::from_bytes(&[43; 32]);
        let mut r = Rotate {
            context: retire.context,
            pool: registration.pool,
            old_key: registration.consensus,
            new_key: new.verifying_key().to_bytes(),
            request_id: [9; 32],
            sequence: 1,
            admin_signature: [0; 64],
            possession: [0; 64],
        };
        r.admin_signature = admin.sign(&r.admin_message().unwrap()).to_bytes();
        r.possession = new.sign(&r.possession_message().unwrap()).to_bytes();
        (r, registration, admin, new)
    }
    #[test]
    fn rotation_genuine_admin_and_new_key_possession_bind_same_request() {
        let (r, registration, admin, new) = fixture();
        assert!(r.verify(r.context, &registration).is_ok());
        for field in 0..9 {
            let mut bad = r.clone();
            let id = match field {
                0 => &mut bad.context.network,
                1 => &mut bad.context.genesis,
                2 => &mut bad.context.configuration,
                3 => &mut bad.context.profile,
                4 => &mut bad.context.state_binding,
                5 => &mut bad.pool,
                6 => &mut bad.old_key,
                7 => &mut bad.new_key,
                _ => &mut bad.request_id,
            };
            id[0] ^= 1;
            assert!(bad.verify(r.context, &registration).is_err());
        }
        let mut bad = r.clone();
        bad.sequence = 2;
        assert!(bad.verify(r.context, &registration).is_err());
        let old = SigningKey::from_bytes(&[42; 32]);
        for key in [&old, &new] {
            let mut bad = r.clone();
            bad.admin_signature = key.sign(&bad.admin_message().unwrap()).to_bytes();
            assert!(bad.verify(r.context, &registration).is_err());
        }
        let mut bad = r.clone();
        bad.possession = admin.sign(&bad.possession_message().unwrap()).to_bytes();
        assert!(bad.verify(r.context, &registration).is_err());
        let mut bad = r.clone();
        bad.possession = new.sign(&bad.admin_message().unwrap()).to_bytes();
        assert!(bad.verify(r.context, &registration).is_err());
        let mut replay = r.clone();
        replay.request_id = [10; 32];
        replay.admin_signature = admin.sign(&replay.admin_message().unwrap()).to_bytes();
        assert!(replay.verify(r.context, &registration).is_err());
    }
    #[test]
    fn rotation_bounded_encoding_and_forbidden_authority_keys_refuse() {
        let (r, registration, admin, _) = fixture();
        let b = r.encode().unwrap();
        assert_eq!(b.len(), ROTATION_BYTES);
        assert_eq!(Rotate::decode(&b).unwrap(), r);
        for end in 0..b.len() {
            assert!(Rotate::decode(&b[..end]).is_err());
        }
        let mut oversized = b.clone();
        oversized.push(0);
        assert!(Rotate::decode(&oversized).is_err());
        for offset in [0, 7, 8 + 9 * 32] {
            let mut bad = b.clone();
            bad[offset] ^= 1;
            assert!(Rotate::decode(&bad).is_err());
        }
        for key in [SigningKey::from_bytes(&[42; 32]), admin.clone()] {
            let mut bad = r.clone();
            bad.new_key = key.verifying_key().to_bytes();
            if bad.body().is_ok() {
                bad.admin_signature = admin.sign(&bad.admin_message().unwrap()).to_bytes();
                bad.possession = key.sign(&bad.possession_message().unwrap()).to_bytes();
            }
            assert!(bad.verify(r.context, &registration).is_err());
        }
    }
}
