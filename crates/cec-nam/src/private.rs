//! One final NAM private plaintext. This is a codec/association boundary only.
//! Encryption, signed grants, authenticated history and wallet credit are not here.
use crate::note::{FieldBytes, OPENING_LEN, OUTPUTS, Opening};
use crate::{Id, Reject, Result};
use zeroize::{Zeroize, Zeroizing};

const TAG: &[u8] = b"CEC-NAM-PRIVATE\x01";
pub const PAYLOAD_LEN: usize = TAG.len() + 32 + 32 + 2 + OPENING_LEN + 32 * 3 + 8 + 1;

/// Distinct transport key purposes; neither grants note spending authority.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyPurpose {
    Delivery = 1,
    Recovery = 2,
}
impl KeyPurpose {
    fn decode(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Delivery),
            2 => Ok(Self::Recovery),
            _ => Err(Reject::Encoding),
        }
    }
}

/// Recipient identity and authenticated transport/recovery key-association identifiers.
/// IDs refer to external authenticated key/grant records, not raw private keys.
#[derive(Clone, PartialEq, Eq)]
pub struct Association {
    pub recipient: Id,
    pub delivery_key: Id,
    pub recovery_key: Id,
    pub generation: u64,
    pub purpose: KeyPurpose,
}
impl Drop for Association {
    fn drop(&mut self) {
        self.recipient.zeroize();
        self.delivery_key.zeroize();
        self.recovery_key.zeroize();
        self.generation.zeroize();
    }
}

/// Context + completed operation + ordered output locator + private opening.
/// No input/nullifier pairing and no later reference object.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload {
    pub context: Id,
    pub transaction: Id,
    pub output_index: u16,
    pub opening: Opening,
    pub association: Association,
}
impl Payload {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if usize::from(self.output_index) >= OUTPUTS {
            return Err(Reject::Bounds);
        }
        let opening = self.opening.encode()?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(PAYLOAD_LEN));
        bytes.extend(TAG);
        bytes.extend(self.context);
        bytes.extend(self.transaction);
        bytes.extend(self.output_index.to_le_bytes());
        bytes.extend_from_slice(&opening);
        bytes.extend(self.association.recipient);
        bytes.extend(self.association.delivery_key);
        bytes.extend(self.association.recovery_key);
        bytes.extend(self.association.generation.to_le_bytes());
        bytes.push(self.association.purpose as u8);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAYLOAD_LEN || !bytes.starts_with(TAG) {
            return Err(Reject::Encoding);
        }
        let mut reader = crate::Reader::new(&bytes[TAG.len()..]);
        let context = reader.array()?;
        let transaction = reader.array()?;
        let output_index = reader.u16()?;
        if usize::from(output_index) >= OUTPUTS {
            return Err(Reject::Bounds);
        }
        let opening_bytes = Zeroizing::new(reader.array::<OPENING_LEN>()?);
        let opening = Opening::decode(opening_bytes.as_ref())?;
        let association = Association {
            recipient: reader.array()?,
            delivery_key: reader.array()?,
            recovery_key: reader.array()?,
            generation: reader.u64()?,
            purpose: KeyPurpose::decode(reader.byte()?)?,
        };
        reader.end()?;
        Ok(Self {
            context,
            transaction,
            output_index,
            opening,
            association,
        })
    }
    /// Compare against caller-supplied syntax and expected key associations only.
    /// `outputs` is UNTRUSTED; success conveys no finality, credit, inclusion or spendability.
    /// S06-S09 must obtain these expectations from authenticated history/grants and
    /// independently enforce owner knowledge, append position, deduplication and FENCE.
    pub fn check_association(
        &self,
        outputs: &[FieldBytes],
        context: &Id,
        transaction: &Id,
        owner: FieldBytes,
        association: &Association,
    ) -> Result<()> {
        if self.context != *context || self.transaction != *transaction {
            return Err(Reject::Context);
        }
        if self.association != *association || self.opening.owner != owner {
            return Err(Reject::Authorization);
        }
        if outputs.is_empty() || outputs.len() > OUTPUTS {
            return Err(Reject::Bounds);
        }
        let expected = outputs
            .get(usize::from(self.output_index))
            .ok_or(Reject::Bounds)?;
        if expected.is_zero() || *expected != self.opening.commitment()? {
            return Err(Reject::Context);
        }
        Ok(())
    }
}
impl Drop for Payload {
    fn drop(&mut self) {
        self.context.zeroize();
        self.transaction.zeroize();
        self.output_index.zeroize();
        // Opening and Association clear their own owned storage.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::{NATIVE, owner};
    use pasta_curves::Fp;
    fn payload() -> Payload {
        Payload {
            context: [1; 32],
            transaction: [2; 32],
            output_index: 6,
            opening: Opening {
                asset: NATIVE,
                amount: 13,
                owner: FieldBytes::from_field(owner(Fp::from(5)).unwrap()),
                rho: FieldBytes::from_field(Fp::from(8)),
            },
            association: Association {
                recipient: [3; 32],
                delivery_key: [4; 32],
                recovery_key: [5; 32],
                generation: 0,
                purpose: KeyPurpose::Delivery,
            },
        }
    }
    #[test]
    fn final_many_output_plaintext_round_trip_and_bounded_refusals() {
        let payload = payload();
        let bytes = payload.encode().unwrap();
        assert_eq!(bytes.len(), PAYLOAD_LEN);
        assert!(Payload::decode(&bytes).unwrap() == payload);
        for cut in 0..PAYLOAD_LEN {
            assert!(Payload::decode(&bytes[..cut]).is_err());
        }
        let mut bad = bytes.to_vec();
        bad.push(0);
        assert!(Payload::decode(&bad).is_err());
        bad = bytes.to_vec();
        bad[0] ^= 1;
        assert!(Payload::decode(&bad).is_err());
        bad = bytes.to_vec();
        bad[TAG.len() + 64..TAG.len() + 66].copy_from_slice(&7u16.to_le_bytes());
        assert!(Payload::decode(&bad).is_err());
        bad = bytes.to_vec();
        *bad.last_mut().unwrap() = 3;
        assert!(Payload::decode(&bad).is_err());
        // Current ND1/predecessor framing is unsupported and never converted.
        assert!(Payload::decode(b"CEC-PNDR-ND1-P\x01").is_err());
    }
    #[test]
    fn association_is_exact_but_confers_no_authenticated_credit() {
        let payload = payload();
        let cm = payload.opening.commitment().unwrap();
        let mut outputs: Vec<_> = (1..=OUTPUTS)
            .map(|n| FieldBytes::from_field(Fp::from(n as u64)))
            .collect();
        outputs[6] = cm;
        let check = |p: &Payload, out: &[FieldBytes], a: &Association| {
            p.check_association(
                out,
                &payload.context,
                &payload.transaction,
                payload.opening.owner,
                a,
            )
        };
        assert!(check(&payload, &outputs, &payload.association).is_ok());
        for field in 0..7 {
            let mut changed = payload.clone();
            match field {
                0 => changed.context[0] ^= 1,
                1 => changed.transaction[0] ^= 1,
                2 => changed.opening.amount += 1,
                3 => changed.association.recipient[0] ^= 1,
                4 => changed.association.delivery_key[0] ^= 1,
                5 => changed.association.recovery_key[0] ^= 1,
                6 => changed.association.generation += 1,
                _ => unreachable!(),
            }
            assert!(check(&changed, &outputs, &payload.association).is_err());
        }
        let mut changed = payload.clone();
        changed.association.purpose = KeyPurpose::Recovery;
        assert!(check(&changed, &outputs, &payload.association).is_err());
        changed = payload.clone();
        changed.output_index = 7;
        assert!(check(&changed, &outputs, &payload.association).is_err());
        changed.output_index = 5;
        assert!(check(&changed, &outputs, &payload.association).is_err());
        assert!(check(&payload, &outputs[..6], &payload.association).is_err());
        let mut wrong_outputs = outputs.clone();
        wrong_outputs[6] = FieldBytes::from_field(Fp::from(1));
        assert!(check(&payload, &wrong_outputs, &payload.association).is_err());
        assert!(check(&payload, &vec![cm; OUTPUTS + 1], &payload.association).is_err());
    }
}
