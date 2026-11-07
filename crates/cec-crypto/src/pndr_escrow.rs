//! S04 private participant DATA, deliberately distinct from ordinary note payloads.
//! Parsing is not participant approval, funding evidence, or spendable note import.
use cec_nam::{
    Id, Reject, Result,
    note::{FieldBytes, OUTPUTS},
    private::{Association, KeyPurpose},
    swap::{ESCROW_OPENING_LEN, EscrowOpening, NATIVE_INTENT_LEN, NativeIntent},
};
use zeroize::Zeroizing;

const TAG: &[u8] = b"CEC-SWAP-PARTICIPANT\x01";
pub const PACKAGE_LEN: usize = TAG.len() + 32 * 3 + 2 + 105 + ESCROW_OPENING_LEN;
pub const ENVELOPE_LEN: usize = 2048;
pub const ENVELOPE_PREFIX: &[u8; 16] = b"PNDRS04E\x01\x00\x64\x7a\x00\x01\x00\x03";

/// Only the escrow opening and participant delivery association. No sender note,
/// seed, input witness, archive, recovery key, or claim preimage can be encoded.
/// The native committed locator is intentionally absent: it exists only later.
pub struct ParticipantPackage {
    candidate: Id,
    output_index: u16,
    commitment: FieldBytes,
    consumption: FieldBytes,
    association: Association,
    opening: EscrowOpening,
}
impl ParticipantPackage {
    pub fn new(
        candidate: Id,
        output_index: u16,
        association: Association,
        opening: EscrowOpening,
    ) -> Result<Self> {
        let value = Self {
            candidate,
            output_index,
            commitment: opening.commitment()?,
            consumption: opening.consumption()?,
            association,
            opening,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.candidate == [0; 32]
            || usize::from(self.output_index) >= OUTPUTS
            || self.commitment.is_zero()
            || self.consumption.is_zero()
            || self.association.recipient != self.opening.intent().claim_owner.bytes()
            || self.association.delivery_key == [0; 32]
            || self.association.recovery_key == [0; 32]
            || self.association.delivery_key == self.association.recovery_key
            || self.association.generation == 0
            || self.association.purpose != KeyPurpose::Delivery
            || self.commitment != self.opening.commitment()?
            || self.consumption != self.opening.consumption()?
        {
            return Err(Reject::Authorization);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut b = Zeroizing::new(TAG.to_vec());
        b.extend(self.candidate);
        b.extend(self.output_index.to_be_bytes());
        b.extend(self.commitment.bytes());
        b.extend(self.consumption.bytes());
        b.extend(self.association.recipient);
        b.extend(self.association.delivery_key);
        b.extend(self.association.recovery_key);
        b.extend(self.association.generation.to_be_bytes());
        b.push(self.association.purpose as u8);
        b.extend_from_slice(&self.opening.encode_private()?);
        Ok(b)
    }
    /// Structural decoding only. All packet values remain untrusted DATA.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PACKAGE_LEN || !bytes.starts_with(TAG) {
            return Err(Reject::Encoding);
        }
        let mut at = TAG.len();
        fn take<const N: usize>(bytes: &[u8], at: &mut usize) -> [u8; N] {
            let value = bytes[*at..*at + N].try_into().unwrap();
            *at += N;
            value
        }
        let candidate = take(bytes, &mut at);
        let output_index = u16::from_be_bytes(take(bytes, &mut at));
        let commitment = FieldBytes::new(take(bytes, &mut at))?;
        let consumption = FieldBytes::new(take(bytes, &mut at))?;
        let association = Association {
            recipient: take(bytes, &mut at),
            delivery_key: take(bytes, &mut at),
            recovery_key: take(bytes, &mut at),
            generation: u64::from_be_bytes(take(bytes, &mut at)),
            purpose: match take::<1>(bytes, &mut at)[0] {
                1 => KeyPurpose::Delivery,
                _ => return Err(Reject::Encoding),
            },
        };
        let raw = &bytes[at..];
        let intent_start = ESCROW_OPENING_LEN - NATIVE_INTENT_LEN - 32;
        let intent = NativeIntent::decode(&raw[intent_start..intent_start + NATIVE_INTENT_LEN])?;
        let opening = EscrowOpening::decode_private(raw, &intent, commitment, consumption)?;
        Self::new(candidate, output_index, association, opening)
    }
    /// Every expected value comes from independent authenticated approval/contact
    /// and retained funding command state, never from this packet's fields.
    pub fn decode_checked(
        bytes: &[u8],
        intent: &NativeIntent,
        commitment: FieldBytes,
        consumption: FieldBytes,
        candidate: Id,
        output_index: u16,
        association: &Association,
    ) -> Result<Self> {
        let value = Self::decode(bytes)?;
        if value.opening.intent() != intent
            || value.commitment != commitment
            || value.consumption != consumption
            || value.candidate != candidate
            || value.output_index != output_index
            || &value.association != association
        {
            return Err(Reject::Authorization);
        }
        Ok(value)
    }
    pub fn candidate(&self) -> Id {
        self.candidate
    }
    pub fn output_index(&self) -> u16 {
        self.output_index
    }
    pub fn commitment(&self) -> FieldBytes {
        self.commitment
    }
    pub fn consumption(&self) -> FieldBytes {
        self.consumption
    }
    pub fn association(&self) -> &Association {
        &self.association
    }
    pub fn opening(&self) -> &EscrowOpening {
        &self.opening
    }
}

pub fn valid_envelope(frame: &[u8]) -> bool {
    frame.len() == ENVELOPE_LEN
        && frame.get(..16) == Some(ENVELOPE_PREFIX.as_slice())
        && frame[16..18] == 1120u16.to_be_bytes()
        && frame[18..22] == 906u32.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_nam::operation::Context;
    fn package() -> ParticipantPackage {
        let mut claim = [0; 32];
        claim[0] = 7;
        let mut refund = [0; 32];
        refund[0] = 8;
        let intent = NativeIntent {
            context: Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            terms: [5; 32],
            nonce: [6; 32],
            asset: [0; 32],
            principal: 101,
            claim_owner: FieldBytes::new(claim).unwrap(),
            refund_owner: FieldBytes::new(refund).unwrap(),
            condition: [9; 32],
            refund_after: 1000,
            funding_fee_cap: 7,
            claim_fee_cap: 8,
            refund_fee_cap: 9,
            native_bindings: [10; 32],
            external_bindings: [11; 32],
        };
        ParticipantPackage::new(
            [12; 32],
            0,
            Association {
                recipient: claim,
                delivery_key: [13; 32],
                recovery_key: [14; 32],
                generation: 1,
                purpose: KeyPurpose::Delivery,
            },
            EscrowOpening::new(intent).unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn participant_exact_opening_and_independent_expectations() {
        let original = package();
        let raw = original.encode().unwrap();
        assert_eq!(raw.len(), PACKAGE_LEN);
        assert!(PACKAGE_LEN + 11 <= ENVELOPE_LEN - 1142 - 16);
        let check =
            |bytes: &[u8], candidate, index, intent: &NativeIntent, association: &Association| {
                ParticipantPackage::decode_checked(
                    bytes,
                    intent,
                    original.commitment(),
                    original.consumption(),
                    candidate,
                    index,
                    association,
                )
            };
        let checked = check(
            &raw,
            original.candidate(),
            0,
            original.opening().intent(),
            original.association(),
        )
        .unwrap();
        assert_eq!(
            &*checked.opening().encode_private().unwrap(),
            &*original.opening().encode_private().unwrap()
        );
        assert!(cec_nam::private::Payload::decode(&raw).is_err());
        assert!(
            check(
                &raw,
                [99; 32],
                0,
                original.opening().intent(),
                original.association()
            )
            .is_err()
        );
        assert!(
            check(
                &raw,
                original.candidate(),
                1,
                original.opening().intent(),
                original.association()
            )
            .is_err()
        );
        let mut intent = original.opening().intent().clone();
        intent.context.genesis = [99; 32];
        assert!(
            check(
                &raw,
                original.candidate(),
                0,
                &intent,
                original.association()
            )
            .is_err()
        );
        let mut association = original.association().clone();
        association.recovery_key = [99; 32];
        assert!(
            check(
                &raw,
                original.candidate(),
                0,
                original.opening().intent(),
                &association
            )
            .is_err()
        );
        for position in [TAG.len() - 1, raw.len() - 1] {
            let mut bad = raw.clone();
            bad[position] ^= 1;
            assert!(ParticipantPackage::decode(&bad).is_err());
        }
        let mut trailing = raw.to_vec();
        trailing.push(0);
        assert!(ParticipantPackage::decode(&trailing).is_err());
        assert!(ParticipantPackage::decode(&raw[..raw.len() - 1]).is_err());
    }
}
