//! One final NAM private plaintext. This is a codec/association boundary only.
//! Encryption, signed grants, authenticated history and wallet credit are not here.
use crate::note::{AssetId, FieldBytes, OPENING_LEN, OUTPUTS, Opening};
use crate::{Id, Reject, Result};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const TAG: &[u8] = b"CEC-NAM-PRIVATE\x01";
const REQUEST_TAG: &[u8] = b"CEC-NAM-PRIVATE\x02";
const RHO_TAG: &[u8] = b"CEC-W11-W15-S09-RHO\x01";
pub const REQUEST_ASSOCIATION_LEN: usize = 65;
pub const REQUEST_PAYLOAD_LEN: usize = PAYLOAD_LEN + REQUEST_ASSOCIATION_LEN;
pub const PAYLOAD_LEN: usize = TAG.len() + 32 + 32 + 2 + OPENING_LEN + 32 * 3 + 8 + 1;

/// Private claims only. Authentic signed request selection belongs to the caller.
/// The salt is a secret witness: never log this value or expose it publicly.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestAssociation {
    pub request_format: u8,
    pub digest: Id,
    pub salt: Id,
}
impl RequestAssociation {
    /// Choose once and durably retain with the approved original before proving.
    pub fn new(request_format: u8, digest: Id) -> Result<Self> {
        use rand::{TryRng, rngs::SysRng};
        if !matches!(request_format, 2 | 3) {
            return Err(Reject::Encoding);
        }
        let mut salt = Zeroizing::new([0; 32]);
        SysRng
            .try_fill_bytes(salt.as_mut())
            .map_err(|_| Reject::Artifact)?;
        Ok(Self {
            request_format,
            digest,
            salt: *salt,
        })
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !matches!(self.request_format, 2 | 3) {
            return Err(Reject::Encoding);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(REQUEST_ASSOCIATION_LEN));
        bytes.push(self.request_format);
        bytes.extend(self.digest);
        bytes.extend(self.salt);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REQUEST_ASSOCIATION_LEN || !matches!(bytes[0], 2 | 3) {
            return Err(Reject::Encoding);
        }
        let mut reader = crate::Reader::new(&bytes[1..]);
        let association = Self {
            request_format: bytes[0],
            digest: reader.array()?,
            salt: reader.array()?,
        };
        reader.end()?;
        Ok(association)
    }
    /// Exact packet transcript; rejection sampling never masks or reduces a hash.
    fn rho(
        &self,
        context: &Id,
        output_index: u16,
        asset: AssetId,
        amount: u64,
        owner: FieldBytes,
    ) -> Result<FieldBytes> {
        if !matches!(self.request_format, 2 | 3) {
            return Err(Reject::Encoding);
        }
        if usize::from(output_index) >= OUTPUTS || amount == 0 {
            return Err(Reject::Bounds);
        }
        // One zeroizing transcript, reused unchanged for each counter. No counter
        // is retained: readers must select the first admissible hash themselves.
        let mut transcript = Zeroizing::new(Vec::with_capacity(RHO_TAG.len() + 175));
        transcript.extend(RHO_TAG);
        transcript.push(self.request_format);
        transcript.extend(self.digest);
        transcript.extend(context);
        transcript.extend(output_index.to_le_bytes());
        transcript.extend(asset);
        transcript.extend(amount.to_le_bytes());
        transcript.extend(owner.bytes());
        transcript.extend(self.salt);
        transcript.extend(0u32.to_le_bytes());
        let counter_offset = transcript.len() - 4;
        for counter in 0u32..1024 {
            transcript[counter_offset..].copy_from_slice(&counter.to_le_bytes());
            let mut candidate: Id = Sha256::digest(transcript.as_slice()).into();
            let field = FieldBytes::new(candidate);
            candidate.zeroize();
            if let Ok(rho) = field {
                if !rho.is_zero() {
                    return Ok(rho);
                }
            }
        }
        Err(Reject::Encoding)
    }
    /// Construct DATA using the actual existing NAM note relation.
    pub fn opening(
        &self,
        context: &Id,
        output_index: u16,
        asset: AssetId,
        amount: u64,
        owner: FieldBytes,
    ) -> Result<Opening> {
        let opening = Opening {
            asset,
            amount,
            owner,
            rho: self.rho(context, output_index, asset, amount, owner)?,
        };
        opening.validate()?;
        Ok(opening)
    }
    /// Compare actual opening and commitment. Success authenticates neither the
    /// request body nor history, finality, payment, sender or spendability.
    pub fn check(
        &self,
        context: &Id,
        output_index: u16,
        opening: &Opening,
        commitment: FieldBytes,
    ) -> Result<()> {
        if self.rho(
            context,
            output_index,
            opening.asset,
            opening.amount,
            opening.owner,
        )? != opening.rho
            || commitment.is_zero()
            || opening.commitment()? != commitment
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
}
impl Drop for RequestAssociation {
    fn drop(&mut self) {
        self.request_format.zeroize();
        self.digest.zeroize();
        self.salt.zeroize();
    }
}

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
    pub request: Option<RequestAssociation>,
}
impl Payload {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if usize::from(self.output_index) >= OUTPUTS {
            return Err(Reject::Bounds);
        }
        let opening = self.opening.encode()?;
        if let Some(request) = &self.request {
            request.check(
                &self.context,
                self.output_index,
                &self.opening,
                self.opening.commitment()?,
            )?;
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(if self.request.is_some() {
            REQUEST_PAYLOAD_LEN
        } else {
            PAYLOAD_LEN
        }));
        bytes.extend(if self.request.is_some() {
            REQUEST_TAG
        } else {
            TAG
        });
        bytes.extend(self.context);
        bytes.extend(self.transaction);
        bytes.extend(self.output_index.to_le_bytes());
        bytes.extend_from_slice(&opening);
        bytes.extend(self.association.recipient);
        bytes.extend(self.association.delivery_key);
        bytes.extend(self.association.recovery_key);
        bytes.extend(self.association.generation.to_le_bytes());
        bytes.push(self.association.purpose as u8);
        if let Some(request) = &self.request {
            bytes.extend(request.encode()?.as_slice());
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let has_request = match (bytes.len(), bytes.get(..TAG.len())) {
            (PAYLOAD_LEN, Some(tag)) if tag == TAG => false,
            (REQUEST_PAYLOAD_LEN, Some(tag)) if tag == REQUEST_TAG => true,
            _ => return Err(Reject::Encoding),
        };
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
        let request = if has_request {
            let raw = Zeroizing::new(reader.array::<REQUEST_ASSOCIATION_LEN>()?);
            let request = RequestAssociation::decode(raw.as_ref())?;
            request.check(&context, output_index, &opening, opening.commitment()?)?;
            Some(request)
        } else {
            None
        };
        reader.end()?;
        Ok(Self {
            context,
            transaction,
            output_index,
            opening,
            association,
            request,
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
        if let Some(request) = &self.request {
            request.check(context, self.output_index, &self.opening, *expected)?;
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
            request: None,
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
    fn request(format: u8) -> RequestAssociation {
        RequestAssociation {
            request_format: format,
            digest: [21; 32],
            salt: [22; 32],
        }
    }
    fn vector_owner() -> FieldBytes {
        FieldBytes::from_field(Fp::from(11))
    }
    #[test]
    fn request_rho_vectors_use_first_nonzero_canonical_hash_and_real_commitment() {
        let expected = [
            [
                162, 6, 190, 182, 149, 38, 41, 31, 223, 149, 235, 67, 11, 128, 75, 128, 34, 33, 70,
                112, 206, 30, 39, 98, 152, 103, 170, 191, 26, 50, 247, 63,
            ],
            [
                241, 185, 147, 140, 87, 166, 195, 160, 174, 194, 106, 107, 86, 34, 45, 45, 214, 99,
                139, 134, 113, 226, 23, 144, 82, 220, 144, 145, 155, 161, 134, 4,
            ],
        ];
        for (i, format) in [2, 3].into_iter().enumerate() {
            let request = request(format);
            let opening = request
                .opening(&[1; 32], 6, NATIVE, 13, vector_owner())
                .unwrap();
            assert_eq!(opening.rho.bytes(), expected[i]);
            // Public vector counters are 2 and 7. Earlier raw SHA256 outputs
            // are noncanonical; a later canonical counter must also refuse.
            let mut transcript = RHO_TAG.to_vec();
            transcript.push(format);
            transcript.extend([21; 32]);
            transcript.extend([1; 32]);
            transcript.extend(6u16.to_le_bytes());
            transcript.extend(NATIVE);
            transcript.extend(13u64.to_le_bytes());
            transcript.extend(vector_owner().bytes());
            transcript.extend([22; 32]);
            let first_counter = [2u32, 7][i];
            for counter in 0..first_counter {
                let mut candidate = transcript.clone();
                candidate.extend(counter.to_le_bytes());
                assert!(FieldBytes::new(Sha256::digest(candidate).into()).is_err());
            }
            let later_rho = (first_counter + 1..1024)
                .find_map(|counter| {
                    let mut candidate = transcript.clone();
                    candidate.extend(counter.to_le_bytes());
                    FieldBytes::new(Sha256::digest(candidate).into())
                        .ok()
                        .filter(|rho| !rho.is_zero())
                })
                .unwrap();
            let mut later = opening.clone();
            later.rho = later_rho;
            assert!(
                request
                    .check(&[1; 32], 6, &later, later.commitment().unwrap())
                    .is_err()
            );
            let commitment = opening.commitment().unwrap();
            assert!(request.check(&[1; 32], 6, &opening, commitment).is_ok());
            assert!(
                request
                    .opening(&[1; 32], 6, NATIVE, 13, vector_owner())
                    .unwrap()
                    == opening
            );
            assert!(request.check(&[2; 32], 6, &opening, commitment).is_err());
            assert!(request.check(&[1; 32], 5, &opening, commitment).is_err());
            assert!(
                request
                    .opening(&[1; 32], 7, NATIVE, 13, vector_owner())
                    .is_err()
            );
            assert!(
                request
                    .opening(&[1; 32], 6, NATIVE, 0, vector_owner())
                    .is_err()
            );
            assert!(
                request
                    .check(&[1; 32], 6, &opening, FieldBytes::from_field(Fp::from(1)))
                    .is_err()
            );
            for field in 0..3 {
                let mut changed = request.clone();
                match field {
                    0 => changed.request_format = if format == 2 { 3 } else { 2 },
                    1 => changed.digest[0] ^= 1,
                    2 => changed.salt[0] ^= 1,
                    _ => unreachable!(),
                }
                assert!(changed.check(&[1; 32], 6, &opening, commitment).is_err());
            }
            for field in 0..4 {
                let mut changed = opening.clone();
                match field {
                    0 => changed.asset[0] ^= 1,
                    1 => changed.amount += 1,
                    2 => changed.owner = FieldBytes::from_field(Fp::from(12)),
                    3 => changed.rho = FieldBytes::from_field(Fp::from(9)),
                    _ => unreachable!(),
                }
                // Even a replacement commitment to the altered opening cannot
                // preserve the original request-derived witness.
                assert!(
                    request
                        .check(&[1; 32], 6, &changed, changed.commitment().unwrap())
                        .is_err()
                );
            }
        }
    }
    #[test]
    fn request_claim_codec_and_fresh_os_salts() {
        let a = RequestAssociation::new(2, [21; 32]).unwrap();
        let b = RequestAssociation::new(2, [21; 32]).unwrap();
        assert!(a.salt != b.salt);
        let bytes = a.encode().unwrap();
        assert_eq!(bytes.len(), REQUEST_ASSOCIATION_LEN);
        assert!(RequestAssociation::decode(&bytes).unwrap() == a);
        for cut in 0..REQUEST_ASSOCIATION_LEN {
            assert!(RequestAssociation::decode(&bytes[..cut]).is_err());
        }
        let mut bad = bytes.to_vec();
        bad.push(0);
        assert!(RequestAssociation::decode(&bad).is_err());
        for format in [0, 1, 4, 255] {
            bad = bytes.to_vec();
            bad[0] = format;
            assert!(RequestAssociation::decode(&bad).is_err());
            assert!(RequestAssociation::new(format, [21; 32]).is_err());
        }
    }
    #[test]
    fn payload_versions_preserve_exact_v1_and_strict_request_extension() {
        let mut p = payload();
        let v1 = p.encode().unwrap();
        // Frozen historical layout, independent of the version-selecting writer.
        let mut legacy = b"CEC-NAM-PRIVATE\x01".to_vec();
        legacy.extend([1; 32]);
        legacy.extend([2; 32]);
        legacy.extend(6u16.to_le_bytes());
        legacy.extend(p.opening.encode().unwrap().as_slice());
        legacy.extend([3; 32]);
        legacy.extend([4; 32]);
        legacy.extend([5; 32]);
        legacy.extend(0u64.to_le_bytes());
        legacy.push(1);
        assert_eq!(PAYLOAD_LEN, 291);
        assert_eq!(REQUEST_PAYLOAD_LEN, 356);
        assert_eq!(v1.as_slice(), legacy.as_slice());
        assert!(Payload::decode(&v1).unwrap().request.is_none());
        for format in [2, 3] {
            let r = request(format);
            p.opening = r
                .opening(&p.context, p.output_index, NATIVE, 13, vector_owner())
                .unwrap();
            p.request = Some(r);
            let bytes = p.encode().unwrap();
            assert_eq!(bytes.len(), REQUEST_PAYLOAD_LEN);
            assert!(bytes.starts_with(REQUEST_TAG));
            assert!(Payload::decode(&bytes).unwrap() == p);
            for cut in 0..REQUEST_PAYLOAD_LEN {
                assert!(Payload::decode(&bytes[..cut]).is_err());
            }
            let mut bad = bytes.to_vec();
            bad.push(0);
            assert!(Payload::decode(&bad).is_err());
            bad = bytes.to_vec();
            bad[TAG.len() - 1] = 1;
            assert!(Payload::decode(&bad).is_err());
            for offset in [
                TAG.len(),
                TAG.len() + 64,
                PAYLOAD_LEN,
                PAYLOAD_LEN + 1,
                REQUEST_PAYLOAD_LEN - 1,
            ] {
                bad = bytes.to_vec();
                bad[offset] ^= 1;
                assert!(Payload::decode(&bad).is_err());
            }
            let mut changed = p.clone();
            changed.request.as_mut().unwrap().salt[0] ^= 1;
            assert!(changed.encode().is_err());
        }
        let mut fake_extension = v1.to_vec();
        fake_extension[TAG.len() - 1] = 2;
        fake_extension.extend(request(2).encode().unwrap().as_slice());
        assert!(Payload::decode(&fake_extension).is_err());
    }
}
