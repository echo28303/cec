//! Canonical parsing shared by validation and bounded synchronization hints.
//! A hint carries no proof, authorization, root-membership or money authority.

use super::{
    Authorized, Bundle, CryptoError, HEADER_BYTES, PAYMENT_BYTES, PAYMENT_FLAGS, PaymentContext,
    PaymentKind, Result, parse_bundle,
};

/// Only canonical parsing constructs this advisory value. In particular it is
/// not a VerifiedPayment and cannot be supplied to a ledger/store transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnverifiedAnchorHint([u8; 32]);

impl UnverifiedAnchorHint {
    pub fn root(self) -> [u8; 32] {
        self.0
    }
}

pub(super) fn parse_payment(
    bytes: &[u8],
    context: &PaymentContext,
) -> Result<Bundle<Authorized, i64>> {
    if bytes.len() != PAYMENT_BYTES {
        return Err(CryptoError::Malformed("payment length"));
    }
    let kind = PaymentKind::try_from(bytes[HEADER_BYTES - 1])?;
    if bytes[..HEADER_BYTES] != context.header_bytes_for(kind)? {
        return Err(CryptoError::WrongContext);
    }
    let bundle = parse_bundle(&bytes[HEADER_BYTES..], PAYMENT_FLAGS)?;
    if *bundle.value_balance() < 0
        || u64::try_from(*bundle.value_balance()).ok() != Some(context.fee)
    {
        return Err(CryptoError::InvalidFee);
    }
    Ok(bundle)
}

/// Use only after ordinary validation returned UnknownAnchor. This repeats
/// its exact bounded context/body/fee parsing, but deliberately performs no
/// native proof/signature verification and admits no root. The caller may
/// retain only the small hint for a rate-limited synchronization attempt.
pub fn unverified_anchor_hint(
    bytes: &[u8],
    context: &PaymentContext,
) -> Result<UnverifiedAnchorHint> {
    Ok(UnverifiedAnchorHint(
        parse_payment(bytes, context)?.anchor().to_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BODY_BYTES, PROOF_BYTES};

    // These are the existing explicitly public native known-answer vectors;
    // no wallet seed, private witness, or runtime file is read by this test.
    const PAYMENT: &[u8] = include_bytes!("../../../artifacts/native-vectors/payment.bin");

    fn context() -> PaymentContext {
        PaymentContext {
            network_id: [1; 32],
            config_hash: [2; 32],
            profile_id: [3; 32],
            fee: 1,
        }
    }

    #[test]
    fn hint_is_only_canonical_parsing_and_never_native_verification() {
        let context = context();
        let expected = parse_bundle(&PAYMENT[HEADER_BYTES..], PAYMENT_FLAGS)
            .unwrap()
            .anchor()
            .to_bytes();
        assert_eq!(
            unverified_anchor_hint(PAYMENT, &context).unwrap().root(),
            expected
        );
        let mut bad_proof = PAYMENT.to_vec();
        bad_proof[HEADER_BYTES + BODY_BYTES - PROOF_BYTES] ^= 1;
        assert_eq!(
            unverified_anchor_hint(&bad_proof, &context).unwrap().root(),
            expected
        );
        let mut bad_authorization = PAYMENT.to_vec();
        bad_authorization[HEADER_BYTES + BODY_BYTES] ^= 1;
        assert_eq!(
            unverified_anchor_hint(&bad_authorization, &context)
                .unwrap()
                .root(),
            expected
        );
    }

    #[test]
    fn hint_refuses_wrong_context_fee_length_and_noncanonical_native_fields() {
        let context = context();
        for field in [0, 2, 34, 66, 98, 106, 114] {
            let mut payment = PAYMENT.to_vec();
            payment[field] ^= 1;
            assert_eq!(
                unverified_anchor_hint(&payment, &context),
                Err(CryptoError::WrongContext)
            );
        }
        for length in [0, 1, HEADER_BYTES, PAYMENT_BYTES - 1, PAYMENT_BYTES + 1] {
            assert!(unverified_anchor_hint(&vec![0; length], &context).is_err());
        }
        let mut wrong_balance = PAYMENT.to_vec();
        wrong_balance[HEADER_BYTES + 1..HEADER_BYTES + 9].copy_from_slice(&2_i64.to_le_bytes());
        assert_eq!(
            unverified_anchor_hint(&wrong_balance, &context),
            Err(CryptoError::InvalidFee)
        );
        for offset in [0, 41, 1682] {
            let mut payment = PAYMENT.to_vec();
            payment[HEADER_BYTES + offset] ^= 1;
            assert!(unverified_anchor_hint(&payment, &context).is_err());
        }
        let mut invalid_anchor = PAYMENT.to_vec();
        invalid_anchor[HEADER_BYTES + 9..HEADER_BYTES + 41].fill(255);
        assert!(unverified_anchor_hint(&invalid_anchor, &context).is_err());
    }

    #[test]
    #[ignore = "genuine native verification of public payment and adversarial hint boundary"]
    fn native_verifier_still_requires_committed_anchor_proof_and_authorization() {
        let context = context();
        let crypto = crate::NativeCrypto::new();
        let root = unverified_anchor_hint(PAYMENT, &context).unwrap().root();
        assert!(crypto.verify_payment(PAYMENT, &context, &[root]).is_ok());
        assert!(matches!(
            crypto.verify_payment(PAYMENT, &context, &[]),
            Err(CryptoError::UnknownAnchor)
        ));
        for offset in [
            HEADER_BYTES + BODY_BYTES - PROOF_BYTES,
            HEADER_BYTES + BODY_BYTES,
        ] {
            let mut invalid = PAYMENT.to_vec();
            invalid[offset] ^= 1;
            assert_eq!(
                unverified_anchor_hint(&invalid, &context).unwrap().root(),
                root
            );
            assert_eq!(
                crypto.verify_payment(&invalid, &context, &[root]).err(),
                // Complete unsigned bytes, including proof, enter the CEC
                // authorization digest. That earlier check rejects both.
                Some(CryptoError::InvalidAuthorization)
            );
            if offset == HEADER_BYTES + BODY_BYTES - PROOF_BYTES {
                // Independently demonstrate the malformed proof also fails
                // the actual pinned native verifier; no authorization bypass
                // or alternative production verifier is introduced.
                assert!(
                    parse_payment(&invalid, &context)
                        .unwrap()
                        .verify_proof(&crypto.verifying_key)
                        .is_err()
                );
            }
        }
    }
}
