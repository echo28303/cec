//! Independent-party signatures over the existing canonical whole-order terms.
//! These helpers authenticate negotiation bytes. They grant no funding, chain
//! observation, private payout, signer or disclosure authority; acceptance must
//! still perform the caller's own network and payout checks through the engine.
use crate::{
    Error, Hash, Result, hash,
    terms::{Agreement, Role, SignedAgreement},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// A CEC contributor's signed offer. No counterparty private key is required.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOffer {
    pub terms: Agreement,
    pub cec_signature: Vec<u8>,
}

impl SignedOffer {
    pub fn create(terms: Agreement, cec: &SigningKey) -> Result<Self> {
        let bytes = terms.canonical()?;
        if cec.verifying_key().to_bytes() != terms.cec_identity {
            return Err(Error::Signature);
        }
        Ok(Self {
            terms,
            cec_signature: cec.sign(&bytes).to_bytes().to_vec(),
        })
    }

    /// Strictly verify the first signature before displaying or counter-signing.
    pub fn verify(&self) -> Result<Hash> {
        let bytes = self.terms.canonical()?;
        let key =
            VerifyingKey::from_bytes(&self.terms.cec_identity).map_err(|_| Error::Signature)?;
        let signature = Signature::from_slice(&self.cec_signature).map_err(|_| Error::Signature)?;
        key.verify_strict(&bytes, &signature)
            .map_err(|_| Error::Signature)?;
        Ok(hash(&bytes))
    }

    /// Preserve the existing invitation wire shape, with an absent second signature.
    pub fn from_partial(quote: SignedAgreement) -> Result<Self> {
        if !quote.external_signature.is_empty() {
            return Err(Error::Signature);
        }
        let offer = Self {
            terms: quote.terms,
            cec_signature: quote.cec_signature,
        };
        offer.verify()?;
        Ok(offer)
    }

    pub fn to_partial(self) -> Result<SignedAgreement> {
        self.verify()?;
        Ok(SignedAgreement {
            terms: self.terms,
            cec_signature: self.cec_signature,
            external_signature: Vec::new(),
        })
    }

    /// The external contributor signs with only its own identity after verifying
    /// the original offer. The canonical order and first signature stay unchanged.
    pub fn countersign(self, external: &SigningKey) -> Result<SignedAgreement> {
        self.verify()?;
        if external.verifying_key().to_bytes() != self.terms.external_identity {
            return Err(Error::Signature);
        }
        let external_signature = external.sign(&self.terms.canonical()?).to_bytes().to_vec();
        let signed = SignedAgreement {
            terms: self.terms,
            cec_signature: self.cec_signature,
            external_signature,
        };
        signed.verify()?;
        Ok(signed)
    }
}

/// Verify both signatures and the importing party's independently retained
/// identity. The caller must separately check its expected destinations, native
/// context and (for the secret owner) hashlock before durable acceptance.
pub fn verify_imported(quote: &SignedAgreement, role: Role, own_identity: Hash) -> Result<Hash> {
    let digest = quote.verify()?;
    let bound = match role {
        Role::CecContributor => quote.terms.cec_identity,
        Role::ExternalContributor => quote.terms.external_identity,
    };
    if bound != own_identity {
        return Err(Error::Signature);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terms::{DeadlinePolicy, ExternalNetwork, FeePolicy};

    fn terms() -> Agreement {
        let epoch = 1_700_000_000;
        Agreement {
            schema: 1,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::Bitcoin {
                genesis: [3; 32],
                script_template: [4; 32],
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 1000,
            external_min_receive: 900,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: 10,
                external_claim_max: 10,
                external_refund_max: 10,
                external_withdrawal_max: 0,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![1; 43],
            cec_refund_destination: vec![2; 43],
            external_claim_destination: vec![3; 22],
            external_refund_destination: vec![4; 22],
            hashlock: [7; 32],
            cec_expiry: epoch + 500,
            cec_activation_cutoff: epoch + 100,
            cec_minimum_remaining: 200,
            cec_fee_policy: [5; 32],
            external_expiry: epoch + 200,
            quote_expiry: epoch + 100,
            confirmation_policy: [5; 32],
            deadlines: DeadlinePolicy {
                cec_refund_earliest: epoch + 498,
                external_refund_earliest: epoch + 199,
                external_refund_latest: epoch + 231,
                external_resolution_budget: 30,
                secret_observation_budget: 10,
                cec_claim_budget: 20,
                cec_recovery_budget: 20,
                external_claim_budget: 10,
                safety_margin: 5,
                max_observation_age: 10,
                cec_clock_lag_max: 60,
                external_clock_lag_max: 30,
                clock_uncertainty: 1,
                latest_new_exposure: epoch + 180,
            },
            nonce: [6; 32],
            cec_identity: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
            external_identity: SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            adapter_version: 1,
        }
    }

    // Each helper represents a separate party and takes only that party's key.
    fn cec_offer() -> SignedOffer {
        SignedOffer::create(terms(), &SigningKey::from_bytes(&[1; 32])).unwrap()
    }
    fn external_sign(offer: SignedOffer) -> Result<SignedAgreement> {
        offer.countersign(&SigningKey::from_bytes(&[2; 32]))
    }

    #[test]
    fn independent_offer_countersign_import_preserves_canonical_order_and_wire() {
        let offer = cec_offer();
        let canonical = offer.terms.canonical().unwrap();
        let first_signature = offer.cec_signature.clone();
        let digest = offer.verify().unwrap();
        let partial = offer.to_partial().unwrap();
        assert!(partial.external_signature.is_empty());
        let bytes = serde_json::to_vec(&partial).unwrap();
        let partial: SignedAgreement = serde_json::from_slice(&bytes).unwrap();
        let signed = external_sign(SignedOffer::from_partial(partial).unwrap()).unwrap();
        assert_eq!(signed.terms.canonical().unwrap(), canonical);
        assert_eq!(signed.cec_signature, first_signature);
        assert_eq!(signed.verify(), Ok(digest));
        for (role, identity) in [
            (Role::CecContributor, signed.terms.cec_identity),
            (Role::ExternalContributor, signed.terms.external_identity),
        ] {
            assert_eq!(verify_imported(&signed, role, identity), Ok(digest));
        }
        assert_eq!(
            SignedAgreement::from_json(&serde_json::to_vec(&signed).unwrap())
                .unwrap()
                .verify(),
            Ok(digest)
        );
    }

    #[test]
    fn wrong_party_keys_and_import_identity_are_rejected() {
        assert!(matches!(
            SignedOffer::create(terms(), &SigningKey::from_bytes(&[2; 32])),
            Err(Error::Signature)
        ));
        assert!(matches!(
            cec_offer().countersign(&SigningKey::from_bytes(&[1; 32])),
            Err(Error::Signature)
        ));
        let signed = external_sign(cec_offer()).unwrap();
        assert_eq!(
            verify_imported(
                &signed,
                Role::CecContributor,
                signed.terms.external_identity
            ),
            Err(Error::Signature)
        );
        assert_eq!(
            verify_imported(
                &signed,
                Role::ExternalContributor,
                signed.terms.cec_identity
            ),
            Err(Error::Signature)
        );
    }

    #[test]
    fn changed_order_is_rejected_before_counterparty_signing() {
        let mutations: [fn(&mut Agreement); 5] = [
            |a| {
                a.cec_gross += 1;
                a.cec_min_receive += 1;
            },
            |a| {
                a.cec_claim_destination[0] ^= 1;
            },
            |a| {
                a.cec_network[0] ^= 1;
            },
            |a| {
                a.quote_expiry += 1;
            },
            |a| {
                a.hashlock[0] ^= 1;
            },
        ];
        for mutate in mutations {
            let mut offer = cec_offer();
            mutate(&mut offer.terms);
            offer.terms.validate().unwrap();
            assert_eq!(offer.verify(), Err(Error::Signature));
            assert!(matches!(external_sign(offer), Err(Error::Signature)));
        }
    }

    #[test]
    fn malformed_offer_and_nonpartial_wire_are_rejected() {
        for signature in [vec![], vec![0; 63], vec![0; 64], vec![0; 65]] {
            let mut offer = cec_offer();
            offer.cec_signature = signature;
            assert_eq!(offer.verify(), Err(Error::Signature));
            assert!(matches!(external_sign(offer), Err(Error::Signature)));
        }
        let mut partial = cec_offer().to_partial().unwrap();
        partial.external_signature.push(0);
        assert!(matches!(
            SignedOffer::from_partial(partial),
            Err(Error::Signature)
        ));
        let signed = external_sign(cec_offer()).unwrap();
        assert!(matches!(
            SignedOffer::from_partial(signed),
            Err(Error::Signature)
        ));
        let mut partial = cec_offer().to_partial().unwrap();
        partial.cec_signature[0] ^= 1;
        assert!(matches!(
            SignedOffer::from_partial(partial),
            Err(Error::Signature)
        ));
    }
}
