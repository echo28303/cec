//! S01 approval to the current protected native proof intent. This is an off-chain comparison
//! boundary, not note authority, authenticated state, or native admission.
use crate::{Error, Result, nam_terms::*};
use cec_nam::{digest, note::FieldBytes, operation::Context, swap::NativeIntent};

/// Deterministic mapping only. An incoming Terms value is NOT approved by this
/// helper; use ApprovedNativeIntent::approve with independently retained policy.
pub fn native_intent(terms: &Terms) -> Result<NativeIntent> {
    terms.validate()?;
    let c = &terms.context;
    let native_bindings = cec_nam::swap::native_bindings(
        c.network,
        c.configuration,
        c.suite,
        c.profile,
        c.engine_genesis,
    );
    // Fixed tuple order, using S01's strict descriptor and Timing struct codecs.
    // This carries signed external references, not external-chain verification.
    let external = serde_json::to_vec(&(
        &terms.external,
        &terms.timing,
        terms.execution_policy,
        terms.finality_policy,
        terms.asset_behavior_policy,
    ))
    .map_err(|_| Error::Terms)?;
    Ok(NativeIntent {
        context: Context {
            bootstrap: c.nam.bootstrap,
            genesis: c.nam.genesis,
            proof: c.nam.proof,
            policy: c.nam.policy,
        },
        terms: terms.digest()?,
        nonce: terms.nonce,
        asset: terms.native_asset,
        principal: terms.native_atoms,
        claim_owner: FieldBytes::new(terms.beneficiaries.native_claim).map_err(|_| Error::Terms)?,
        refund_owner: FieldBytes::new(terms.beneficiaries.native_refund)
            .map_err(|_| Error::Terms)?,
        condition: terms.hashlock,
        refund_after: terms.timing.native_refund,
        funding_fee_cap: terms.fees.native_funding.ceiling,
        claim_fee_cap: terms.fees.native_claim.ceiling,
        refund_fee_cap: terms.fees.native_refund.ceiling,
        native_bindings,
        external_bindings: digest(b"CEC-SWAPS/external-bindings/v1", &[&external]),
    })
}

/// Immutable, retained approval. There is no unchecked or deserializing
/// constructor. Restoration reauthenticates the original agreement and
/// independently retained approval through the checked `restore` boundary.
#[derive(Clone)]
pub struct ApprovedNativeIntent {
    intent: NativeIntent,
    terms: Terms,
}
impl ApprovedNativeIntent {
    /// `expected` comes from local approval; `actual_native` comes from the
    /// independently selected native environment, never the incoming agreement.
    /// The bilateral digest authenticates Terms, then full structural equality
    /// compares every mapped field. A matching opaque terms ID alone is unused
    /// as evidence that the supplied monetary fields match those signatures.
    pub fn approve(
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        supplied: &NativeIntent,
        now: u64,
    ) -> Result<Self> {
        let approved = Self::restore(signed, expected, actual_native, supplied)?;
        approved.check_new_funding(supplied, now)?;
        Ok(approved)
    }

    /// Reauthenticate owner-store/archive approval for an existing protected
    /// trade without inventing an earlier negotiation clock. The independent
    /// expected approval and native environment must not originate in the
    /// incoming agreement/opening. This confers no evidence of funding or
    /// refund maturity; native admission owns those separate checks.
    pub fn restore(
        signed: &SignedTerms,
        expected: &ExpectedTerms,
        actual_native: &NativeContext,
        supplied: &NativeIntent,
    ) -> Result<Self> {
        signed.verify_retained(expected)?;
        let terms = &signed.offer.terms;
        if actual_native != &terms.context {
            return Err(Error::Terms);
        }
        let intent = native_intent(terms)?;
        intent.validate().map_err(|_| Error::Terms)?;
        if supplied != &intent {
            return Err(Error::Terms);
        }
        Ok(Self {
            intent,
            terms: terms.clone(),
        })
    }

    /// New exposure must recheck the real supplied time at approval/funding.
    /// This gate is not a clock certificate or native backing authorization.
    pub fn check_new_funding(&self, supplied: &NativeIntent, now: u64) -> Result<()> {
        if supplied != &self.intent {
            return Err(Error::Terms);
        }
        self.terms.check_negotiation_time(now)
    }
    pub fn check_new_reveal(&self, supplied: &NativeIntent, now: u64) -> Result<()> {
        if supplied != &self.intent {
            return Err(Error::Terms);
        }
        self.terms.check_reveal_time(now)
    }
    pub fn reveal_before(&self) -> Result<u64> {
        self.terms.timing.reveal_before(&self.terms.external)
    }
    pub fn funding_before(&self) -> u64 {
        self.terms
            .timing
            .quote_expiry
            .min(self.terms.timing.last_new_exposure)
    }

    /// The retained signed timing policy; callers still authenticate the clocks
    /// and current backing at their own release boundary.
    pub fn timing(&self) -> &Timing {
        &self.terms.timing
    }

    /// Protective resolution uses this previously validated immutable intent.
    /// Quote expiry does not revoke an already funded escrow's protection.
    /// Native admission independently establishes actual funding and current eligibility.
    pub fn intent(&self) -> &NativeIntent {
        &self.intent
    }
}
