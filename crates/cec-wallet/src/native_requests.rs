//! Signed fixed-amount request inspection. These results are unapproved DATA;
//! contact acceptance and any financial command remain separate native actions.
use crate::{
    Id, Result, WalletError,
    native_network::{NativeNetwork, ViewToken},
    native_session::{NativeWallet, RecipientTrust, Session},
    receiving_package::ReceivingPackage,
};
use cec_crypto::{
    pndr_contacts::{ContactPublicKey, RequestContext, SignedFixedRequest},
    pndr_nd1::Context,
};

/// Independently authenticated request and complete receiving history. Possession
/// grants no contact trust, reservation, spending approval or fulfillment claim.
pub struct FixedRequestProposal {
    request: SignedFixedRequest,
    receiving: ReceivingPackage,
}
impl std::fmt::Debug for FixedRequestProposal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FixedRequestProposal([UNAPPROVED DATA REDACTED])")
    }
}
impl FixedRequestProposal {
    pub fn request(&self) -> &SignedFixedRequest {
        &self.request
    }
    pub fn receiving(&self) -> &ReceivingPackage {
        &self.receiving
    }
    /// Exact unapproved payment terms for a later, separate Send review. This
    /// does not accept the recipient, quote fees, reserve inputs or dispatch.
    pub fn payment_proposal(&self) -> crate::pndr_api::PaymentLeg {
        let body = self.request.body();
        crate::pndr_api::PaymentLeg {
            root_hex: hex::encode(body.requester.contact_exchange_bytes()),
            asset_hex: hex::encode(body.asset),
            amount: body.amount,
        }
    }
}

fn request_context(delivery: &Context) -> RequestContext {
    RequestContext {
        network: delivery.network(),
        config: delivery.config(),
        profile: delivery.profile(),
        genesis: delivery.genesis(),
    }
}

/// The intended recipient root, full delivery context and destination must come
/// from the caller's independent selection, never from the imported object.
/// This function does not access or mutate wallet state.
#[allow(clippy::too_many_arguments)]
pub fn verify_fixed_request_proposal(
    signed: &[u8],
    intended_recipient: ContactPublicKey,
    expected_delivery: &Context,
    expected_destination: Id,
    complete_receiving_package: &[u8],
    payer: ContactPublicKey,
    trusted_now: u64,
) -> Result<FixedRequestProposal> {
    let request = SignedFixedRequest::parse(signed).map_err(|_| WalletError::Request)?;
    request
        .verify_for(
            intended_recipient,
            &request_context(expected_delivery),
            payer,
            trusted_now,
        )
        .map_err(|_| WalletError::Request)?;
    let receiving = ReceivingPackage::verify(
        complete_receiving_package,
        intended_recipient,
        expected_delivery,
        expected_destination,
        trusted_now,
    )?;
    let body = request.body();
    if body.receiving_bundle_id != receiving.bundle_id()
        || body.receiving_bundle_generation != receiving.generation()
        || body.receiving_policy_commitment != receiving.policy_commitment()
        || body.destination != receiving.destination()
        || body.issued_at < receiving.issued_at()
        || body.expires_at > receiving.valid_until()
    {
        return Err(WalletError::Request);
    }
    Ok(FixedRequestProposal { request, receiving })
}

/// Ephemeral native inspection tied to the exact protected payer/session and
/// network selection. Publication rechecks those guards and current expiry.
pub struct NativeFixedRequestProposal {
    scope: Id,
    token: ViewToken,
    proposal: FixedRequestProposal,
}
impl std::fmt::Debug for NativeFixedRequestProposal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeFixedRequestProposal([REDACTED])")
    }
}
impl NativeFixedRequestProposal {
    pub fn publish<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        publish: impl FnOnce(&FixedRequestProposal) -> T,
    ) -> Result<T> {
        wallet.check_recipient_trust(session, trust, network, &self.token)?;
        if trust.request_scope().0 != self.scope {
            return Err(WalletError::RecoveryGuarded);
        }
        let now = trust.request_now()?;
        let body = self.proposal.request.body();
        if now < body.issued_at
            || now >= body.expires_at
            || now < self.proposal.receiving.issued_at()
            || now >= self.proposal.receiving.valid_until()
        {
            return Err(WalletError::Request);
        }
        // Publication holds the attached native authority against concurrent
        // Lock. The closure must not reenter native authority or routing.
        network.publish(&self.token, || publish(&self.proposal))
    }
}

impl NativeWallet {
    /// Inspect incoming signed bytes using the actual protected payer identity.
    /// An unaccepted recipient remains unaccepted. This route never creates a
    /// financial original, quote, reservation, signature or mailbox job.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_fixed_request(
        &self,
        session: &Session,
        trust: &mut RecipientTrust,
        network: &NativeNetwork,
        token: &ViewToken,
        signed: &[u8],
        intended_recipient: ContactPublicKey,
        expected_delivery: &Context,
        expected_destination: Id,
        complete_receiving_package: &[u8],
    ) -> Result<NativeFixedRequestProposal> {
        self.check_recipient_trust(session, trust, network, token)?;
        let (scope, payer, context) = trust.request_scope();
        if context != request_context(expected_delivery) {
            return Err(WalletError::Network);
        }
        let proposal = verify_fixed_request_proposal(
            signed,
            intended_recipient,
            expected_delivery,
            expected_destination,
            complete_receiving_package,
            ContactPublicKey::parse(payer).map_err(|_| WalletError::RecoveryGuarded)?,
            trust.request_now()?,
        )?;
        self.check_recipient_trust(session, trust, network, token)?;
        network.publish(token, || NativeFixedRequestProposal {
            scope,
            token: token.clone(),
            proposal,
        })
    }
}
