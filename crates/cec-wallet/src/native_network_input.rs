//! Read-only signed-input observations for native network selection.
//!
//! The native host supplies installed routes and independent intended contacts,
//! payer and receiving context. Submitted bytes cannot install a route or supply
//! that trust. These observations are never an approval or spending capability;
//! the caller must validate the original rows again after an explicit switch and
//! obtain ordinary contextual approval. Later receiving generations require
//! the full signed history and matching current owner acceptance.

use crate::native_share::{
    MAX_COMPLETE_BYTES, ShareExpectations, SharePurpose, VerifiedShareProposal, decode_complete,
    verify_complete, verify_complete_receiving,
};
use crate::wallet_accounts::AccountContext;
use crate::{Id, Result, WalletError, pndr_send_contact::CheckedReceivingPolicy};
use cec_crypto::pndr_contacts::{
    ContactPublicKey, OBJECT_CAP, RequestContext, SignedFixedRequest, SignedPaymentRequest,
};
use cec_crypto::pndr_nd1::{Context, Purpose};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Reuse the actual payment output bound, rather than a historical fixture size.
pub const MAX_INPUT_ROWS: usize = cec_nam::note::OUTPUTS;
/// Preserve the aggregate input budget. A complete receiving envelope has
/// its own per-object codec bound.
pub const MAX_INPUT_BYTES: usize = MAX_INPUT_ROWS * 2 * OBJECT_CAP;
pub const MAX_INPUT_ROUTES: usize = 32;

/// Independently selected host DATA, not runtime/genesis authentication.
#[derive(Clone, Copy)]
pub struct InputRoute {
    pub id: Id,
    pub context: AccountContext,
    pub enabled: bool,
}

/// Borrowed private original bytes plus trust selected by the native host.
/// None of the expected fields may be appointed by renderer JSON or the input
/// itself. No Debug/serialization exposes recipient or request data.
pub enum SignedInput<'a> {
    Receiving {
        bytes: &'a [u8],
        intended_contact: ContactPublicKey,
        expected_delivery: &'a Context,
    },
    /// Complete CECSHARE bytes retained with the verified receiving draft.
    ReceivingEnvelope(ReceivingEnvelopeInput<'a>),
    /// Complete checked v3 fixed-request envelope, including receiving ancestry.
    FixedRequestEnvelope(FixedRequestEnvelopeInput<'a>),
    PaymentRequest {
        bytes: &'a [u8],
        intended_contact: ContactPublicKey,
        intended_payer: ContactPublicKey,
        receiving_bundle: &'a [u8],
        expected_delivery: &'a Context,
    },
    /// Bare keys and other text missing independent owning context/trust.
    ContextUnestablished { bytes: &'a [u8] },
    /// Unsupported URI, QR or future-purpose encodings are never converted.
    Unsupported { bytes: &'a [u8] },
}

/// Built from an existing receiving draft's protected expectations and the
/// independently configured account route. This is input DATA, without
/// recipient trust acceptance or authority to plan or spend.
#[derive(PartialEq, Eq)]
pub struct ReceivingEnvelopeInput<'a> {
    bytes: &'a [u8],
    intended_contact: ContactPublicKey,
    expected_delivery: Context,
    expected_destination: Id,
}

impl<'a> ReceivingEnvelopeInput<'a> {
    pub(crate) fn new(
        bytes: &'a [u8],
        root_hex: &str,
        account: AccountContext,
        destination: Id,
        delivery_generation: u64,
    ) -> Result<Self> {
        let mut root = [0; 32];
        hex::decode_to_slice(root_hex, &mut root).map_err(|_| WalletError::Request)?;
        let intended_contact = ContactPublicKey::parse(root).map_err(|_| WalletError::Request)?;
        let expected_delivery = Context::new(
            account.network,
            account.configuration,
            account.profile,
            account.genesis,
            Purpose::Delivery,
            1,
            delivery_generation,
        )
        .map_err(|_| WalletError::Request)?;
        Ok(Self {
            bytes,
            intended_contact,
            expected_delivery,
            expected_destination: destination,
        })
    }

    fn verify(&self, trusted_now: u64) -> Result<VerifiedShareProposal> {
        verify_complete_receiving(
            self.bytes,
            self.intended_contact,
            &self.expected_delivery,
            self.expected_destination,
            trusted_now,
        )
        .map_err(|_| WalletError::Request)
    }

    pub(super) fn batch_policy(&self, trusted_now: u64) -> Result<CheckedReceivingPolicy> {
        let receiving = crate::native_share::authenticate_retained_complete_receiving(
            self.bytes,
            self.intended_contact,
            &self.expected_delivery,
            self.expected_destination,
            trusted_now,
        )
        .map_err(|_| WalletError::Request)?;
        if receiving.generation() != 1 {
            return Err(WalletError::Request);
        }
        Ok(receiving.checked_policy().clone())
    }
}

/// Protected expectations captured by native intake after independent checks.
/// This optional draft extension has its own intent domain.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedRequestDraftInput {
    pub issuer: Id,
    pub request_id: Id,
    pub content_id: Id,
    pub(crate) destination: Id,
    pub(crate) delivery_generation: u64,
    pub(crate) payer: Id,
    pub(crate) envelope_digest: Id,
    pub(crate) verified_at: u64,
    pub(crate) expires_at: u64,
}

impl FixedRequestDraftInput {
    pub(crate) fn content_digest(bytes: &[u8]) -> Id {
        Sha256::digest(bytes).into()
    }

    pub(crate) fn current(&self, time: u64) -> bool {
        time >= self.verified_at && time < self.expires_at
    }
}

/// The checked native draft is the owner of these expectations. This input
/// carries data only and cannot authorize a quote, signature or payment.
#[derive(PartialEq, Eq)]
pub struct FixedRequestEnvelopeInput<'a> {
    receiving: ReceivingEnvelopeInput<'a>,
    expected: FixedRequestDraftInput,
    payer: ContactPublicKey,
}

impl<'a> FixedRequestEnvelopeInput<'a> {
    pub(crate) fn new(
        bytes: &'a [u8],
        root_hex: &str,
        account: AccountContext,
        expected: FixedRequestDraftInput,
    ) -> Result<Self> {
        if root_hex != hex::encode(expected.issuer)
            || expected.envelope_digest != FixedRequestDraftInput::content_digest(bytes)
        {
            return Err(WalletError::Request);
        }
        Ok(Self {
            receiving: ReceivingEnvelopeInput::new(
                bytes,
                root_hex,
                account,
                expected.destination,
                expected.delivery_generation,
            )?,
            expected,
            payer: ContactPublicKey::parse(expected.payer).map_err(|_| WalletError::Request)?,
        })
    }

    pub(crate) fn payer(&self) -> Id {
        self.expected.payer
    }

    fn verify(&self, trusted_now: u64) -> Result<VerifiedShareProposal> {
        if !self.expected.current(trusted_now) {
            return Err(WalletError::ContactExpired);
        }
        let proposal = verify_complete(
            self.receiving.bytes,
            &ShareExpectations {
                recipient: self.receiving.intended_contact,
                delivery: &self.receiving.expected_delivery,
                destination: self.receiving.expected_destination,
                payer: self.payer,
            },
            trusted_now,
        )
        .map_err(|_| WalletError::Request)?;
        let body = proposal
            .fixed_request()
            .ok_or(WalletError::Request)?
            .request()
            .body();
        if body.request_id != self.expected.request_id
            || body.expires_at != self.expected.expires_at
            || body.content_id().map_err(|_| WalletError::Request)? != self.expected.content_id
        {
            return Err(WalletError::Request);
        }
        Ok(proposal)
    }

    fn matches_payment(
        &self,
        leg: &crate::pndr_api::PaymentLeg,
        request_id: Option<&str>,
        memo: &str,
    ) -> bool {
        let Ok((SharePurpose::FixedRequest, _, signed)) = decode_complete(self.receiving.bytes)
        else {
            return false;
        };
        let Ok(request) = SignedFixedRequest::parse(signed) else {
            return false;
        };
        let body = request.body();
        body.requester == self.receiving.intended_contact
            && body.request_id == self.expected.request_id
            && leg.root_hex == hex::encode(self.expected.issuer)
            && leg.asset_hex == hex::encode(body.asset)
            && leg.amount == body.amount
            && request_id.is_some_and(|id| id == hex::encode(body.request_id))
            && memo.as_bytes() == body.memo.as_slice()
    }
}

impl SignedInput<'_> {
    /// Join validation to the exact persisted draft row, before preparation.
    /// Returned bytes are private input, never a status or telemetry field.
    pub fn raw_input_bytes(&self) -> &[u8] {
        match self {
            Self::Receiving { bytes, .. }
            | Self::PaymentRequest { bytes, .. }
            | Self::ContextUnestablished { bytes }
            | Self::Unsupported { bytes } => bytes,
            Self::ReceivingEnvelope(input) => input.bytes,
            Self::FixedRequestEnvelope(input) => input.receiving.bytes,
        }
    }

    /// For native recipient acceptance, authenticate the protected original
    /// and return the complete ordered signed history. The caller acquires and
    /// accepts the separate exact contact review from the selected owner.
    pub fn verify_receiving_envelope(&self, trusted_now: u64) -> Result<VerifiedShareProposal> {
        match self {
            Self::ReceivingEnvelope(input) => input.verify(trusted_now),
            Self::FixedRequestEnvelope(input) => input.verify(trusted_now),
            _ => Err(WalletError::Request),
        }
    }

    pub fn verify_fixed_request_envelope(&self, trusted_now: u64) -> Result<VerifiedShareProposal> {
        match self {
            Self::FixedRequestEnvelope(input) => input.verify(trusted_now),
            _ => Err(WalletError::Request),
        }
    }

    pub(crate) fn receiving_policy(&self, trusted_now: u64) -> Result<CheckedReceivingPolicy> {
        match self {
            Self::Receiving {
                bytes,
                intended_contact,
                expected_delivery,
            }
            | Self::PaymentRequest {
                receiving_bundle: bytes,
                intended_contact,
                expected_delivery,
                ..
            } => validate_receiving(bytes, *intended_contact, expected_delivery, trusted_now),
            Self::ReceivingEnvelope(input) => {
                let proposal = input.verify(trusted_now)?;
                Ok(proposal.receiving().checked_policy().clone())
            }
            Self::FixedRequestEnvelope(input) => {
                let proposal = input.verify(trusted_now)?;
                Ok(proposal.receiving().checked_policy().clone())
            }
            _ => Err(WalletError::Request),
        }
    }

    /// Join the original input to the ordinary quote's exact user fields.
    /// This checks terms only: signature/context validation remains mandatory
    /// through `validate_batch`, followed by fresh ordinary native approval.
    pub fn matches_payment(
        &self,
        leg: &crate::pndr_api::PaymentLeg,
        request_id: Option<&str>,
        memo: &str,
    ) -> bool {
        if !leg.valid() {
            return false;
        }
        match self {
            Self::Receiving {
                intended_contact, ..
            }
            | Self::ReceivingEnvelope(ReceivingEnvelopeInput {
                intended_contact, ..
            }) => {
                request_id.is_none()
                    && leg.root_hex == hex::encode(intended_contact.contact_exchange_bytes())
            }
            Self::PaymentRequest {
                bytes,
                intended_contact,
                ..
            } => {
                let Ok(request) = SignedPaymentRequest::parse(bytes) else {
                    return false;
                };
                let body = request.body();
                body.requester == *intended_contact
                    && leg.root_hex == hex::encode(intended_contact.contact_exchange_bytes())
                    && leg.asset_hex == hex::encode(body.asset)
                    && leg.amount == body.amount
                    && request_id.is_some_and(|id| id == hex::encode(body.request_id))
                    && memo.as_bytes() == body.memo.as_slice()
            }
            Self::FixedRequestEnvelope(input) => input.matches_payment(leg, request_id, memo),
            Self::ContextUnestablished { .. } | Self::Unsupported { .. } => false,
        }
    }

    fn byte_count(&self) -> Option<usize> {
        let main = self.raw_input_bytes().len();
        if matches!(
            self,
            Self::ReceivingEnvelope(_) | Self::FixedRequestEnvelope(_)
        ) {
            return (main <= MAX_COMPLETE_BYTES).then_some(main);
        }
        if main > OBJECT_CAP {
            return None;
        }
        match self {
            Self::PaymentRequest {
                receiving_bundle, ..
            } => {
                if receiving_bundle.len() > OBJECT_CAP {
                    None
                } else {
                    main.checked_add(receiving_bundle.len())
                }
            }
            _ => Some(main),
        }
    }
}

/// Safe bounded row status. A route suggestion requires genuine validation and
/// never switches, enables, installs, rewrites or dispatches anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowObservation {
    ValidForSelected,
    RecognizedOtherContext { route_id: Id },
    Disabled { route_id: Id },
    UnknownContext,
    ObsoleteGeneration,
    ContextUnestablished,
    Invalid,
    UnsupportedPurpose,
}

#[derive(Debug)]
pub struct BatchObservation {
    rows: Vec<RowObservation>,
}

impl BatchObservation {
    pub fn rows(&self) -> &[RowObservation] {
        &self.rows
    }

    /// Advisory whole-batch outcome only. Never admits a partial batch.
    pub fn all_valid_for_selected(&self) -> bool {
        !self.rows.is_empty()
            && self
                .rows
                .iter()
                .all(|row| *row == RowObservation::ValidForSelected)
    }
}

fn account_context(context: &Context) -> AccountContext {
    AccountContext {
        network: context.network(),
        configuration: context.config(),
        profile: context.profile(),
        genesis: context.genesis(),
    }
}

fn request_context(context: &AccountContext) -> RequestContext {
    RequestContext {
        network: context.network,
        config: context.configuration,
        profile: context.profile,
        genesis: context.genesis,
    }
}

fn validate_routes(routes: &[InputRoute]) -> Result<()> {
    if routes.len() > MAX_INPUT_ROUTES {
        return Err(WalletError::Limit);
    }
    for (index, route) in routes.iter().enumerate() {
        let c = route.context;
        if [route.id, c.network, c.configuration, c.profile, c.genesis].contains(&[0; 32])
            || routes[..index]
                .iter()
                .any(|old| old.id == route.id || old.context == route.context)
        {
            return Err(WalletError::Network);
        }
    }
    Ok(())
}

fn validate_receiving(
    bytes: &[u8],
    contact: ContactPublicKey,
    expected: &Context,
    now: u64,
) -> Result<CheckedReceivingPolicy> {
    CheckedReceivingPolicy::verify(bytes, contact.contact_exchange_bytes(), expected, now)
}

fn validate_row(
    input: &SignedInput<'_>,
    now: u64,
) -> std::result::Result<AccountContext, RowObservation> {
    let invalid = |_| RowObservation::Invalid;
    match input {
        SignedInput::Receiving {
            expected_delivery, ..
        } => {
            if expected_delivery.purpose() != Purpose::Delivery {
                return Err(RowObservation::UnsupportedPurpose);
            }
            input.receiving_policy(now).map_err(invalid)?;
            Ok(account_context(expected_delivery))
        }
        SignedInput::ReceivingEnvelope(envelope) => {
            envelope.verify(now).map_err(invalid)?;
            Ok(account_context(&envelope.expected_delivery))
        }
        SignedInput::FixedRequestEnvelope(envelope) => {
            envelope.verify(now).map_err(invalid)?;
            Ok(account_context(&envelope.receiving.expected_delivery))
        }
        SignedInput::PaymentRequest {
            bytes,
            intended_contact,
            intended_payer,
            expected_delivery,
            ..
        } => {
            if expected_delivery.purpose() != Purpose::Delivery {
                return Err(RowObservation::UnsupportedPurpose);
            }
            let policy = input.receiving_policy(now).map_err(invalid)?;
            let context = account_context(expected_delivery);
            let request =
                SignedPaymentRequest::parse(bytes).map_err(|_| RowObservation::Invalid)?;
            request
                .verify_for(
                    *intended_contact,
                    &request_context(&context),
                    *intended_payer,
                    now,
                )
                .map_err(|_| RowObservation::Invalid)?;
            // Same arrangement/lineage contract as the owning ContactRuntime.
            let body = request.body();
            if body.receiving_bundle_id != policy.bundle_id()
                || body.receiving_bundle_generation != policy.generation()
                || body.receiving_policy_commitment != policy.policy_commitment()
                || body.destination != policy.destination()
                || body.expires_at > policy.valid_until()
            {
                return Err(RowObservation::Invalid);
            }
            Ok(context)
        }
        SignedInput::ContextUnestablished { .. } => Err(RowObservation::ContextUnestablished),
        SignedInput::Unsupported { .. } => Err(RowObservation::UnsupportedPurpose),
    }
}

/// Check every row, preserving its order, without mutation or financial effects.
/// Registry ambiguity and resource exhaustion refuse the entire call. Individual
/// invalid/mixed rows remain visible and make the whole batch inadmissible.
pub fn validate_batch(
    routes: &[InputRoute],
    selected_context: &AccountContext,
    inputs: &[SignedInput<'_>],
    trusted_now: u64,
) -> Result<BatchObservation> {
    validate_routes(routes)?;
    if inputs.is_empty() || inputs.len() > MAX_INPUT_ROWS {
        return Err(WalletError::Limit);
    }
    let mut byte_count = 0usize;
    for input in inputs {
        byte_count = byte_count
            .checked_add(input.byte_count().ok_or(WalletError::Limit)?)
            .filter(|total| *total <= MAX_INPUT_BYTES)
            .ok_or(WalletError::Limit)?;
    }
    let rows = inputs
        .iter()
        .map(|input| {
            let context = match validate_row(input, trusted_now) {
                Ok(context) => context,
                Err(observation) => return observation,
            };
            match routes.iter().find(|route| route.context == context) {
                Some(route) if !route.enabled => RowObservation::Disabled { route_id: route.id },
                Some(_) if &context == selected_context => RowObservation::ValidForSelected,
                Some(route) => RowObservation::RecognizedOtherContext { route_id: route.id },
                None if routes.iter().any(|route| {
                    route.context.network == context.network
                        && route.context.configuration == context.configuration
                        && route.context.profile == context.profile
                        && route.context.genesis != context.genesis
                }) =>
                {
                    RowObservation::ObsoleteGeneration
                }
                None => RowObservation::UnknownContext,
            }
        })
        .collect();
    Ok(BatchObservation { rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_crypto::pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer, PaymentRequestBody};
    use zeroize::Zeroizing;

    const NOW: u64 = 150;

    fn context(network: u8, genesis: u8, purpose: Purpose) -> Context {
        Context::new(
            [network; 32],
            [2; 32],
            [3; 32],
            [genesis; 32],
            purpose,
            1,
            1,
        )
        .expect("INPUT_CONTEXT")
    }

    fn route(id: u8, context: &Context) -> InputRoute {
        InputRoute {
            id: [id; 32],
            context: account_context(context),
            enabled: true,
        }
    }

    fn signed_contact(issuer: &ContactIssuer, context: &Context) -> Zeroizing<Vec<u8>> {
        // Canonical original S08 grammar, signed by the genuine owning issuer.
        // The fixed public KEM fields exercise authenticated codec DATA only;
        // no sealing, recipient recovery custody or live arrangement is claimed.
        let mut body = Zeroizing::new(b"PNDRS08B\x02".to_vec());
        body.extend(1u16.to_be_bytes());
        body.extend(issuer.public_key().contact_exchange_bytes());
        for value in [
            context.network(),
            context.config(),
            context.profile(),
            context.genesis(),
        ] {
            body.extend(value);
        }
        body.extend(1u64.to_be_bytes());
        body.extend([0; 32]);
        body.extend(100u64.to_be_bytes());
        body.extend(200u64.to_be_bytes());
        body.push(4);
        body.extend(crate::nam_owner_from_seed(&[7; 32]).expect("INPUT_OWNER"));
        body.extend(1u64.to_be_bytes());
        body.extend([5; 1216]);
        body.extend(1u64.to_be_bytes());
        body.extend([6; 1216]);
        body.push(0);
        for value in [0x647au16, 1, 3] {
            body.extend(value.to_be_bytes());
        }
        for value in [[7; 32], [8; 32], [9; 32], [10; 32]] {
            body.extend(value);
        }
        body.push(1);
        assert_eq!(body.len(), BUNDLE_BODY_LEN);
        let signature = issuer.sign_bundle(&body).expect("INPUT_CONTACT_SIGNATURE");
        body.extend(signature);
        body
    }

    fn receiving<'a>(
        bytes: &'a [u8],
        issuer: &ContactIssuer,
        context: &'a Context,
    ) -> SignedInput<'a> {
        SignedInput::Receiving {
            bytes,
            intended_contact: issuer.public_key(),
            expected_delivery: context,
        }
    }

    fn observe(
        routes: &[InputRoute],
        selected: &Context,
        input: SignedInput<'_>,
        now: u64,
    ) -> RowObservation {
        validate_batch(routes, &account_context(selected), &[input], now)
            .expect("INPUT_OBSERVATION")
            .rows()[0]
    }

    #[test]
    fn genuine_receiving_validation_precedes_explicit_route_suggestion() {
        let a = context(1, 4, Purpose::Delivery);
        let b = context(11, 14, Purpose::Delivery);
        let issuer = ContactIssuer::generate().expect("INPUT_ISSUER");
        let a_bytes = signed_contact(&issuer, &a);
        let b_bytes = signed_contact(&issuer, &b);
        let routes = [route(21, &a), route(22, &b)];
        assert_eq!(
            observe(&routes, &a, receiving(&a_bytes, &issuer, &a), NOW),
            RowObservation::ValidForSelected
        );
        assert_eq!(
            observe(&routes, &a, receiving(&b_bytes, &issuer, &b), NOW),
            RowObservation::RecognizedOtherContext { route_id: [22; 32] }
        );
        // Selection is external and explicit. The same original is freshly
        // validated under B, and its validity can expire before that validation.
        assert_eq!(
            observe(&routes, &b, receiving(&b_bytes, &issuer, &b), NOW),
            RowObservation::ValidForSelected
        );
        assert_eq!(
            observe(&routes, &b, receiving(&b_bytes, &issuer, &b), 200),
            RowObservation::Invalid
        );
        let mut forged = b_bytes.to_vec();
        *forged.last_mut().expect("INPUT_SIGNATURE_BYTE") ^= 1;
        assert_eq!(
            observe(&routes, &a, receiving(&forged, &issuer, &b), NOW),
            RowObservation::Invalid
        );
        let other = ContactIssuer::generate().expect("INPUT_OTHER_ISSUER");
        assert_eq!(
            observe(&routes, &a, receiving(&b_bytes, &other, &b), NOW),
            RowObservation::Invalid
        );
        assert_eq!(
            observe(&routes, &a, receiving(&b_bytes, &issuer, &a), NOW),
            RowObservation::Invalid
        );
        let mut disabled = routes;
        disabled[1].enabled = false;
        assert_eq!(
            observe(&disabled, &a, receiving(&b_bytes, &issuer, &b), NOW),
            RowObservation::Disabled { route_id: [22; 32] }
        );
        let unknown = context(31, 34, Purpose::Delivery);
        let unknown_bytes = signed_contact(&issuer, &unknown);
        assert_eq!(
            observe(
                &routes,
                &a,
                receiving(&unknown_bytes, &issuer, &unknown),
                NOW
            ),
            RowObservation::UnknownContext
        );
        let old = context(11, 15, Purpose::Delivery);
        let old_bytes = signed_contact(&issuer, &old);
        assert_eq!(
            observe(&routes, &a, receiving(&old_bytes, &issuer, &old), NOW),
            RowObservation::ObsoleteGeneration
        );
        let recovery = context(1, 4, Purpose::Recovery);
        assert_eq!(
            observe(&routes, &a, receiving(&a_bytes, &issuer, &recovery), NOW),
            RowObservation::UnsupportedPurpose
        );
        let key = issuer.public_key().contact_exchange_bytes();
        assert_eq!(
            observe(
                &routes,
                &a,
                SignedInput::ContextUnestablished { bytes: &key },
                NOW
            ),
            RowObservation::ContextUnestablished
        );
        assert_eq!(
            observe(&routes, &a, receiving(&key, &issuer, &a), NOW),
            RowObservation::Invalid
        );
        assert_eq!(
            observe(
                &routes,
                &a,
                SignedInput::Unsupported {
                    bytes: b"cec://unsupported"
                },
                NOW
            ),
            RowObservation::UnsupportedPurpose
        );
        // A genuine later signature cannot replace its missing retained lineage.
        let mut later_body = a_bytes[..BUNDLE_BODY_LEN].to_vec();
        later_body[171..179].copy_from_slice(&2u64.to_be_bytes());
        later_body[179..211].copy_from_slice(&[55; 32]);
        let signature = issuer
            .sign_bundle(&later_body)
            .expect("INPUT_LATER_SIGNATURE");
        later_body.extend(signature);
        assert_eq!(
            observe(&routes, &a, receiving(&later_body, &issuer, &a), NOW),
            RowObservation::Invalid
        );
    }

    fn signed_request(
        issuer: &ContactIssuer,
        payer: ContactPublicKey,
        context: &Context,
        receiving_bundle: &[u8],
    ) -> SignedPaymentRequest {
        let policy = validate_receiving(receiving_bundle, issuer.public_key(), context, NOW)
            .expect("INPUT_RECEIVING_POLICY");
        issuer
            .sign_payment_request(PaymentRequestBody {
                context: request_context(&account_context(context)),
                requester: issuer.public_key(),
                intended_payer: payer,
                receiving_bundle_id: policy.bundle_id(),
                receiving_bundle_generation: policy.generation(),
                receiving_policy_commitment: policy.policy_commitment(),
                destination: policy.destination(),
                asset: [77; 32],
                amount: 9,
                memo: b"private input canary".to_vec(),
                request_id: [88; 32],
                issued_at: 100,
                expires_at: 190,
            })
            .expect("INPUT_REQUEST_SIGNATURE")
    }

    #[test]
    fn typed_requests_preserve_independent_payer_and_receiving_binding() {
        let a = context(1, 4, Purpose::Delivery);
        let b = context(11, 14, Purpose::Delivery);
        let routes = [route(21, &a), route(22, &b)];
        let issuer = ContactIssuer::generate().expect("INPUT_ISSUER");
        let payer = ContactIssuer::generate().expect("INPUT_PAYER");
        let other = ContactIssuer::generate().expect("INPUT_OTHER");
        let bundle = signed_contact(&issuer, &b);
        let request = signed_request(&issuer, payer.public_key(), &b, &bundle);
        let bytes = request.encode().expect("INPUT_REQUEST_BYTES");
        let input = |bytes, expected_payer| SignedInput::PaymentRequest {
            bytes,
            intended_contact: issuer.public_key(),
            intended_payer: expected_payer,
            receiving_bundle: &bundle,
            expected_delivery: &b,
        };
        let leg = crate::pndr_api::PaymentLeg {
            root_hex: hex::encode(issuer.public_key().contact_exchange_bytes()),
            asset_hex: hex::encode(request.body().asset),
            amount: request.body().amount,
        };
        let request_id = hex::encode(request.body().request_id);
        assert!(input(&bytes, payer.public_key()).matches_payment(
            &leg,
            Some(&request_id),
            "private input canary"
        ));
        assert!(!input(&bytes, payer.public_key()).matches_payment(
            &leg,
            None,
            "private input canary"
        ));
        assert!(!input(&bytes, payer.public_key()).matches_payment(
            &leg,
            Some(&request_id),
            "changed memo"
        ));
        let changed_leg = crate::pndr_api::PaymentLeg {
            amount: leg.amount + 1,
            ..leg.clone()
        };
        assert!(!input(&bytes, payer.public_key()).matches_payment(
            &changed_leg,
            Some(&request_id),
            "private input canary"
        ));
        let changed_leg = crate::pndr_api::PaymentLeg {
            asset_hex: hex::encode([78; 32]),
            ..leg.clone()
        };
        assert!(!input(&bytes, payer.public_key()).matches_payment(
            &changed_leg,
            Some(&request_id),
            "private input canary"
        ));
        let changed_leg = crate::pndr_api::PaymentLeg {
            root_hex: hex::encode(other.public_key().contact_exchange_bytes()),
            ..leg.clone()
        };
        assert!(!input(&bytes, payer.public_key()).matches_payment(
            &changed_leg,
            Some(&request_id),
            "private input canary"
        ));
        let changed_id = hex::encode([89; 32]);
        assert!(!input(&bytes, payer.public_key()).matches_payment(
            &leg,
            Some(&changed_id),
            "private input canary"
        ));
        assert!(receiving(&bundle, &issuer, &b).matches_payment(&leg, None, "ordinary memo"));
        assert!(!receiving(&bundle, &issuer, &b).matches_payment(
            &leg,
            Some(&request_id),
            "ordinary memo"
        ));
        assert_eq!(
            observe(&routes, &a, input(&bytes, payer.public_key()), NOW),
            RowObservation::RecognizedOtherContext { route_id: [22; 32] }
        );
        assert_eq!(
            observe(&routes, &b, input(&bytes, payer.public_key()), NOW),
            RowObservation::ValidForSelected
        );
        assert_eq!(
            observe(&routes, &b, input(&bytes, other.public_key()), NOW),
            RowObservation::Invalid
        );
        assert_eq!(
            observe(&routes, &b, input(&bytes, payer.public_key()), 190),
            RowObservation::Invalid
        );
        let mut forged = bytes.to_vec();
        *forged.last_mut().expect("INPUT_REQUEST_SIGNATURE_BYTE") ^= 1;
        assert_eq!(
            observe(&routes, &a, input(&forged, payer.public_key()), NOW),
            RowObservation::Invalid
        );
        let mut changed = request.body().clone();
        changed.receiving_bundle_id = [99; 32];
        let changed = issuer
            .sign_payment_request(changed)
            .expect("INPUT_CHANGED_REQUEST")
            .encode()
            .expect("INPUT_CHANGED_REQUEST_BYTES");
        assert_eq!(
            observe(&routes, &a, input(&changed, payer.public_key()), NOW),
            RowObservation::Invalid
        );
        // A valid contact signature in another purpose/domain is no request.
        assert_eq!(
            observe(&routes, &a, input(&bundle, payer.public_key()), NOW),
            RowObservation::Invalid
        );
    }

    #[test]
    fn whole_batch_preserves_rows_and_uses_payment_bound_without_partial_acceptance() {
        let a = context(1, 4, Purpose::Delivery);
        let b = context(11, 14, Purpose::Delivery);
        let routes = [route(21, &a), route(22, &b)];
        let issuer = ContactIssuer::generate().expect("INPUT_ISSUER");
        let a_bytes = signed_contact(&issuer, &a);
        let b_bytes = signed_contact(&issuer, &b);
        let inputs = [
            receiving(&a_bytes, &issuer, &a),
            receiving(&b_bytes, &issuer, &b),
        ];
        let originals = inputs
            .iter()
            .map(|row| row.raw_input_bytes().to_vec())
            .collect::<Vec<_>>();
        let mixed =
            validate_batch(&routes, &account_context(&a), &inputs, NOW).expect("INPUT_MIXED_BATCH");
        assert!(!mixed.all_valid_for_selected());
        assert_eq!(
            mixed.rows(),
            &[
                RowObservation::ValidForSelected,
                RowObservation::RecognizedOtherContext { route_id: [22; 32] }
            ]
        );
        assert!(
            inputs
                .iter()
                .zip(&originals)
                .all(|(input, bytes)| input.raw_input_bytes() == bytes)
        );
        let all_a = (0..MAX_INPUT_ROWS)
            .map(|_| receiving(&a_bytes, &issuer, &a))
            .collect::<Vec<_>>();
        assert!(
            validate_batch(&routes, &account_context(&a), &all_a, NOW)
                .expect("INPUT_FULL_BATCH")
                .all_valid_for_selected()
        );
        let over = (0..=MAX_INPUT_ROWS)
            .map(|_| receiving(&a_bytes, &issuer, &a))
            .collect::<Vec<_>>();
        assert!(matches!(
            validate_batch(&routes, &account_context(&a), &over, NOW),
            Err(WalletError::Limit)
        ));
        assert!(matches!(
            validate_batch(&routes, &account_context(&a), &[], NOW),
            Err(WalletError::Limit)
        ));
        let large = vec![0; OBJECT_CAP + 1];
        assert!(matches!(
            validate_batch(
                &routes,
                &account_context(&a),
                &[SignedInput::Unsupported { bytes: &large }],
                NOW
            ),
            Err(WalletError::Limit)
        ));
        let ambiguous = [
            routes[0],
            InputRoute {
                id: routes[0].id,
                ..routes[1]
            },
        ];
        assert!(matches!(
            validate_batch(&ambiguous, &account_context(&a), &inputs, NOW),
            Err(WalletError::Network)
        ));
        let duplicate_context = [
            routes[0],
            InputRoute {
                context: routes[0].context,
                ..routes[1]
            },
        ];
        assert!(matches!(
            validate_batch(&duplicate_context, &account_context(&a), &inputs, NOW),
            Err(WalletError::Network)
        ));
        // Safe Debug carries statuses, never private bodies, endpoints or notes.
        assert!(!format!("{mixed:?}").contains("private input canary"));
    }
}
