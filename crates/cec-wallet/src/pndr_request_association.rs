//! Read-only request correlation over independently selected signed originals
//! and actual imported notes. No fulfillment/status writer or spending grant.
use super::*;
use crate::wallet_store::pndr_workflow_store::WorkflowPaymentRequest;
use cec_crypto::pndr_contacts::RequestContext;
use cec_nam::{note::Opening, private::RequestAssociation};

/// One canonical imported output. Repeated queries return the same locator;
/// callers must not count repeated deliveries as distinct monetary evidence.
/// This says nothing about current spendability or the request's expiry clock.
pub(crate) struct RequestBoundNoteEvidence {
    pub(crate) transaction: Id,
    pub(crate) output_index: u16,
    pub(crate) commitment: Id,
    pub(crate) nullifier: Id,
    pub(crate) position: u64,
    pub(crate) accepted_height: u64,
}

/// The signed original is the authority for the digest and terms. Private
/// payload claims alone cannot authenticate a request, account or destination.
fn check_request_claim(
    request: &WorkflowPaymentRequest,
    issuer: Id,
    request_id: Id,
    context: &RequestContext,
    nam_context: &Id,
    output_index: u16,
    opening: &Opening,
    commitment: FieldBytes,
    claim: &RequestAssociation,
) -> Result<()> {
    let (format, digest, terms) = request.association_terms()?;
    if terms.requester.contact_exchange_bytes() != issuer
        || terms.request_id != request_id
        || terms.context != *context
        || terms.destination != opening.owner.bytes()
        || terms.asset != opening.asset
        || terms.amount != opening.amount
        || claim.request_format != format
        || claim.digest != digest
    {
        return Err(WalletError::Request);
    }
    claim
        .check(nam_context, output_index, opening, commitment)
        .map_err(|_| WalletError::Note)
}

impl WalletV2 {
    /// Independently join an issuer-qualified signed original to one retained
    /// actual imported native output at the current authenticated history cut.
    /// Missing originals/private association return Unknown (None). Changed
    /// originals, claims or native locators refuse. This never records Paid,
    /// makes a payment, changes imports or treats an unspent balance as proof.
    pub(crate) fn pndr_verify_request_note(
        &mut self,
        view: &mut VerifiedIncremental,
        issuer: Id,
        request_id: Id,
        nullifier: Id,
    ) -> Result<Option<RequestBoundNoteEvidence>> {
        let context = self.pndr_context(view)?;
        let Some(request) = self
            .store
            .pndr_workflow_payment_request_from(&request_id, Some(issuer))?
        else {
            return Ok(None);
        };
        let Some(association) = self.store.pndr_association(&nullifier)? else {
            return Ok(None);
        };
        let Some(encoded_claim) = association.request.as_ref() else {
            // Historical v1 imports cannot acquire association after the fact.
            return Ok(None);
        };
        let claim = RequestAssociation::decode(encoded_claim).map_err(|_| WalletError::Note)?;
        let data = self.store.nam_note(&nullifier)?.ok_or(WalletError::Note)?;
        if association.accepted_height == 0
            || data.internal
            || association.nullifier != nullifier
            || self
                .store
                .pndr_imported_nullifier_at_position(data.position)?
                != Some(nullifier)
            || self
                .store
                .pndr_imported_nullifier_for_commitment(&data.commitment)?
                != Some(nullifier)
        {
            return Err(WalletError::Note);
        }
        let mut checked = self.pndr_ordinary_validation(view)?;
        // This helper authenticates ownership, original tx/output/commitment,
        // accepted state, append position, nullifier and current membership. Its
        // caller normally checks unspent/locks separately; correlation needs no
        // such condition and remains meaningful after the note is spent.
        let native = self.pndr_eligible_note_at_cut(view, &data, &association, &mut checked)?;
        check_request_claim(
            &request,
            issuer,
            request_id,
            &RequestContext {
                network: context.network_id,
                config: context.config_hash,
                profile: context.profile_id,
                genesis: view.genesis_hash(),
            },
            &view.network_descriptor().nam_context().identity(),
            data.output_index,
            &native.opening,
            FieldBytes::new(data.commitment).map_err(|_| WalletError::Note)?,
            &claim,
        )?;
        self.store.check_joint_selection(checked.selection)?;
        if checked.generation != self.store.generation() {
            return Err(WalletError::JournalRollback);
        }
        Ok(Some(RequestBoundNoteEvidence {
            transaction: association.tid,
            output_index: association.output_index,
            commitment: association.commitment,
            nullifier: association.nullifier,
            position: association.position,
            accepted_height: association.accepted_height,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_store::pndr_workflow_store::{
        RequestDisposition, WorkflowFixedRequest, WorkflowRequest,
    };
    use cec_crypto::pndr_contacts::{
        ContactIssuer, FixedRequestBody, PayerRule, PaymentRequestBody,
    };

    fn identity(terms: &FixedRequestBody) -> Id {
        let mut hash = Sha256::new();
        hash.update(b"CEC-PNDR-S25-REQUEST-IDENTITY\x01");
        hash.update(terms.requester.contact_exchange_bytes());
        for id in [
            terms.context.network,
            terms.context.config,
            terms.context.profile,
            terms.context.genesis,
            terms.request_id,
        ] {
            hash.update(id);
        }
        hash.finalize().into()
    }
    fn signed(
        issuer: &ContactIssuer,
        terms: &FixedRequestBody,
        format: u8,
    ) -> WorkflowPaymentRequest {
        let identity = identity(terms);
        if format == 3 {
            WorkflowPaymentRequest::Fixed(WorkflowFixedRequest {
                identity,
                signed: issuer
                    .sign_fixed_request(terms.clone())
                    .unwrap()
                    .encode()
                    .unwrap()
                    .to_vec(),
                creation_command: Some([8; 16]),
                disposition: RequestDisposition::Pending,
            })
        } else {
            let PayerRule::RestrictedPayer(payer) = terms.payer_rule else {
                panic!("restricted fixture")
            };
            WorkflowPaymentRequest::Legacy(WorkflowRequest {
                identity,
                signed: issuer
                    .sign_payment_request(PaymentRequestBody {
                        context: terms.context.clone(),
                        requester: terms.requester,
                        intended_payer: payer,
                        receiving_bundle_id: terms.receiving_bundle_id,
                        receiving_bundle_generation: terms.receiving_bundle_generation,
                        receiving_policy_commitment: terms.receiving_policy_commitment,
                        destination: terms.destination,
                        asset: terms.asset,
                        amount: terms.amount,
                        memo: terms.memo.clone(),
                        request_id: terms.request_id,
                        issued_at: terms.issued_at,
                        expires_at: terms.expires_at,
                    })
                    .unwrap()
                    .encode()
                    .unwrap()
                    .to_vec(),
                creation_command: Some([8; 16]),
                disposition: RequestDisposition::Pending,
            })
        }
    }

    #[test]
    fn component_signed_request_claim_refuses_substitutions() {
        // COMPONENT only: genuine signatures/hash/commitment, synthetic note and
        // selected context. This does not install or authenticate a native output.
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let owner = FieldBytes::new(crate::nam_owner_from_seed(&[7; 32]).unwrap()).unwrap();
        let context = RequestContext {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        };
        let terms = FixedRequestBody {
            context: context.clone(),
            requester: issuer.public_key(),
            payer_rule: PayerRule::RestrictedPayer(payer.public_key()),
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: owner.bytes(),
            asset: [9; 32],
            amount: 23,
            memo: b"private component original".to_vec(),
            request_id: [8; 32],
            issued_at: 100,
            expires_at: 200,
        };
        let selected_issuer = issuer.public_key().contact_exchange_bytes();
        let nam_context = [10; 32];
        for format in [2, 3] {
            let request = signed(&issuer, &terms, format);
            let (_, digest, _) = request.association_terms().unwrap();
            let claim = RequestAssociation {
                request_format: format,
                digest,
                salt: [11; 32],
            };
            let opening = claim
                .opening(&nam_context, 0, terms.asset, terms.amount, owner)
                .unwrap();
            let commitment = opening.commitment().unwrap();
            let check = |request: &WorkflowPaymentRequest,
                         issuer,
                         request_id,
                         context: &RequestContext,
                         index,
                         opening: &Opening,
                         claim: &RequestAssociation| {
                check_request_claim(
                    request,
                    issuer,
                    request_id,
                    context,
                    &nam_context,
                    index,
                    opening,
                    commitment,
                    claim,
                )
            };
            assert!(
                check(
                    &request,
                    selected_issuer,
                    terms.request_id,
                    &context,
                    0,
                    &opening,
                    &claim
                )
                .is_ok()
            );
            assert!(
                check(
                    &request,
                    [99; 32],
                    terms.request_id,
                    &context,
                    0,
                    &opening,
                    &claim
                )
                .is_err()
            );
            assert!(
                check(
                    &request,
                    selected_issuer,
                    [99; 32],
                    &context,
                    0,
                    &opening,
                    &claim
                )
                .is_err()
            );
            assert!(
                check(
                    &request,
                    selected_issuer,
                    terms.request_id,
                    &context,
                    1,
                    &opening,
                    &claim
                )
                .is_err()
            );
            for field in 0..4 {
                let mut wrong = context.clone();
                match field {
                    0 => wrong.network[0] ^= 1,
                    1 => wrong.config[0] ^= 1,
                    2 => wrong.profile[0] ^= 1,
                    _ => wrong.genesis[0] ^= 1,
                }
                assert!(
                    check(
                        &request,
                        selected_issuer,
                        terms.request_id,
                        &wrong,
                        0,
                        &opening,
                        &claim
                    )
                    .is_err()
                );
            }
            for field in 0..3 {
                let mut wrong = claim.clone();
                match field {
                    0 => wrong.request_format = if format == 2 { 3 } else { 2 },
                    1 => wrong.digest[0] ^= 1,
                    _ => wrong.salt[0] ^= 1,
                }
                assert!(
                    check(
                        &request,
                        selected_issuer,
                        terms.request_id,
                        &context,
                        0,
                        &opening,
                        &wrong
                    )
                    .is_err()
                );
            }
            // Same amount and asset under another authentic signed body cannot
            // inherit this note's digest, even when the request ID is unchanged.
            for field in 0..5 {
                let mut wrong_terms = terms.clone();
                match field {
                    0 => wrong_terms.memo.push(1),
                    1 => wrong_terms.amount += 1,
                    2 => wrong_terms.asset[0] ^= 1,
                    3 => wrong_terms.destination = crate::nam_owner_from_seed(&[8; 32]).unwrap(),
                    _ => wrong_terms.request_id[0] ^= 1,
                }
                let wrong = signed(&issuer, &wrong_terms, format);
                assert!(
                    check(
                        &wrong,
                        selected_issuer,
                        terms.request_id,
                        &context,
                        0,
                        &opening,
                        &claim
                    )
                    .is_err()
                );
            }
            let mut bad_signature = signed(&issuer, &terms, format);
            let bytes = match &mut bad_signature {
                WorkflowPaymentRequest::Legacy(row) => &mut row.signed,
                WorkflowPaymentRequest::Fixed(row) => &mut row.signed,
            };
            *bytes.last_mut().unwrap() ^= 1;
            assert!(
                check(
                    &bad_signature,
                    selected_issuer,
                    terms.request_id,
                    &context,
                    0,
                    &opening,
                    &claim
                )
                .is_err()
            );
            let other_format = signed(&issuer, &terms, if format == 2 { 3 } else { 2 });
            assert!(
                check(
                    &other_format,
                    selected_issuer,
                    terms.request_id,
                    &context,
                    0,
                    &opening,
                    &claim
                )
                .is_err()
            );
        }
    }
}
