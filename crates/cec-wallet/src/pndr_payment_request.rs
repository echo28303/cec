//! A checked view over the existing v2/v3 workflow records. Neither signed
//! format nor persisted record is converted. Both use the same financial owner.
use super::*;
use cec_crypto::pndr_contacts::{FixedRequestBody, PayerRule};

pub(crate) enum WorkflowPaymentRequest {
    Legacy(WorkflowRequest),
    Fixed(WorkflowFixedRequest),
}
impl WorkflowPaymentRequest {
    /// In-memory terms projection only. The signature is checked in its original
    /// domain before projecting; this value is never signed or persisted.
    pub(crate) fn terms(&self) -> Result<FixedRequestBody> {
        self.association_terms().map(|(_, _, terms)| terms)
    }
    /// Authenticate the original signed version once; no persisted conversion.
    pub(crate) fn association_terms(&self) -> Result<(u8, Id, FixedRequestBody)> {
        Ok(match self {
            Self::Fixed(r) => {
                let signed = r.parsed()?;
                (
                    3,
                    signed
                        .body()
                        .content_id()
                        .map_err(|_| WalletError::Artifact)?,
                    signed.body().clone(),
                )
            }
            Self::Legacy(r) => {
                let signed = r.parsed()?;
                let b = signed.body();
                (
                    2,
                    b.content_id().map_err(|_| WalletError::Artifact)?,
                    FixedRequestBody {
                        context: b.context.clone(),
                        requester: b.requester,
                        payer_rule: PayerRule::RestrictedPayer(b.intended_payer),
                        receiving_bundle_id: b.receiving_bundle_id,
                        receiving_bundle_generation: b.receiving_bundle_generation,
                        receiving_policy_commitment: b.receiving_policy_commitment,
                        destination: b.destination,
                        asset: b.asset,
                        amount: b.amount,
                        memo: b.memo.clone(),
                        request_id: b.request_id,
                        issued_at: b.issued_at,
                        expires_at: b.expires_at,
                    },
                )
            }
        })
    }
    pub(crate) fn disposition(&self) -> &RequestDisposition {
        match self {
            Self::Legacy(r) => &r.disposition,
            Self::Fixed(r) => &r.disposition,
        }
    }
    pub(super) fn approve(&mut self, command: [u8; 16]) {
        match self {
            Self::Legacy(r) => r.disposition = RequestDisposition::Approved { command },
            Self::Fixed(r) => r.disposition = RequestDisposition::Approved { command },
        }
    }
    pub(super) fn put(&self, batch: &mut Batch) -> Result<()> {
        match self {
            Self::Legacy(r) => put(batch, current_key(REQUEST, &r.identity)?, r),
            Self::Fixed(r) => put(batch, current_key(REQUEST, &r.identity)?, r),
        }
    }
    pub(crate) fn matches_quote(&self, quote: &Quote) -> Result<()> {
        request_terms_match_quote(&self.terms()?, quote)
    }
}
impl WalletStore {
    pub(crate) fn pndr_workflow_payment_request(
        &mut self,
        id: &Id,
    ) -> Result<Option<WorkflowPaymentRequest>> {
        self.pndr_workflow_payment_request_from(id, None)
    }
    pub(crate) fn pndr_workflow_payment_request_from(
        &mut self,
        id: &Id,
        issuer: Option<Id>,
    ) -> Result<Option<WorkflowPaymentRequest>> {
        self.ensure_committed()?;
        let Some(index) = self.workflow_request_index(id)? else {
            return Ok(None);
        };
        let mut found = None;
        for identity in index.identities {
            let value = self.payment_request_identity(&identity)?;
            let terms = value.terms()?;
            if terms.request_id != *id {
                return Err(WalletError::Artifact);
            }
            if issuer.is_none_or(|root| root == terms.requester.contact_exchange_bytes()) {
                if found.is_some() {
                    return Err(WalletError::Request);
                }
                found = Some(value);
            }
        }
        Ok(found)
    }
    pub(super) fn payment_request_identity(
        &mut self,
        identity: &Id,
    ) -> Result<WorkflowPaymentRequest> {
        let raw = self
            .engine
            .read(current_key(REQUEST, identity)?.as_bytes())?
            .ok_or(WalletError::Artifact)?;
        let row: WorkflowRequest = decode(&raw)?;
        if row.signed.starts_with(b"PNDRS25R\x03") {
            Ok(WorkflowPaymentRequest::Fixed(
                self.fixed_request_identity(identity)?
                    .ok_or(WalletError::Artifact)?,
            ))
        } else {
            Ok(WorkflowPaymentRequest::Legacy(
                self.workflow_request_identity(identity)?
                    .ok_or(WalletError::Artifact)?,
            ))
        }
    }
    /// An authenticated original lookup, not current payment permission. No
    /// expiry, contact metadata or lost ACK can erase the financial association.
    pub(crate) fn pndr_workflow_request_original(
        &mut self,
        id: &Id,
    ) -> Result<Option<WorkflowOperation>> {
        let request = self
            .pndr_workflow_payment_request(id)?
            .ok_or(WalletError::UnknownOperation)?;
        self.pndr_workflow_payment_original(&request)
    }
    pub(crate) fn pndr_workflow_payment_original(
        &mut self,
        request: &WorkflowPaymentRequest,
    ) -> Result<Option<WorkflowOperation>> {
        match request.disposition() {
            RequestDisposition::Approved { command } => {
                let operation = self
                    .pndr_workflow_operation(command)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                request.matches_quote(operation.payment_quote()?)?;
                Ok(Some(operation))
            }
            _ => Ok(None),
        }
    }
}
