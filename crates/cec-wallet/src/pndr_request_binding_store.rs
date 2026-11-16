//! Private request association selected by the existing encrypted approval owner.
use super::*;
use cec_crypto::pndr_contacts::FixedRequestBody;
use cec_nam::private::RequestAssociation;

impl WalletStore {
    pub(super) fn check_request_association(
        operation: &WorkflowOperation,
        request: &WorkflowPaymentRequest,
    ) -> Result<()> {
        if let Some(association) = operation.request_association()? {
            let (format, digest, _) = request.association_terms()?;
            if association.request_format != format || association.digest != digest {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }

    /// No new choice is made here. Historical or non-request originals stay
    /// unbound. Existing dispatch/uncertainty gates still own permission to prove.
    pub(crate) fn pndr_request_binding(
        &mut self,
        native: Id,
    ) -> Result<Option<(RequestAssociation, FixedRequestBody)>> {
        let Some(operation) = self.pndr_workflow_native_operation(native)? else {
            return Ok(None);
        };
        let Some(association) = operation.request_association()? else {
            return Ok(None);
        };
        let request = self.workflow_request_for_quote(operation.payment_quote()?)?;
        let (format, digest, terms) = request.association_terms()?;
        if association.request_format != format || association.digest != digest {
            return Err(WalletError::Artifact);
        }
        Ok(Some((association, terms)))
    }
}
