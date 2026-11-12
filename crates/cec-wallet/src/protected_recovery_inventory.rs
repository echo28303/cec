//! Read existing authenticated custody/Catalog facts without financial opening.
use super::*;
use crate::native_session::{LocalRecoveryFacts, MaterialState, RecoveryObligations};

impl ProtectedSetup {
    pub(crate) fn recovery_scope(&self) -> Result<Scope> {
        Ok(self.load()?.allocation.scope)
    }
    pub(crate) fn retained_recovery_facts(&self) -> Result<LocalRecoveryFacts> {
        let data = self.load()?;
        let mut obligations = RecoveryObligations {
            original_requests: vec![],
            known_pending_count: 0,
            details_complete: true,
            financial_inventory_complete: false,
            catalog_operations_complete: false,
            reservations: MaterialState::Unknown,
        };
        if data.allocation_receipt.is_none() {
            obligations
                .original_requests
                .push(data.allocation.request_id);
            obligations.known_pending_count += 1;
        }
        if let Some(imports) = &data.imports {
            if let Some(request) = imports.pending_recovery_request() {
                obligations.original_requests.push(request);
                obligations.known_pending_count += 1;
            }
        }
        if data
            .catalog_continuity
            .as_ref()
            .is_some_and(|c| c.pending.is_some())
        {
            // The protected continuity record does not enumerate operation details.
            obligations.known_pending_count += 1;
            obligations.details_complete = false;
        }
        if data.catalog_phase != CatalogPhase::Selected {
            return Ok(LocalRecoveryFacts {
                identity: None,
                accounts: vec![],
                derived_owners: vec![],
                contexts: vec![],
                imports: vec![],
                obligations,
                personal: Some(self.personal_snapshot()?.summary()),
            });
        }
        let catalog = self.continuity_catalog()?;
        let mut accounts = Vec::new();
        let mut derived_owners = Vec::new();
        let mut contexts = Vec::new();
        for row in catalog.accounts().map_err(catalog_error)? {
            // Authenticate each immutable allocation rather than matching indices.
            let receipt = catalog
                .recovery_allocation(row.path)
                .map_err(catalog_error)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let root = RootSecret::from_bytes(data.root);
            let allocated = AllocatedAccount::authenticate(
                &catalog,
                &root,
                data.allocation.scope,
                receipt,
                row.path,
            )?;
            derived_owners.push((row.path, allocated.owner()?));
            if data.allocation_receipt.as_ref() == Some(receipt) {
                if let Some((context, association)) =
                    capture::retained_inventory_context(&data, &self.directory)?
                {
                    contexts.push((row.path, context, association));
                }
            }
            accounts.push((row.clone(), receipt.clone()));
        }
        Ok(LocalRecoveryFacts {
            identity: Some(catalog.identity().map_err(catalog_error)?),
            accounts,
            derived_owners,
            contexts,
            imports: catalog.imports().map_err(catalog_error)?.to_vec(),
            obligations,
            personal: Some(self.personal_snapshot()?.summary()),
        })
    }
}

#[cfg(test)]
#[path = "protected_recovery_inventory_tests.rs"]
mod tests;
