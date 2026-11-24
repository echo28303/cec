//! Exact protected handoff from a verified-receiving draft to its retained Send.
use super::*;
use crate::native_send_planning::draft_original_id;

impl NativeNetwork {
    /// The deterministic single-Send identity for the exact app-owned draft.
    /// This read carries no approval, runtime or dispatch authority.
    pub fn working_draft_payment_original_id(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
    ) -> Result<Option<String>> {
        match self.working_draft(token, account)? {
            Some(draft) if matches!(draft.format, DraftFormat::VerifiedReceiving(_)) => Ok(Some(
                draft_original_id(account.digest()?, draft.id, draft.revision),
            )),
            _ => Ok(None),
        }
    }

    /// Read the original for the exact protected working revision. The bounded
    /// Activity census is for discovery and cannot establish its absence.
    /// Incomplete or unreadable exact records keep the draft guarded.
    pub fn working_draft_payment_original(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
    ) -> Result<Option<OriginalCommandRoute>> {
        let (token, _, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        wallet.check_managed_client(session, client)?;
        let Some(id) = self.working_draft_payment_original_id(&token, account)? else {
            return Ok(None);
        };
        let route = if client.check_original_route_exists(&id).map_err(refused)? {
            Some(self.open_original_with_client(wallet, session, account, client, &id)?)
        } else {
            None
        };
        self.draft_scope(&token, account)?;
        wallet.check_managed_client(session, client)?;
        Ok(route)
    }
}
