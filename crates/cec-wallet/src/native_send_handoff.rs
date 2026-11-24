//! Exact protected handoff from a verified-receiving draft to its retained Send.
use super::*;
use crate::native_send_planning::draft_original_id;
use std::{fs, fs::File, io::ErrorKind, path::PathBuf};

pub(super) struct ReceivingSendRoute<'a> {
    account: &'a AccountRoute,
    id: String,
}

impl<'a> ReceivingSendRoute<'a> {
    pub(super) fn for_draft(account: &'a AccountRoute, draft: &Draft) -> Result<Option<Self>> {
        if draft.receiving_input.is_none() {
            return Ok(None);
        }
        require(draft.account == account.identity)?;
        Ok(Some(Self {
            account,
            id: draft_original_id(account.digest()?, draft.id, draft.revision),
        }))
    }

    fn path(&self) -> Result<PathBuf> {
        RuntimeClient::managed_original_path(&self.account.key.root().join("account"), &self.id)
            .map_err(refused)
    }

    fn require_missing(&self, path: &Path) -> Result<()> {
        self.account.key.validate_path(path, 1).map_err(refused)?;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }

    /// Draft admission tests presence only. Corrupt, partial, inaccessible and
    /// complete assignments all prevent replacement. The key protects the
    /// custody root/path and the managed original's presence is immutable.
    pub(super) fn require_absent(&self) -> Result<()> {
        let path = self.path()?;
        let parent = path.parent().ok_or(WalletError::Artifact)?;
        match fs::symlink_metadata(parent) {
            Err(error)
                if error.kind() == ErrorKind::NotFound && !self.account.initialized_backend =>
            {
                // A not-yet-initialized allocation can still prepare a draft.
                return Ok(());
            }
            Ok(metadata) if metadata.is_dir() => (),
            _ => return Err(WalletError::RecoveryGuarded),
        }
        self.require_missing(&path)?;
        let state = parent.join("runtime-client");
        match fs::symlink_metadata(&state) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Ok(metadata) if metadata.is_dir() => (),
            _ => return Err(WalletError::RecoveryGuarded),
        }
        // A broken or missing assignment cannot excuse a partial record.
        for suffix in [
            "route.json",
            "request.json",
            "receipt.json",
            "delivery.lock",
        ] {
            self.require_missing(&state.join(format!("{}.{suffix}", self.id)))?;
        }
        Ok(())
    }

    fn check_client(&self, client: &RuntimeClient) -> Result<()> {
        let path = self.path()?;
        let parent = path.parent().ok_or(WalletError::Artifact)?;
        require(
            client.original_route_path(&self.id).map_err(refused)? == path
                && client.managed_original_uses_state(&parent.join("runtime-client")),
        )
    }
}

impl NativeNetwork {
    /// Stage a typed disposable pre-attempt record with the ordinary
    /// operational protection key. Only the isolated component executable
    /// links this helper.
    #[cfg(feature = "gui-s02-fixture-checks")]
    #[doc(hidden)]
    pub fn fixture_retain_receiving_before_attempt(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        draft: Id,
        revision: Id,
        quote: crate::pndr_api::Quote,
    ) -> Result<OriginalCommandRoute> {
        let (token, _, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        let route = self
            .receiving_send_route(&token, account, draft, revision)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let actor_socket = account.key.root().join("account/actor.sock");
        require(
            wallet.runtime_is_finished()
                && matches!(
                    fs::symlink_metadata(actor_socket),
                    Err(error) if error.kind() == ErrorKind::NotFound
                ),
        )?;
        let _lease = self
            .begin_receiving_send_retention(&token, account, draft, revision, client)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.retain_managed_original_at_snapshot(
            wallet,
            session,
            &token,
            account,
            client,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm {
                    command_id: route.id,
                    quote,
                },
            },
        )
    }

    fn receiving_send_route<'a>(
        &self,
        token: &ViewToken,
        account: &'a AccountRoute,
        id: Id,
        revision: Id,
    ) -> Result<Option<ReceivingSendRoute<'a>>> {
        self.draft_scope(token, account)?;
        let draft = self
            .state
            .drafts
            .iter()
            .find(|draft| {
                draft.id == id && draft.revision == revision && draft.account == account.identity
            })
            .ok_or(WalletError::RecoveryGuarded)?;
        ReceivingSendRoute::for_draft(account, draft)
    }

    /// Planning, review publication and approval all require the protected
    /// revision to be unassigned. Existing whole-Activity coverage plays no
    /// part in this exact lookup.
    pub(crate) fn require_open_send_revision(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        revision: Id,
        client: Option<&RuntimeClient>,
    ) -> Result<()> {
        let Some(route) = self.receiving_send_route(token, account, id, revision)? else {
            return Ok(());
        };
        route.require_absent()?;
        if let Some(client) = client {
            route.check_client(client)?;
            require(
                !client
                    .check_original_route_exists(&route.id)
                    .map_err(refused)?,
            )?;
        }
        Ok(())
    }

    /// The exclusive store lease covers native approval and exact immutable
    /// route retention only. Release and actor I/O happen after it drops.
    pub(crate) fn begin_receiving_send_retention(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        revision: Id,
        client: &RuntimeClient,
    ) -> Result<Option<File>> {
        let Some(route) = self.receiving_send_route(token, account, id, revision)? else {
            return Ok(None);
        };
        route.check_client(client)?;
        let snapshot = self.snapshot.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let lease = self
            .store
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?
            .lease_send_retention(snapshot)?;
        route.require_absent()?;
        require(
            !client
                .check_original_route_exists(&route.id)
                .map_err(refused)?,
        )?;
        Ok(Some(lease))
    }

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

    /// Finish the protected working revision of one resolved Confirm.
    /// Reobserve its exact authenticated original before the draft discard CAS.
    /// This clears only the editor slot.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_confirmed_receiving_draft(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &Arc<RuntimeClient>,
        original: &OriginalCommandRoute,
        draft: Id,
        revision: Id,
        operation: Id,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let (token, _, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        let route = self
            .receiving_send_route(&token, account, draft, revision)?
            .ok_or(WalletError::RecoveryGuarded)?;
        require(route.id == original.local_request_id())?;
        route.check_client(client)?;
        let observed = self.check_original_status(wallet, session, account, client, original)?;
        require(observed.can_finish_confirmed_send())?;
        self.discard_draft_after_resolution(
            &token,
            account,
            draft,
            revision,
            operation,
            true,
            permit_write,
        )
    }
}

impl NativeOutgoingActivity {
    /// Presentation eligibility. The owning disposition reacquires the exact
    /// observation and rechecks the draft assignment before a change.
    pub fn can_finish_confirmed_send(&self) -> bool {
        self.kind == NativeOutgoingKind::Payment
            && self.status == NativeOutgoingStatus::Confirmed
            && self.freshness == NativeActivityFreshness::Current
            && self.initial_protection == crate::pndr_api::InitialProtection::Established
            && self.transaction_id_hex.is_some()
            && self.confirmation.as_ref().is_some_and(|confirmation| {
                confirmation.inclusion.block_hash_hex.is_some()
                    && confirmation.observation.block_hash_hex.is_some()
                    && confirmation.inclusion.height < confirmation.observation.height
            })
            && self.fees.collection.is_some()
    }
}
