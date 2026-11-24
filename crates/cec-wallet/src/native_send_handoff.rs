//! Exact protected handoff from a verified single-payment draft to its retained Send.
use super::*;
use crate::native_send_planning::{
    draft_original_id, fixed_request_original_id, issuer_request_original,
};
use std::{fs, fs::File, io::ErrorKind, path::PathBuf};

pub(super) struct ReceivingSendRoute<'a> {
    account: &'a AccountRoute,
    id: String,
    request: Option<(Id, Id, Id)>,
}

impl<'a> ReceivingSendRoute<'a> {
    pub(super) fn for_draft(account: &'a AccountRoute, draft: &Draft) -> Result<Option<Self>> {
        require(draft.account == account.identity)?;
        let (id, request) = if let Some(input) = &draft.fixed_request_input {
            (
                fixed_request_original_id(account.digest()?, input.issuer, input.request_id),
                Some((input.issuer, input.request_id, input.content_id)),
            )
        } else if draft.receiving_input.is_some() || draft.repeat_payment {
            (
                draft_original_id(account.digest()?, draft.id, draft.revision),
                None,
            )
        } else {
            return Ok(None);
        };
        Ok(Some(Self {
            account,
            id,
            request,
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

    fn actor_request_original(
        &self,
        client: &RuntimeClient,
        require_imported: bool,
    ) -> Result<Option<String>> {
        let Some((issuer, request_id, content_id)) = self.request else {
            return Ok(None);
        };
        let (content, original) = issuer_request_original(client, issuer, request_id)?;
        require(match content {
            Some(content) => content == hex::encode(content_id),
            None => !require_imported,
        })?;
        Ok(original)
    }

    fn check_resolved_request(
        &self,
        original: &OriginalCommandRoute,
        client: &RuntimeClient,
    ) -> Result<()> {
        let Some((issuer, request_id, _)) = self.request else {
            return Ok(());
        };
        let retained = original.resolve(client).map_err(refused)?;
        require(matches!(
            retained.command(),
            TypedRuntimeCommand::ContactPayment { operation: Command::Confirm { quote, .. } | Command::Reserve { quote, .. } }
                if quote.request_id.as_deref() == Some(&hex::encode(request_id))
                    && matches!(quote.legs.as_slice(), [leg] if leg.payment.root_hex == hex::encode(issuer))
        ))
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

    pub(crate) fn send_original_id(
        &self,
        token: &ViewToken,
        account: &AccountRoute,
        id: Id,
        revision: Id,
    ) -> Result<String> {
        let route = self.receiving_send_route(token, account, id, revision)?;
        Ok(match route {
            Some(route) => route.id,
            None => draft_original_id(account.digest()?, id, revision),
        })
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
                    .map_err(refused)?
                    && route.actor_request_original(client, false)?.is_none(),
            )?;
        }
        Ok(())
    }

    /// The exclusive store lease covers original lookup, native approval and
    /// immutable route retention. Financial dispatch takes a separate grant.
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
                .map_err(refused)?
                && route.actor_request_original(client, true)?.is_none(),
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
            Some(DraftView {
                format: DraftFormat::VerifiedFixedRequest(input),
                ..
            }) => Ok(Some(fixed_request_original_id(
                account.digest()?,
                input.issuer,
                input.request_id,
            ))),
            Some(draft)
                if matches!(
                    draft.format,
                    DraftFormat::VerifiedReceiving(_)
                        | DraftFormat::VerifiedRepeat(_, _)
                        | DraftFormat::Repeat
                ) =>
            {
                Ok(Some(draft_original_id(
                    account.digest()?,
                    draft.id,
                    draft.revision,
                )))
            }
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
        let Some(draft) = self.working_draft(&token, account)? else {
            return Ok(None);
        };
        let Some(route) = self.receiving_send_route(&token, account, draft.id, draft.revision)?
        else {
            return Ok(None);
        };
        route.check_client(client)?;
        let found = if client
            .check_original_route_exists(&route.id)
            .map_err(refused)?
        {
            require(
                route
                    .actor_request_original(client, true)?
                    .is_none_or(|original| original == route.id),
            )?;
            Some(self.open_original_with_client(wallet, session, account, client, &route.id)?)
        } else {
            route.require_absent()?;
            route
                .actor_request_original(client, false)?
                .map(|id| self.open_original_with_client(wallet, session, account, client, &id))
                .transpose()?
        };
        if let Some(original) = &found {
            route.check_resolved_request(original, client)?;
        }
        self.draft_scope(&token, account)?;
        wallet.check_managed_client(session, client)?;
        Ok(found)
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
        route.check_resolved_request(original, client)?;
        if route.request.is_some() {
            require(route.actor_request_original(client, true)?.as_deref() == Some(&route.id))?;
        }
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
