//! Opt-in Linux application access to the selected protected wallet. The
//! socket owns only a signed status/draft protocol. The native host owns every
//! selection, permission change and draft publication.
use super::*;
use crate::protected_setup::network_store::MAX_OPERATIONS;
use crate::{
    interactive_authority::LocalAction, pndr_send_contact::CheckedReceivingPolicy,
    protected_setup::current_read_lease,
};
use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
use ed25519_dalek::{Signature, VerifyingKey};
use std::{
    collections::BTreeSet,
    fs::File,
    io,
    net::Shutdown,
    os::unix::net::UnixStream,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "local_apps/grants.rs"]
mod grants;
#[path = "local_apps/wire.rs"]
mod wire;

use grants::{Grant, GrantStore};
pub use wire::{
    ClientAuthorization, ClientHandshake, ClientResponse, Reply, Request, fingerprint,
    request_digest, round_trip,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppPermissions {
    pub ready: bool,
    pub read_own_draft: bool,
    pub create_draft: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAppGrant {
    pub label: String,
    pub public_key: Id,
    pub fingerprint: Id,
    pub scope: Id,
    pub generation: Id,
    pub digest: Id,
    pub permissions: AppPermissions,
    pub revoked: bool,
}

impl TryFrom<Grant> for LocalAppGrant {
    type Error = WalletError;

    fn try_from(grant: Grant) -> Result<Self> {
        let digest = hash(&encode(&("CEC-LOCAL-APP-GRANT-v1", &grant))?);
        Ok(Self {
            label: grant.label,
            public_key: grant.public_key,
            fingerprint: fingerprint(grant.public_key),
            scope: grant.scope,
            generation: grant.generation,
            digest,
            permissions: AppPermissions {
                ready: grant.ready,
                read_own_draft: grant.read_own_draft,
                create_draft: grant.create_draft,
            },
            revoked: grant.revoked,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAppDraftSource {
    pub label: String,
    pub fingerprint: Id,
    pub request_id: Id,
    pub request_digest: Id,
    pub grant_generation: Id,
    pub permission_revoked: bool,
    pub permission_unavailable: bool,
}

/// Owner-editable fields of an app proposal. Its signed recipient, asset and
/// app request receipt remain part of the same protected draft.
pub struct LocalAppDraftEdit {
    pub id: Id,
    pub parent: Id,
    pub revision: Id,
    pub atoms: u64,
    pub memo: String,
    pub private_note: String,
}

pub struct PreparedLocalAppDraftEdit {
    next: Draft,
    receipt: DraftMutation,
}

impl PreparedLocalAppDraftEdit {
    pub fn receipt(&self) -> DraftMutation {
        self.receipt
    }
}

impl DraftView {
    /// Authenticate the retained proposal for inspection, including expired
    /// proposals. Financial input acquisition continues to refuse app drafts.
    pub fn local_app_receiving_input(&self, account: &AccountRoute) -> Result<ReceivingDraftInput> {
        require(matches!(self.format, DraftFormat::ExternalApp) && self.app_source.is_some())?;
        let [row] = self.fields.rows.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        account.check()?;
        let policy = archived_receiver(row, account.context())?;
        Ok(ReceivingDraftInput {
            destination: policy.destination(),
            delivery_generation: policy.context().generation(),
        })
    }
}

fn owner_draft_revision(draft: &Draft, edit: LocalAppDraftEdit) -> Result<Draft> {
    require(
        draft.id == edit.id
            && draft.revision == edit.parent
            && edit.revision != [0; 32]
            && edit.revision != edit.parent
            && edit.atoms > 0
            && crate::pndr_api::memo_valid(&edit.memo)
            && edit.private_note.len() <= 4096
            && draft.selected_fee().is_none()
            && draft.fields.request_id.is_none()
            && draft.receiving_input.is_none()
            && draft.fixed_request_input.is_none()
            && draft.batch.is_none()
            && !draft.repeat_payment
            && draft.composition.is_none(),
    )?;
    let mut next = draft.clone();
    let [row] = next.fields.rows.as_mut_slice() else {
        return Err(WalletError::RecoveryGuarded);
    };
    row.payment.amount = edit.atoms;
    next.parent = Some(edit.parent);
    next.revision = edit.revision;
    next.fields.memo = edit.memo;
    next.fields.private_note = edit.private_note;
    Ok(next)
}

pub(super) fn owner_draft_successor(old: &Draft, next: &Draft) -> bool {
    let (Some(parent), [row]) = (next.parent, next.fields.rows.as_slice()) else {
        return false;
    };
    let edit = LocalAppDraftEdit {
        id: next.id,
        parent,
        revision: next.revision,
        atoms: row.payment.amount,
        memo: next.fields.memo.clone(),
        private_note: next.fields.private_note.clone(),
    };
    owner_draft_revision(old, edit).is_ok_and(|expected| expected == *next)
}

pub(super) fn owner_draft_edit_receipt(account: &AccountRoute, next: &Draft) -> Result<DraftMutation> {
    Ok(DraftMutation {
        operation: next.revision,
        source: account.digest()?,
        intent: hash(&encode(&("CEC-LOCAL-APP-OWNER-EDIT-v1", next))?),
    })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppDraftReceipt {
    scope: Id,
    public_key: Id,
    label: String,
    grant_generation: Id,
    request_id: Id,
    request_digest: Id,
    pub(super) id: Id,
    revision: Id,
}

impl AppDraftReceipt {
    fn new(grant: &Grant, request_id: Id, request_digest: Id) -> Self {
        let revision = request_revision(grant.scope, grant.public_key, request_id);
        Self {
            scope: grant.scope,
            public_key: grant.public_key,
            label: grant.label.clone(),
            grant_generation: grant.generation,
            request_id,
            request_digest,
            id: app_draft_id(revision),
            revision,
        }
    }

    fn reply(&self) -> Reply {
        Reply::DraftAccepted {
            id: self.id,
            revision: self.revision,
        }
    }
}

pub(super) fn validate_receipts(receipts: &[AppDraftReceipt], drafts: &[Draft]) -> Result<()> {
    require(receipts.len() <= MAX_OPERATIONS)?;
    let mut revisions = BTreeSet::new();
    for r in receipts {
        require(
            ![
                r.scope,
                r.public_key,
                r.grant_generation,
                r.request_id,
                r.request_digest,
            ]
            .contains(&[0; 32])
                && !r.label.is_empty()
                && r.label.len() <= grants::MAX_LABEL_BYTES
                && r.revision == request_revision(r.scope, r.public_key, r.request_id)
                && r.id == app_draft_id(r.revision)
                && revisions.insert(r.revision),
        )?;
        if let Some(draft) = drafts.iter().find(|draft| draft.id == r.id) {
            require(account_scope(&draft.account)? == r.scope && !draft.repeat_payment)?;
        }
    }
    Ok(())
}

/// The exact fully authorized app candidate already admitted by the ordinary
/// CAS. Native recovery may select it after an interrupted acknowledgement.
pub(crate) fn pending_draft_revision(
    selected: &[u8],
    candidate: &[u8],
    operation: Id,
    intent: Id,
) -> Result<Option<Id>> {
    let old: State = serde_json::from_slice(selected).map_err(refused)?;
    let mut next: State = serde_json::from_slice(candidate).map_err(refused)?;
    next.validate()?;
    require(encode(&next)? == candidate)?;
    let receipt = next
        .app_drafts
        .pop()
        .ok_or(WalletError::PersistenceUncertain)?;
    let draft = next.drafts.pop().ok_or(WalletError::PersistenceUncertain)?;
    if old != next
        || receipt.revision != operation
        || draft.id != receipt.id
        || draft.revision != operation
        || draft.parent.is_some()
        || draft.batch.is_some()
        || app_draft_intent(&receipt)? != intent
    {
        return Err(WalletError::PersistenceUncertain);
    }
    Ok(Some(operation))
}

fn app_draft_intent(receipt: &AppDraftReceipt) -> Result<Id> {
    Ok(hash(&encode(&("CEC-LOCAL-APP-DRAFT-INTENT-v1", receipt))?))
}

fn request_revision(scope: Id, key: Id, request_id: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-LOCAL-APP-DRAFT-REVISION-v1\0");
    h.update(scope);
    h.update(key);
    h.update(request_id);
    h.finalize().into()
}

fn app_draft_id(revision: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-LOCAL-APP-DRAFT-ID-v1\0");
    h.update(revision);
    h.finalize().into()
}

fn account_scope(account: &AccountIdentity) -> Result<Id> {
    Ok(hash(&encode(&("CEC-LOCAL-APP-ACCOUNT-SCOPE-v1", account))?))
}

/// Exact displayed permission change. An enrollment also requires app proof
/// of the same preview before the owner authorization can be used.
pub struct LocalAppGrantChange {
    token: ViewToken,
    grant: Grant,
    binding: Id,
    approval: ActionPreview,
}

impl LocalAppGrantChange {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }

    pub fn grant(&self) -> Result<LocalAppGrant> {
        self.grant.clone().try_into()
    }

    pub fn enrollment_challenge(&self) -> Option<Id> {
        (!self.grant.revoked).then_some(self.binding)
    }

    /// Check the independent app's proof before the host asks the owner to
    /// authorize. Application rechecks this same binding at the grant store.
    pub fn verify_enrollment_proof(&self, proof: [u8; 64]) -> Result<()> {
        require(!self.grant.revoked)?;
        let key = VerifyingKey::from_bytes(&self.grant.public_key).map_err(refused)?;
        key.verify_strict(&self.binding, &Signature::from_bytes(&proof))
            .map_err(refused)
    }

    fn action(&self) -> LocalAction {
        grant_action(self.grant.revoked)
    }
}

fn grant_action(revoked: bool) -> LocalAction {
    if revoked {
        LocalAction::LocalAppRevocation
    } else {
        LocalAction::LocalAppEnrollment
    }
}

/// Endpoint capability belongs to the native host. There is no listener on an
/// ordinary open. Drop it when the host disables integration, changes the
/// selected account, locks or closes. Outstanding exchanges remain fenced.
pub struct LocalAppEndpoint {
    listener: wire::LocalAppEndpoint,
    instance: Id,
    network: Id,
    scope: Id,
    asset: Option<Id>,
}

pub struct LocalAppIncoming {
    endpoint: Id,
    incoming: wire::Incoming,
}

/// Host-only interruption of the accepted peer when the owner retires it.
pub struct LocalAppInterrupt(UnixStream);

impl LocalAppInterrupt {
    pub fn stop(self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

pub struct LocalAppHello {
    endpoint: Id,
    connection: wire::Connection,
}

pub struct LocalAppChallenge {
    stamp: ChallengeStamp,
    connection: wire::Challenged,
}

pub struct LocalAppRequest {
    stamp: ChallengeStamp,
    connection: wire::Connection,
    request: Request,
    digest: Id,
}

struct ChallengeStamp {
    endpoint: Id,
    token: ViewToken,
    public_key: Id,
    grant_generation: Option<Id>,
    checked_at: u64,
}

impl LocalAppEndpoint {
    pub fn check_current(&self) -> io::Result<()> {
        self.listener.check_current()
    }

    /// Poll for one local peer. Read hello and authenticate without a host lock.
    pub fn accept(&self) -> io::Result<Option<LocalAppIncoming>> {
        Ok(self.listener.accept()?.map(|incoming| LocalAppIncoming {
            endpoint: self.instance,
            incoming,
        }))
    }
}

impl LocalAppIncoming {
    pub fn interrupt_handle(&self) -> io::Result<LocalAppInterrupt> {
        self.incoming.interrupt_handle().map(LocalAppInterrupt)
    }

    pub fn hello(self) -> io::Result<LocalAppHello> {
        Ok(LocalAppHello {
            endpoint: self.endpoint,
            connection: self.incoming.hello()?,
        })
    }
}

impl LocalAppChallenge {
    pub fn authenticate(self) -> io::Result<LocalAppRequest> {
        let (connection, request, digest) = self.connection.authenticate()?;
        Ok(LocalAppRequest {
            stamp: self.stamp,
            connection,
            request,
            digest,
        })
    }
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(refused)
}

/// Equality-only identity of the authenticated installation-local grant state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalAppGrantRevision {
    Verified(Option<Id>),
    Unavailable,
}

impl NativeNetwork {
    /// Called under protected CURRENT and the attached native session. Match
    /// S14's grant-before-selector lock order and keep both leases across the
    /// callback, including when the installation has no app grants yet.
    pub(super) fn with_presentation_selection<T>(
        &self,
        account: &AccountRoute,
        publish: impl FnOnce(LocalAppGrantRevision) -> Result<T>,
    ) -> Result<T> {
        require(account.identity.context == self.state.selected.context)?;
        account.check()?;
        // Ordinary wallet presentations need their own CURRENT, selection
        // and owner leases even when app grant continuity is unavailable.
        // App IPC and owner grant management still require a verified registry.
        let grants = GrantStore::new(account.key.clone()).and_then(|store| store.read());
        let _selected = match (&self.store, &self.snapshot) {
            (Some(store), Some(snapshot)) => Some(store.lease_snapshot(snapshot)?),
            (None, None) if (self.current)() => None,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let revision = match &grants {
            Ok(grants) => LocalAppGrantRevision::Verified(grants.revision()),
            Err(_) => LocalAppGrantRevision::Unavailable,
        };
        publish(revision)
    }

    fn app_scope(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<Id> {
        wallet.check_account_capability_scope()?;
        self.writable_source_account(wallet, session, account)?;
        account_scope(&account.identity)
    }

    pub fn prepare_local_app_draft_edit(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        edit: LocalAppDraftEdit,
    ) -> Result<PreparedLocalAppDraftEdit> {
        let scope = self.app_scope(wallet, session, account)?;
        self.draft_scope(&self.token()?, account)?;
        require(!self.state.hide_amounts)?;
        require(self.state.app_drafts.iter().any(|r| r.scope == scope && r.id == edit.id))?;
        let old = self.state.drafts.iter()
            .find(|draft| draft.id == edit.id && draft.account == account.identity)
            .ok_or(WalletError::RecoveryGuarded)?;
        let [row] = old.fields.rows.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        archived_receiver(row, account.context())?;
        let next = owner_draft_revision(old, edit)?;
        let receipt = owner_draft_edit_receipt(account, &next)?;
        Ok(PreparedLocalAppDraftEdit { next, receipt })
    }

    /// Applying the owner's edit never consults or reactivates the app grant.
    /// The original create receipt remains immutable for its exact retry.
    pub fn edit_local_app_draft(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        prepared: PreparedLocalAppDraftEdit,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let scope = self.app_scope(wallet, session, account)?;
        self.draft_scope(&self.token()?, account)?;
        let PreparedLocalAppDraftEdit { next, receipt } = prepared;
        require(
            !self.state.hide_amounts
                && receipt.source == account.digest()?
                && next.account == account.identity
                && self.state.app_drafts.iter().any(|r| r.scope == scope && r.id == next.id),
        )?;
        if self.replay(receipt.operation, receipt.intent)? {
            return Ok(());
        }
        let mut state = self.state.clone();
        let old = state.drafts.iter_mut()
            .find(|draft| draft.id == next.id)
            .ok_or(WalletError::RecoveryGuarded)?;
        require(owner_draft_successor(old, &next))?;
        *old = next;
        self.commit_guarded(receipt.operation, receipt.intent, state, || {
            require((account.current)())?;
            permit_write()
        })
    }

    fn app_snapshot_lease(&self) -> Result<File> {
        self.store
            .as_ref()
            .ok_or_else(|| refused(()))?
            .lease_snapshot(self.snapshot.as_ref().ok_or_else(|| refused(()))?)
    }

    fn app_admin_snapshot_lease(&self) -> Result<File> {
        self.store
            .as_ref()
            .ok_or_else(|| refused(()))?
            .lease_app_admin_snapshot(self.snapshot.as_ref().ok_or_else(|| refused(()))?)
    }

    /// Owner-only exact recovery identity, read from authenticated protected
    /// custody when normal network open reports a pending app admission.
    pub fn pending_local_app_draft(custody: &ProtectedSetup) -> Result<Option<Id>> {
        require(custody.is_protected()?)?;
        custody.pending_network_local_app_draft()
    }

    /// Deliberate, process-local enable. The caller owns the endpoint and
    /// supplies its current authenticated selection at each exchange boundary.
    pub fn bind_local_apps(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        endpoint: &Path,
    ) -> Result<LocalAppEndpoint> {
        self.bind_local_apps_with_asset(wallet, session, account, endpoint, None)
    }

    /// A host's configured, authenticated denomination is the only asset
    /// admitted for new drafts at this endpoint. The wire protocol is unchanged.
    pub fn bind_local_apps_for_asset(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        endpoint: &Path,
        asset: Id,
    ) -> Result<LocalAppEndpoint> {
        self.bind_local_apps_with_asset(wallet, session, account, endpoint, Some(asset))
    }

    fn bind_local_apps_with_asset(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        endpoint: &Path,
        asset: Option<Id>,
    ) -> Result<LocalAppEndpoint> {
        let scope = self.app_scope(wallet, session, account)?;
        let token = self.token()?;
        let _current = current_read_lease(&wallet.directory)?;
        let (authority, attached) = self.native()?;
        authority
            .publish_session(attached, || {
                self.token_matches(&token)?;
                let _selected = self.app_snapshot_lease()?;
                Ok(LocalAppEndpoint {
                    listener: wire::LocalAppEndpoint::bind(endpoint).map_err(refused)?,
                    instance: random()?,
                    network: self.instance,
                    scope,
                    asset,
                })
            })
            .map_err(refused)?
    }

    /// Owner Settings reads only the grants for the selected authenticated account.
    pub fn local_app_grants(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<Vec<LocalAppGrant>> {
        let scope = self.app_scope(wallet, session, account)?;
        let _current = current_read_lease(&wallet.directory)?;
        let (authority, attached) = self.native()?;
        authority
            .publish_session(attached, || {
                require((account.current)())?;
                let grants = GrantStore::new(account.key.clone())?.read()?;
                let _selected = self.app_admin_snapshot_lease()?;
                grants
                    .grants()
                    .iter()
                    .filter(|grant| grant.scope == scope)
                    .cloned()
                    .map(LocalAppGrant::try_from)
                    .collect()
            })
            .map_err(refused)?
    }

    pub fn preview_local_app_enrollment(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        public_key: Id,
        label: &str,
        permissions: AppPermissions,
    ) -> Result<LocalAppGrantChange> {
        let scope = self.app_scope(wallet, session, account)?;
        let token = self.token()?;
        let grant = Grant {
            label: label.to_owned(),
            public_key,
            generation: random()?,
            scope,
            ready: permissions.ready,
            read_own_draft: permissions.read_own_draft,
            create_draft: permissions.create_draft,
            revoked: false,
        };
        if !grant.valid() {
            return Err(WalletError::Request);
        }
        self.preview_local_app_change(token, grant)
    }

    pub fn preview_local_app_revocation(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        public_key: Id,
    ) -> Result<LocalAppGrantChange> {
        let mut grant = self
            .local_app_grants(wallet, session, account)?
            .into_iter()
            .find(|grant| !grant.revoked && grant.public_key == public_key)
            .ok_or_else(|| refused(()))?;
        grant.revoked = true;
        // Approval is tied to the precise generation even if draft publication
        // needs reconciliation. Owner revocation must still be available.
        let token = ViewToken {
            instance: self.instance,
            generation: self.generation,
            selection: self.state.selected.clone(),
        };
        self.preview_local_app_change(
            token,
            Grant {
                label: grant.label,
                public_key,
                generation: grant.generation,
                scope: grant.scope,
                ready: grant.permissions.ready,
                read_own_draft: grant.permissions.read_own_draft,
                create_draft: grant.permissions.create_draft,
                revoked: true,
            },
        )
    }

    fn preview_local_app_change(
        &self,
        token: ViewToken,
        grant: Grant,
    ) -> Result<LocalAppGrantChange> {
        let (authority, session) = self.native()?;
        let binding = hash(&encode(&(
            "CEC-LOCAL-APP-OWNER-GRANT-v1",
            token.instance,
            token.generation,
            &token.selection,
            &grant,
        ))?);
        let approval = authority
            .preview_local(session, grant_action(grant.revoked), &binding)
            .map_err(refused)?;
        Ok(LocalAppGrantChange {
            token,
            grant,
            binding,
            approval,
        })
    }

    pub fn apply_local_app_grant(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        change: LocalAppGrantChange,
        approval: &WireAuthorization,
        enrollment_proof: Option<[u8; 64]>,
    ) -> Result<LocalAppGrant> {
        let scope = self.app_scope(wallet, session, account)?;
        require(change.grant.scope == scope)?;
        if change.grant.revoked {
            require(
                change.token.instance == self.instance
                    && change.token.selection == self.state.selected,
            )?;
        } else {
            self.token_matches(&change.token)?;
        }
        match (change.grant.revoked, enrollment_proof) {
            (true, None) => {}
            (false, Some(proof)) => change.verify_enrollment_proof(proof)?,
            _ => return Err(refused(())),
        }
        let store = GrantStore::new(account.key.clone())?;
        let projection = LocalAppGrant::try_from(change.grant.clone())?;
        let _current = current_read_lease(&wallet.directory)?;
        let (authority, _) = self.native()?;
        let mut result = Ok(());
        authority
            .consume_local_if(approval, change.action(), &change.binding, || {
                result = if !(account.current)() {
                    Err(refused(()))
                } else if change.grant.revoked {
                    store.revoke(
                        scope,
                        change.grant.public_key,
                        change.grant.generation,
                        || self.app_admin_snapshot_lease(),
                    )
                } else {
                    store.enroll(change.grant, || self.app_snapshot_lease())
                };
                Ok(())
            })
            .map_err(refused)?;
        result?;
        Ok(projection)
    }

    fn check_app_endpoint(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        endpoint: &LocalAppEndpoint,
        exchange_endpoint: Id,
    ) -> Result<()> {
        require(
            endpoint.instance == exchange_endpoint
                && endpoint.network == self.instance
                && endpoint.scope == self.app_scope(wallet, session, account)?
                && !self.state.hide_amounts,
        )?;
        endpoint.listener.check_current().map_err(refused)
    }

    /// Challenge every valid hello with the same shape. An unavailable wallet
    /// or grant can only result in a generic denial after app authentication.
    pub fn challenge_local_app(
        &self,
        endpoint: &LocalAppEndpoint,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        hello: LocalAppHello,
    ) -> io::Result<LocalAppChallenge> {
        let public_key = hello.connection.key();
        let token = ViewToken {
            instance: self.instance,
            generation: self.generation,
            selection: self.state.selected.clone(),
        };
        let checked_at = now();
        let current_grant = || -> Result<Option<Id>> {
            self.check_app_endpoint(wallet, session, account, endpoint, hello.endpoint)?;
            self.ordinary_balance_cached(&token)?;
            let _current = current_read_lease(&wallet.directory)?;
            let (authority, attached) = self.native()?;
            authority
                .publish_session(attached, || {
                    let grants = GrantStore::new(account.key.clone())?.read()?;
                    let _selected = self.app_snapshot_lease()?;
                    Ok(grants
                        .grants()
                        .iter()
                        .find(|grant| {
                            grant.scope == endpoint.scope
                                && grant.public_key == public_key
                                && !grant.revoked
                        })
                        .map(|grant| grant.generation))
                })
                .map_err(refused)?
        };
        let grant_generation = checked_at
            .as_ref()
            .ok()
            .and_then(|_| current_grant().ok().flatten());
        let stamp = ChallengeStamp {
            endpoint: hello.endpoint,
            token,
            public_key,
            grant_generation,
            checked_at: checked_at.unwrap_or_default(),
        };
        let binding = hash(
            &encode(&(
                "CEC-LOCAL-APP-CHALLENGE-CONTEXT-v1",
                stamp.endpoint,
                stamp.token.instance,
                stamp.token.generation,
                &stamp.token.selection,
                endpoint.scope,
                stamp.public_key,
                stamp.grant_generation,
            ))
            .map_err(|_| io::Error::other("local app challenge unavailable"))?,
        );
        let connection = hello.connection.challenge(binding)?;
        Ok(LocalAppChallenge { stamp, connection })
    }

    /// Complete one authenticated exchange. Owner state is borrowed only
    /// after socket authentication. A failed reply does not roll back a draft
    /// already committed to ordinary Send.
    pub fn finish_local_app(
        &mut self,
        endpoint: &LocalAppEndpoint,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        request: LocalAppRequest,
    ) -> io::Result<()> {
        let LocalAppRequest {
            stamp,
            connection,
            request,
            digest,
        } = request;
        if self
            .check_app_endpoint(wallet, session, account, endpoint, stamp.endpoint)
            .is_err()
            || connection.check_current().is_err()
            || self.token_matches(&stamp.token).is_err()
            || stamp.grant_generation.is_none()
        {
            return connection.reply(&Reply::Denied);
        }
        let Ok(_current) = current_read_lease(&wallet.directory) else {
            return connection.reply(&Reply::Denied);
        };
        let Ok(grants) = GrantStore::new(account.key.clone()) else {
            return connection.reply(&Reply::Denied);
        };

        // Do not hold the grant store lease across validation and then invert
        // the authority/registry order when entering the existing draft CAS.
        let reply = match request {
            Request::Ready => Reply::Ready,
            Request::DraftStatus { request_id } => self
                .app_receipt(endpoint.scope, stamp.public_key, request_id)
                .map_or(Reply::DraftUnknown, AppDraftReceipt::reply),
            Request::CreateDraft {
                request_id,
                ref receiver,
                asset,
                atoms,
            } => self.create_local_app_draft(
                endpoint,
                account,
                &grants,
                &stamp,
                &connection,
                request_id,
                digest,
                receiver,
                asset,
                atoms,
            ),
        };
        // Obtain fresh leases for every reply, including after a successful
        // CAS. Revocation that wins here suppresses any protected payload.
        let Ok((authority, attached)) = self.native() else {
            return connection.reply(&Reply::Denied);
        };
        let mut connection = Some(connection);
        let published = authority.publish_session(attached, || {
            require((account.current)() && !self.state.hide_amounts)?;
            let current = grants.read()?;
            let Some(grant) = active_grant(&current, endpoint, &stamp) else {
                return Err(refused(()));
            };
            require(permitted(grant, &request))?;
            let _selected = if reply == Reply::Unavailable {
                self.app_admin_snapshot_lease()?
            } else {
                self.app_snapshot_lease()?
            };
            Ok(connection.take().expect("one app reply").reply(&reply))
        });
        match published {
            Ok(Ok(result)) => result,
            _ => connection.expect("no data published").reply(&Reply::Denied),
        }
    }

    /// Observe whether ordinary Send advanced even if its admitted draft
    /// could not be acknowledged to the external peer.
    pub fn finish_local_app_with_change(
        &mut self,
        endpoint: &LocalAppEndpoint,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        request: LocalAppRequest,
    ) -> (bool, io::Result<()>) {
        let before = self.generation;
        let result = self.finish_local_app(endpoint, wallet, session, account, request);
        (self.generation != before, result)
    }

    fn app_receipt(&self, scope: Id, public_key: Id, request_id: Id) -> Option<&AppDraftReceipt> {
        let revision = request_revision(scope, public_key, request_id);
        self.state
            .app_drafts
            .iter()
            .find(|receipt| receipt.revision == revision)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_local_app_draft(
        &mut self,
        endpoint: &LocalAppEndpoint,
        account: &AccountRoute,
        grants: &GrantStore,
        stamp: &ChallengeStamp,
        connection: &wire::Connection,
        request_id: Id,
        digest: Id,
        receiver: &[u8],
        asset: Id,
        atoms: u64,
    ) -> Reply {
        let Ok(active) = grants.read() else {
            return Reply::Denied;
        };
        let Some(grant) = active_grant(&active, endpoint, stamp).filter(|grant| grant.create_draft)
        else {
            return Reply::Denied;
        };
        if let Some(known) = self.app_receipt(grant.scope, grant.public_key, request_id) {
            return if known.request_digest == digest {
                known.reply()
            } else {
                Reply::RequestConflict
            };
        }
        if endpoint.asset.is_some_and(|selected| asset != selected) {
            return Reply::Denied;
        }
        if self
            .state
            .drafts
            .iter()
            .any(|draft| draft.account.same_source(&account.identity))
        {
            return Reply::DraftOccupied;
        }
        let receipt = AppDraftReceipt::new(grant, request_id, digest);
        drop(active);
        let Ok(checked_at) = now() else {
            return Reply::ReceiverUpdateRequired;
        };
        if checked_at < stamp.checked_at {
            return Reply::ReceiverUpdateRequired;
        }
        let Ok(policy) = proposed_receiver(receiver, account.context(), checked_at) else {
            return Reply::ReceiverUpdateRequired;
        };
        let payment = PaymentLeg {
            root_hex: hex::encode(policy.root()),
            asset_hex: hex::encode(asset),
            amount: atoms,
        };
        let result = receipt.reply();
        let revision = receipt.revision;
        let Ok(intent) = app_draft_intent(&receipt) else {
            return Reply::Unavailable;
        };
        let mut state = self.state.clone();
        state.drafts.push(Draft {
            id: receipt.id,
            revision,
            parent: None,
            account: account.identity.clone(),
            fields: DraftFields {
                rows: vec![DraftRow {
                    input: receiver.to_vec(),
                    payment,
                }],
                memo: String::new(),
                private_note: String::new(),
                request_id: None,
                fee: 0,
            },
            batch: None,
            repeat_payment: false,
            repeat_origin: None,
            receiving_input: None,
            fixed_request_input: None,
            composition: None,
        });
        state.app_drafts.push(receipt);
        let current = self.current.clone();
        let result_commit = self.commit_guarded(revision, intent, state, || {
            require(current() && (account.current)())?;
            connection.check_current().map_err(refused)?;
            let active = grants.read()?;
            require(
                active_grant(&active, endpoint, stamp).is_some_and(|grant| grant.create_draft),
            )?;
            let time = now()?;
            if time < checked_at || time >= policy.valid_until() {
                return Err(WalletError::ContactExpired);
            }
            Ok(active)
        });
        match result_commit {
            Ok(()) => result,
            Err(WalletError::ContactExpired) => Reply::ReceiverUpdateRequired,
            Err(_) => Reply::Unavailable,
        }
    }

    pub(super) fn publish_local_app_draft_source<T>(
        &self,
        account: &AccountRoute,
        id: Id,
        publish: impl FnOnce(Option<LocalAppDraftSource>) -> T,
    ) -> T {
        let Some(r) = self.state.app_drafts.iter().find(|receipt| receipt.id == id) else {
            return publish(None);
        };
        // The caller owns the session. Keep the grant read lease through the
        // selected snapshot publication, using the same order as app replies.
        let grants = GrantStore::new(account.key.clone()).and_then(|store| store.read());
        let revoked = grants.as_ref().ok().and_then(|grants| {
            grants.grants().iter().find(|grant| {
                grant.scope == r.scope
                    && grant.public_key == r.public_key
                    && grant.generation == r.grant_generation
            }).map(|grant| grant.revoked)
        });
        publish(Some(LocalAppDraftSource {
            label: r.label.clone(),
            fingerprint: fingerprint(r.public_key),
            request_id: r.request_id,
            request_digest: r.request_digest,
            grant_generation: r.grant_generation,
            permission_revoked: revoked == Some(true),
            permission_unavailable: revoked.is_none(),
        }))
    }
}

fn active_grant<'a>(
    registry: &'a grants::GrantRead,
    endpoint: &LocalAppEndpoint,
    stamp: &ChallengeStamp,
) -> Option<&'a Grant> {
    registry.active(endpoint.scope, stamp.public_key, stamp.grant_generation?)
}

fn permitted(grant: &Grant, request: &Request) -> bool {
    match request {
        Request::Ready => grant.ready,
        Request::DraftStatus { .. } => grant.read_own_draft,
        Request::CreateDraft { .. } => grant.create_draft,
    }
}

fn proposed_receiver(
    receiver: &[u8],
    context: AccountContext,
    checked_at: u64,
) -> Result<CheckedReceivingPolicy> {
    // The signed bundle supplies the proposed recipient root. This verifies
    // the proposal's exact identity and current terms, but grants it no entry
    // in trusted contacts and no authority in the separate owner Send review.
    let root = receiver
        .get(11..43)
        .ok_or(WalletError::Request)?
        .try_into()
        .map_err(refused)?;
    CheckedReceivingPolicy::verify(receiver, root, &receiving_context(context)?, checked_at)
}

fn archived_receiver(row: &DraftRow, context: AccountContext) -> Result<CheckedReceivingPolicy> {
    let mut root = [0; 32];
    hex::decode_to_slice(&row.payment.root_hex, &mut root).map_err(refused)?;
    CheckedReceivingPolicy::verify_archival_original(&row.input, root, &receiving_context(context)?)
}

fn receiving_context(context: AccountContext) -> Result<DeliveryContext> {
    DeliveryContext::new(
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
        Purpose::Delivery,
        1,
        1,
    )
    .map_err(|_| WalletError::Network)
}
