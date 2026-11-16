//! Deliberate unapproved intake into the existing encrypted draft owner.
//! No S06 acceptance or financial preparation is implied by this path.
use super::*;
use crate::native_session::RecipientTrust;
use crate::native_share::VerifiedShareProposal;
use cec_crypto::pndr_contacts::PayerRule;
use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

/// One in-flight opening, bound before the caller obtains resolver bytes.
/// Starting another opening invalidates this one, including account A->B->A.
pub struct ShareIntake {
    token: ViewToken,
    account: Id,
    generation: u64,
    clock_floor: Cell<u64>,
    payer: Option<Id>,
}

impl std::fmt::Debug for ShareIntake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShareIntake([UNAPPROVED REDACTED])")
    }
}

/// The trusted host selects Create or explicitly replaces one exact revision.
#[derive(Clone, Copy)]
pub enum ShareDraftChoice {
    Create { revision: Id },
    Replace { id: Id, parent: Id, revision: Id },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareDraftOutcome {
    Saved { id: Id, revision: Id },
    Duplicate { id: Id, revision: Id },
    Existing { id: Id, revision: Id },
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(refused)
}

impl ShareIntake {
    fn check(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
    ) -> Result<()> {
        self.check_scope(network, wallet, session, account, proposal)?;
        let delivery = proposal.receiving().context();
        let selected = account.context();
        require(
            selected.network == delivery.network()
                && selected.configuration == delivery.config()
                && selected.profile == delivery.profile()
                && selected.genesis == delivery.genesis(),
        )
    }

    fn check_scope(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
    ) -> Result<()> {
        account.check_wallet(wallet, session)?;
        require(self.generation == network.share_generation && self.account == account.digest()?)?;
        let selected = network.recipient_trust_context(&self.token, wallet)?;
        require(selected == account.context())?;
        let time = now()?;
        require(time >= self.clock_floor.get())?;
        self.clock_floor.set(time);
        proposal.ensure_current(time).map_err(refused)?;
        if let Some(request) = proposal.fixed_request() {
            if let PayerRule::RestrictedPayer(payer) = request.request().body().payer_rule {
                require(self.payer == Some(payer.contact_exchange_bytes()))?;
            }
        }
        Ok(())
    }

    /// A valid object for another independently selected context suggests only
    /// an installed route. It never switches or enables that route.
    pub fn route(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
    ) -> Result<input::RowObservation> {
        self.check_scope(network, wallet, session, account, proposal)?;
        let delivery = proposal.receiving().context();
        let context = AccountContext {
            network: delivery.network(),
            configuration: delivery.config(),
            profile: delivery.profile(),
            genesis: delivery.genesis(),
        };
        let observed = match network
            .configuration
            .installed
            .iter()
            .find(|n| n.context == context)
        {
            Some(n) if !network.selectable(n) => input::RowObservation::Disabled { route_id: n.id },
            Some(n) if n.id == network.state.selected.id => input::RowObservation::ValidForSelected,
            Some(n) => input::RowObservation::RecognizedOtherContext { route_id: n.id },
            None => input::RowObservation::UnknownContext,
        };
        network.publish(&self.token, || observed)
    }

    /// Presents only authenticated, unapproved DATA. An exact S06 recipient
    /// acceptance must still be obtained through the protected native owner.
    #[allow(clippy::too_many_arguments)]
    pub fn publish<T>(
        &self,
        network: &NativeNetwork,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        publish: impl FnOnce(&VerifiedShareProposal) -> T,
    ) -> Result<T> {
        self.check(network, wallet, session, account, proposal)?;
        network.publish(&self.token, || publish(proposal))
    }
}

impl NativeNetwork {
    /// Capture current selection/account before asynchronous resolution. This
    /// performs no write, contact action, signature, quote or payment action.
    pub fn begin_share_intake(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<ShareIntake> {
        let (token, binding, _, _) = self.receiving_binding(wallet, session, account)?;
        self.share_generation = self
            .share_generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        Ok(ShareIntake {
            token,
            account: binding,
            generation: self.share_generation,
            clock_floor: Cell::new(now()?),
            payer: None,
        })
    }

    /// Restricted-payer native inspection requires the actual protected payer,
    /// rather than the payer DATA supplied to an offline signature reader.
    pub fn begin_share_intake_with_trust(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        trust: &mut RecipientTrust,
    ) -> Result<ShareIntake> {
        let mut intake = self.begin_share_intake(wallet, session, account)?;
        wallet.check_recipient_trust(session, trust, self, &intake.token)?;
        require(trust.request_owner() == account.identity.owner)?;
        intake.payer = Some(trust.request_scope().1);
        Ok(intake)
    }

    /// Explicitly save a signed fixed request as an unapproved draft. No
    /// financial original or duplicate guard is read, erased or rewritten.
    #[allow(clippy::too_many_arguments)]
    pub fn save_share_draft(
        &mut self,
        intake: &ShareIntake,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        choice: ShareDraftChoice,
    ) -> Result<ShareDraftOutcome> {
        let request = proposal.fixed_request().ok_or(WalletError::Request)?;
        let body = request.request().body();
        let fields = DraftFields {
            rows: vec![DraftRow {
                input: proposal.bytes().to_vec(),
                payment: request.payment_proposal(),
            }],
            memo: String::from_utf8(body.memo.clone()).map_err(refused)?,
            request_id: Some(hex::encode(body.request_id)),
            // Fee selection belongs to a later ordinary Send review.
            fee: 0,
        };
        self.save_share_fields(intake, wallet, session, account, proposal, choice, fields)
    }

    /// Receiving-only sharing carries no amount. The host explicitly supplies
    /// reviewed unapproved terms; exact receiving identity is still immutable.
    #[allow(clippy::too_many_arguments)]
    pub fn save_receiving_share_draft(
        &mut self,
        intake: &ShareIntake,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        choice: ShareDraftChoice,
        payment: PaymentLeg,
        memo: String,
        fee: u64,
    ) -> Result<ShareDraftOutcome> {
        require(
            proposal.fixed_request().is_none()
                && payment.valid()
                && payment.root_hex == hex::encode(proposal.receiving().root()),
        )?;
        self.save_share_fields(
            intake,
            wallet,
            session,
            account,
            proposal,
            choice,
            DraftFields {
                rows: vec![DraftRow {
                    input: proposal.bytes().to_vec(),
                    payment,
                }],
                memo,
                request_id: None,
                fee,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn save_share_fields(
        &mut self,
        intake: &ShareIntake,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        choice: ShareDraftChoice,
        fields: DraftFields,
    ) -> Result<ShareDraftOutcome> {
        self.require_writable()?;
        intake.check(self, wallet, session, account, proposal)?;
        let existing = self
            .state
            .drafts
            .iter()
            .find(|d| d.account == account.identity);
        let (id, parent, revision) = match choice {
            ShareDraftChoice::Create { revision } => {
                if let Some(old) = existing {
                    let outcome = if old.fields == fields {
                        ShareDraftOutcome::Duplicate {
                            id: old.id,
                            revision: old.revision,
                        }
                    } else {
                        ShareDraftOutcome::Existing {
                            id: old.id,
                            revision: old.revision,
                        }
                    };
                    return self.publish(&intake.token, || outcome);
                }
                let id = hash(&[b"CEC-S10-DRAFT-v1\0".as_slice(), &account.digest()?].concat());
                (id, None, revision)
            }
            ShareDraftChoice::Replace {
                id,
                parent,
                revision,
            } => (id, Some(parent), revision),
        };
        require(revision != [0; 32] && parent != Some(revision))?;
        let intent = hash(&encode(&(
            "draft-edit-v1",
            &account.identity,
            id,
            parent,
            revision,
            &fields,
        ))?);
        // Reconcile the exact retained operation before applying a new CAS.
        // A lost reply must neither create another revision nor roll back a
        // later draft. This returns acknowledgement of the original operation;
        // `draft` still owns observation of the current selected revision.
        if self.replay(revision, intent)? {
            return self.publish(&self.token()?, || ShareDraftOutcome::Duplicate {
                id,
                revision,
            });
        }
        if let Some(parent) = parent {
            let old = self
                .state
                .drafts
                .iter()
                .find(|d| d.id == id && d.account == account.identity)
                .ok_or(WalletError::RecoveryGuarded)?;
            require(old.revision == parent)?;
        }
        let mut state = self.state.clone();
        let next = Draft {
            id,
            revision,
            parent,
            account: account.identity.clone(),
            fields,
        };
        if let Some(old) = state.drafts.iter_mut().find(|d| d.id == id) {
            require(old.account == account.identity)?;
            *old = next;
        } else {
            state.drafts.push(next);
        }
        state.validate()?;
        let bytes = encode(&state)?;
        let generation = self.generation.checked_add(1).ok_or(WalletError::Limit)?;
        let (authority, session) = self.native()?.clone();
        // The same native lifecycle lock owns commit as publication. Nested
        // native checks are deliberately outside this closure to avoid reentry.
        self.generation = generation;
        self.uncertain = true;
        let snapshot = authority
            .publish_session(&session, || {
                self.store
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .update_intent(
                        revision,
                        self.snapshot
                            .as_ref()
                            .ok_or(WalletError::RecoveryGuarded)?
                            .digest(),
                        intent,
                        &bytes,
                    )
            })
            .map_err(refused)??;
        self.state = serde_json::from_slice(snapshot.bytes()).map_err(refused)?;
        self.snapshot = Some(snapshot);
        self.state.validate()?;
        self.uncertain = false;
        self.sample_current()?;
        Ok(ShareDraftOutcome::Saved { id, revision })
    }
}
