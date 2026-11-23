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

/// Exact terms selected by the native draft caller. All remain unapproved.
pub struct ReceivingDraftEdit {
    pub id: Id,
    pub parent: Option<Id>,
    pub revision: Id,
    pub asset: Id,
    pub amount: u64,
    pub memo: String,
    pub private_note: String,
}

pub struct PreparedReceivingDraftEdit {
    id: Id,
    parent: Option<Id>,
    fields: DraftFields,
    input: ReceivingDraftInput,
    receipt: DraftMutation,
}

impl PreparedReceivingDraftEdit {
    pub fn receipt(&self) -> DraftMutation {
        self.receipt
    }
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
        self.check_time(proposal)?;
        if let Some(request) = proposal.fixed_request() {
            if let PayerRule::RestrictedPayer(payer) = request.request().body().payer_rule {
                require(self.payer == Some(payer.contact_exchange_bytes()))?;
            }
        }
        Ok(())
    }

    fn check_time(&self, proposal: &VerifiedShareProposal) -> Result<()> {
        let time = now()?;
        require(time >= self.clock_floor.get())?;
        self.clock_floor.set(time);
        proposal.ensure_current(time).map_err(refused)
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
    /// Capture an exact unapproved edit for this verified receiving package
    /// before the caller attempts to commit. Keeps known intended terms beside
    /// the exact original bytes for reopening the editor.
    pub fn prepare_receiving_draft_edit(
        &self,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        terms: ReceivingDraftEdit,
    ) -> Result<PreparedReceivingDraftEdit> {
        let receiving = proposal.receiving();
        require(
            proposal.fixed_request().is_none()
                && terms.id != [0; 32]
                && terms.revision != [0; 32]
                && terms.parent != Some(terms.revision)
                && terms.amount > 0
                && crate::pndr_api::memo_valid(&terms.memo)
                && terms.private_note.len() <= 4096,
        )?;
        let input = ReceivingDraftInput {
            destination: receiving.destination(),
            delivery_generation: receiving.delivery_generation(),
        };
        let fields = DraftFields {
            rows: vec![DraftRow {
                input: proposal.bytes().to_vec(),
                payment: PaymentLeg {
                    root_hex: hex::encode(receiving.root()),
                    asset_hex: hex::encode(terms.asset),
                    amount: terms.amount,
                },
            }],
            memo: terms.memo,
            private_note: terms.private_note,
            request_id: None,
            fee: 0,
        };
        let intent = Self::draft_edit_intent(
            account,
            terms.id,
            terms.parent,
            terms.revision,
            &fields,
            Some(input),
        )?;
        Ok(PreparedReceivingDraftEdit {
            id: terms.id,
            parent: terms.parent,
            fields,
            input,
            receipt: DraftMutation {
                operation: terms.revision,
                source: account.digest()?,
                intent,
            },
        })
    }

    /// Commit the exact edit through the protected NetworkStore CAS. The
    /// receiving-only proposal stays distinct from recipient trust acceptance.
    #[allow(clippy::too_many_arguments)]
    pub fn edit_receiving_draft(
        &mut self,
        intake: &ShareIntake,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        prepared: PreparedReceivingDraftEdit,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        intake.check(self, wallet, session, account, proposal)?;
        require(
            !self.state.hide_amounts
                && prepared.receipt.source == account.digest()?
                && prepared.fields.rows[0].input == proposal.bytes(),
        )?;
        self.edit_draft_inner(
            &intake.token,
            account,
            prepared.id,
            prepared.parent,
            prepared.receipt.operation,
            prepared.fields,
            Some(prepared.input),
            false,
            || {
                permit_write()?;
                intake
                    .check_time(proposal)
                    .map_err(|_| WalletError::ContactExpired)
            },
        )
        .map(|_| ())
    }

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
            private_note: String::new(),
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
                private_note: String::new(),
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
            .find(|d| d.account.same_source(&account.identity));
        let (id, parent, revision) = match choice {
            ShareDraftChoice::Create { revision } => {
                if let Some(old) = existing {
                    // The incoming request cannot carry our local annotation.
                    // Reopening it is a duplicate even after a note-only edit.
                    let same_terms = old.fields.rows == fields.rows
                        && old.fields.memo == fields.memo
                        && old.fields.request_id == fields.request_id
                        && old.fields.fee == fields.fee;
                    let outcome = if same_terms {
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
        let replayed = self.edit_draft_inner(
            &intake.token,
            account,
            id,
            parent,
            revision,
            fields,
            None,
            parent.is_some(),
            || Ok(()),
        )?;
        if replayed {
            Ok(ShareDraftOutcome::Duplicate { id, revision })
        } else {
            Ok(ShareDraftOutcome::Saved { id, revision })
        }
    }
}
