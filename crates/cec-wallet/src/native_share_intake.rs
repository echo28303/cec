//! Deliberate unapproved intake into the existing encrypted draft owner.
//! No S06 acceptance or financial preparation is implied by this path.
use super::*;
use crate::native_session::RecipientTrust;
use crate::native_share::{ShareExpectations, VerifiedShareProposal, verify_complete};
use cec_crypto::pndr_contacts::{ContactPublicKey, PayerRule};
use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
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
    managed: bool,
    inspected_request: Cell<Option<FixedRequestDraftInput>>,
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
    next: Draft,
    receipt: DraftMutation,
}

/// Exact fixed request draft creation or the protected current-slot outcome.
pub struct PreparedFixedRequestDraft {
    expected: FixedRequestDraftInput,
    outcome: ShareDraftOutcome,
    write: Option<(DraftMutation, DraftFields)>,
}

impl PreparedFixedRequestDraft {
    pub fn receipt(&self) -> Option<DraftMutation> {
        self.write.as_ref().map(|(receipt, _)| *receipt)
    }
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
            if self.managed {
                require(
                    !network.state.hide_amounts
                        && self.payer == Some(selected_payer(wallet, session, account)?),
                )?;
                self.expected_request(proposal)?;
            }
            if let PayerRule::RestrictedPayer(payer) = request.request().body().payer_rule {
                require(self.payer == Some(payer.contact_exchange_bytes()))?;
            }
        }
        Ok(())
    }

    fn check_time(&self, proposal: &VerifiedShareProposal) -> Result<()> {
        let time = self.current_time()?;
        proposal.ensure_current(time).map_err(refused)
    }

    fn current_time(&self) -> Result<u64> {
        let time = now()?;
        require(time >= self.clock_floor.get())?;
        self.clock_floor.set(time);
        Ok(time)
    }

    fn expected_request(&self, proposal: &VerifiedShareProposal) -> Result<FixedRequestDraftInput> {
        self.inspected_request
            .get()
            .filter(|expected| {
                expected.envelope_digest == FixedRequestDraftInput::content_digest(proposal.bytes())
            })
            .ok_or(WalletError::Request)
    }

    /// Verify a complete v3 request against independently selected receiving
    /// expectations and the protected payer. The returned data belongs to this
    /// opening and must go through guarded publication or save.
    pub fn inspect_fixed_request_envelope(
        &self,
        bytes: &[u8],
        intended_recipient: ContactPublicKey,
        delivery: &DeliveryContext,
        destination: Id,
    ) -> Result<VerifiedShareProposal> {
        self.inspected_request.set(None);
        require(delivery.purpose() == Purpose::Delivery && delivery.role() == 1)?;
        let payer = self.payer.ok_or(WalletError::RecoveryGuarded)?;
        let verified_at = self.current_time()?;
        let proposal = verify_complete(
            bytes,
            &ShareExpectations {
                recipient: intended_recipient,
                delivery,
                destination,
                payer: ContactPublicKey::parse(payer).map_err(refused)?,
            },
            verified_at,
        )
        .map_err(|_| WalletError::Request)?;
        let body = proposal
            .fixed_request()
            .ok_or(WalletError::Request)?
            .request()
            .body();
        self.inspected_request.set(Some(FixedRequestDraftInput {
            issuer: intended_recipient.contact_exchange_bytes(),
            request_id: body.request_id,
            content_id: body.content_id().map_err(refused)?,
            destination,
            delivery_generation: delivery.generation(),
            payer,
            envelope_digest: FixedRequestDraftInput::content_digest(bytes),
            verified_at,
            expires_at: body.expires_at,
        }));
        Ok(proposal)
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
        let repeat_origin = self
            .state
            .drafts
            .iter()
            .find(|draft| draft.id == terms.id && draft.repeat_payment)
            .map(|draft| {
                require(draft.account == account.identity && terms.parent == Some(draft.revision))?;
                let old = draft
                    .repeat_origin
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?;
                let expected = draft.receiving_input.ok_or(WalletError::RecoveryGuarded)?;
                old.for_edit(proposal, expected, now()?)
            })
            .transpose()?;
        let next = Draft {
            id: terms.id,
            revision: terms.revision,
            parent: terms.parent,
            account: account.identity.clone(),
            fields,
            batch: None,
            repeat_payment: repeat_origin.is_some(),
            repeat_origin,
            receiving_input: Some(input),
            fixed_request_input: None,
            composition: None,
        };
        let receipt = if next.repeat_payment {
            Self::repeat_draft_mutation(account, &next)?
        } else {
            DraftMutation {
                operation: next.revision,
                source: account.digest()?,
                intent: Self::draft_edit_intent(
                    account,
                    next.id,
                    next.parent,
                    next.revision,
                    &next.fields,
                    Some(VerifiedDraftInput::Receiving(input)),
                )?,
            }
        };
        Ok(PreparedReceivingDraftEdit { next, receipt })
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
        let PreparedReceivingDraftEdit { next, receipt } = prepared;
        require(
            !self.state.hide_amounts
                && receipt.source == account.digest()?
                && next.fields.rows[0].input == proposal.bytes(),
        )?;
        let permit_write = || {
            permit_write()?;
            intake
                .check_time(proposal)
                .map_err(|_| WalletError::ContactExpired)
        };
        if next.repeat_payment {
            self.draft_scope(&intake.token, account)?;
            if self.replay(receipt.operation, receipt.intent)? {
                return Ok(());
            }
            let old = self
                .state
                .drafts
                .iter()
                .find(|draft| draft.id == next.id && Some(draft.revision) == next.parent)
                .ok_or(WalletError::RecoveryGuarded)?;
            let handoff = send_handoff::ReceivingSendRoute::for_draft(account, old)?
                .ok_or(WalletError::RecoveryGuarded)?;
            handoff.require_absent()?;
            return self.install_draft_guarded(
                receipt.operation,
                receipt.intent,
                next,
                permit_write,
                Some(handoff),
            );
        }
        let verified_input = next.verified_input();
        self.edit_draft_inner(
            &intake.token,
            account,
            next.id,
            next.parent,
            receipt.operation,
            next.fields,
            verified_input,
            false,
            permit_write,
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
            managed: false,
            inspected_request: Cell::new(None),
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

    /// Bind the already selected operational owner's protected payer. The
    /// managed actor retains its exclusive financial-store lease.
    pub fn begin_managed_share_intake(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
    ) -> Result<ShareIntake> {
        let mut intake = self.begin_share_intake(wallet, session, account)?;
        require(!self.state.hide_amounts)?;
        intake.payer = Some(selected_payer(wallet, session, account)?);
        intake.managed = true;
        Ok(intake)
    }

    /// Compare every v3 financial input against the same active protected
    /// original payer. The actor separately validates its own request index.
    pub fn check_fixed_request_payer(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        inputs: &[SignedInput<'_>],
    ) -> Result<()> {
        if let [SignedInput::FixedRequestEnvelope(input)] = inputs {
            self.receiving_binding(wallet, session, account)?;
            require(input.payer() == selected_payer(wallet, session, account)?)?;
        }
        Ok(())
    }

    pub(super) fn share_draft_id(account: &AccountRoute) -> Result<Id> {
        Ok(hash(
            &[b"CEC-S10-DRAFT-v1\0".as_slice(), &account.digest()?].concat(),
        ))
    }

    /// Record exact creation intent before any write to the working draft.
    /// Changing to a different request uses the explicit guarded discard.
    pub fn prepare_fixed_request_draft(
        &self,
        intake: &ShareIntake,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        choice: ShareDraftChoice,
        private_note: String,
    ) -> Result<PreparedFixedRequestDraft> {
        self.draft_scope(&intake.token, account)?;
        require(
            !self.state.hide_amounts
                && self.share_generation == intake.generation
                && account.digest()? == intake.account
                && private_note.len() <= 4096,
        )?;
        let ShareDraftChoice::Create { revision } = choice else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(revision != [0; 32])?;
        let expected = intake.expected_request(proposal)?;
        let fields = fixed_request_fields(proposal, private_note)?;
        if let Some(old) = self
            .state
            .drafts
            .iter()
            .find(|d| d.account.same_source(&account.identity))
        {
            require(old.account == account.identity)?;
            let duplicate = old.fixed_request_input.is_some_and(|input| {
                input.envelope_digest == expected.envelope_digest && input.payer == expected.payer
            }) && old.fields.rows == fields.rows
                && old.fields.memo == fields.memo
                && old.fields.request_id == fields.request_id;
            let (id, revision) = (old.id, old.revision);
            return Ok(PreparedFixedRequestDraft {
                expected,
                outcome: if duplicate {
                    ShareDraftOutcome::Duplicate { id, revision }
                } else {
                    ShareDraftOutcome::Existing { id, revision }
                },
                write: None,
            });
        }
        let id = Self::share_draft_id(account)?;
        let receipt = DraftMutation {
            operation: revision,
            source: account.digest()?,
            intent: Self::draft_edit_intent(
                account,
                id,
                None,
                revision,
                &fields,
                Some(VerifiedDraftInput::FixedRequest(expected)),
            )?,
        };
        Ok(PreparedFixedRequestDraft {
            expected,
            outcome: ShareDraftOutcome::Saved { id, revision },
            write: Some((receipt, fields)),
        })
    }

    /// Retain the original v3 envelope and independently verified expectations
    /// inside the ordinary encrypted NetworkStore.
    #[allow(clippy::too_many_arguments)]
    pub fn save_fixed_request_draft(
        &mut self,
        intake: &ShareIntake,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        proposal: &VerifiedShareProposal,
        prepared: PreparedFixedRequestDraft,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> Result<ShareDraftOutcome> {
        intake.check(self, wallet, session, account, proposal)?;
        require(
            !self.state.hide_amounts && intake.expected_request(proposal)? == prepared.expected,
        )?;
        let Some((receipt, fields)) = prepared.write else {
            return self.publish(&intake.token, || prepared.outcome);
        };
        let ShareDraftOutcome::Saved { id, revision } = prepared.outcome else {
            return Err(WalletError::RecoveryGuarded);
        };
        require(receipt.source == account.digest()? && receipt.operation == revision)?;
        let replayed = self.edit_draft_inner(
            &intake.token,
            account,
            id,
            None,
            revision,
            fields,
            Some(VerifiedDraftInput::FixedRequest(prepared.expected)),
            false,
            || {
                permit_write()?;
                intake
                    .check_time(proposal)
                    .map_err(|_| WalletError::ContactExpired)
            },
        )?;
        if replayed {
            Ok(ShareDraftOutcome::Duplicate { id, revision })
        } else {
            Ok(prepared.outcome)
        }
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
        let fields = fixed_request_fields(proposal, String::new())?;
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
                let id = Self::share_draft_id(account)?;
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

fn selected_payer(wallet: &NativeWallet, session: &Session, account: &AccountRoute) -> Result<Id> {
    wallet
        .selected(session)?
        .fixed_request_payer(account.context(), account.identity.owner)
}

fn fixed_request_fields(
    proposal: &VerifiedShareProposal,
    private_note: String,
) -> Result<DraftFields> {
    let request = proposal.fixed_request().ok_or(WalletError::Request)?;
    let body = request.request().body();
    Ok(DraftFields {
        rows: vec![DraftRow {
            input: proposal.bytes().to_vec(),
            payment: request.payment_proposal(),
        }],
        memo: String::from_utf8(body.memo.clone()).map_err(refused)?,
        private_note,
        request_id: Some(hex::encode(body.request_id)),
        // Fee selection belongs to a later ordinary Send review.
        fee: 0,
    })
}
