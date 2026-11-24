//! Explicit Activity-to-draft shortcut. Ordinary Send owns financial review.
use super::*;
use crate::{
    native_share::{VerifiedShareProposal, encode_complete_receiving, verify_complete_receiving},
    pndr_api::{QuoteLeg, RepeatReceiving},
    pndr_send_contact::{CheckedReceivingPolicy, selected_context},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cec_crypto::pndr_contacts::ContactPublicKey;
use cec_crypto::pndr_nd1::{Context as DeliveryContext, Purpose};
use std::time::{SystemTime, UNIX_EPOCH};

type RepeatResult<T> = std::result::Result<T, NativeRepeatError>;
type HeadLeases = (
    Option<cec_abci::joint_head::StoppedSelectionLease>,
    std::fs::File,
);

#[derive(Debug, thiserror::Error)]
pub enum NativeRepeatError {
    #[error("This Activity item cannot be repeated")]
    NotEligible,
    #[error("The selected Activity has incomplete original history")]
    ActivityIncomplete,
    #[error("Needs current recipient information")]
    ReceiverUpdateRequired,
    #[error("The selected asset is unavailable for Send")]
    AssetUnavailable,
    #[error("The account already has a working draft")]
    DraftOccupied,
    #[error("Repeat payment is unavailable while Hide Amounts is enabled")]
    Hidden,
    #[error(transparent)]
    Guarded(#[from] WalletError),
}

/// Exact local identity for a lost acknowledgement or independent cold reopen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeRepeatDraftId {
    pub id: Id,
    pub revision: Id,
}

/// Native-owned, unapproved draft candidate. No renderer or financial command
/// can construct a candidate or replace its history, policy, or draft identity.
pub struct NativeRepeatDraft {
    draft: Draft,
    receipt: DraftMutation,
    token: ViewToken,
    window: NativeActivityWindow,
    key: NativeActivityKey,
    valid_until: u64,
}

impl NativeRepeatDraft {
    pub fn identity(&self) -> NativeRepeatDraftId {
        NativeRepeatDraftId {
            id: self.draft.id,
            revision: self.draft.revision,
        }
    }

    pub fn receipt(&self) -> DraftMutation {
        self.receipt
    }
}

/// Authenticated source association kept separately from editable proposal
/// terms. The account and network are bound by the enclosing protected draft.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::native_network) struct RepeatOrigin {
    key: Id,
    selection: Id,
    historical: QuoteLeg,
    verified_at: u64,
}

impl RepeatOrigin {
    pub(in crate::native_network) fn new(
        key: Id,
        selection: Id,
        historical: QuoteLeg,
        verified_at: u64,
    ) -> Self {
        Self {
            key,
            selection,
            historical,
            verified_at,
        }
    }

    pub(in crate::native_network) fn key(&self) -> NativeActivityKey {
        NativeActivityKey(self.key)
    }

    pub(in crate::native_network) fn structurally_valid(&self, draft: &Draft) -> bool {
        self.key != [0; 32]
            && self.selection != [0; 32]
            && self.verified_at != 0
            && self.historical.payment.valid()
            && self.historical.bundle_generation != 0
            && decode_id(&self.historical.bundle_id_hex).is_some()
            && decode_id(&self.historical.policy_commitment_hex).is_some()
            && draft.repeat_payment
            && draft.receiving_input.is_some()
            && matches!(draft.fields.rows.as_slice(), [row]
                if row.payment.root_hex == self.historical.payment.root_hex
                    && (draft.parent.is_some() || row.payment == self.historical.payment))
            && (draft.parent.is_some()
                || (draft.fields.memo.is_empty() && draft.fields.private_note.is_empty()))
    }

    pub(in crate::native_network) fn for_edit(
        &self,
        proposal: &VerifiedShareProposal,
        current: ReceivingDraftInput,
        verified_at: u64,
    ) -> Result<Self> {
        require(
            verified_at >= self.verified_at
                && proposal.receiving().destination() == current.destination,
        )?;
        proposal.ensure_current(verified_at).map_err(refused)?;
        match_historical_receiving(proposal, &self.historical, verified_at)?;
        Ok(Self {
            verified_at,
            ..self.clone()
        })
    }

    pub(in crate::native_network) fn same_history(&self, other: &Self) -> bool {
        self.key == other.key
            && self.selection == other.selection
            && self.historical == other.historical
    }

    pub(in crate::native_network) fn authenticate(
        &self,
        draft: &Draft,
        account: &AccountRoute,
    ) -> Result<()> {
        let expected = draft.receiving_input.ok_or(WalletError::RecoveryGuarded)?;
        let [row] = draft.fields.rows.as_slice() else {
            return Err(WalletError::RecoveryGuarded);
        };
        let input = input::ReceivingEnvelopeInput::new(
            &row.input,
            &row.payment.root_hex,
            account.context(),
            expected.destination,
            expected.delivery_generation,
        )?;
        let proposal =
            SignedInput::ReceivingEnvelope(input).verify_receiving_envelope(self.verified_at)?;
        match_historical_receiving(&proposal, &self.historical, self.verified_at)
    }
}

struct RepeatCapture {
    token: ViewToken,
    context: AccountContext,
    keyring: PathBuf,
    selection: Id,
    retained: bool,
    leg: QuoteLeg,
}

fn match_historical_receiving(
    proposal: &VerifiedShareProposal,
    historical: &QuoteLeg,
    verified_at: u64,
) -> Result<()> {
    let receiving = proposal.receiving();
    let root = decode_id(&historical.payment.root_hex).ok_or(WalletError::Request)?;
    let index = historical
        .bundle_generation
        .checked_sub(1)
        .and_then(|value| usize::try_from(value).ok())
        .ok_or(WalletError::Request)?;
    let old = receiving.records().get(index).ok_or(WalletError::Request)?;
    let delivery = selected_context(receiving.context(), old)?;
    let policy =
        CheckedReceivingPolicy::verify_inner(old, root, &delivery, verified_at, false, false)?;
    require(
        historical.bundle_id_hex == hex::encode(policy.bundle_id())
            && historical.policy_commitment_hex == hex::encode(policy.policy_commitment())
            && historical.bundle_generation == policy.generation()
            && receiving.destination() == policy.destination(),
    )
}

fn clock() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(refused)
}

impl NativeNetwork {
    #[allow(clippy::too_many_arguments)]
    fn capture_repeat(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
    ) -> RepeatResult<RepeatCapture> {
        self.require_writable()?;
        self.with_activity_window(wallet, session, account, client, personal, window, |data| {
            Ok((|| {
                if data.hide_amounts {
                    return Err(NativeRepeatError::Hidden);
                }
                if data.coverage.exact_originals_partial || data.coverage.traversal_limit_reached {
                    return Err(NativeRepeatError::ActivityIncomplete);
                }
                // Only top-level ordinary payments are candidates. In
                // particular, browsing a split child never grants Repeat.
                let leg = data
                    .rows
                    .iter()
                    .find(|row| row.row.key == *key)
                    .and_then(|row| row.repeat_source.clone())
                    .ok_or(NativeRepeatError::NotEligible)?;
                if self
                    .state
                    .drafts
                    .iter()
                    .any(|draft| draft.account.same_source(&account.identity))
                {
                    return Err(NativeRepeatError::DraftOccupied);
                }
                Ok(RepeatCapture {
                    token: data.token.clone(),
                    context: data.source.context,
                    keyring: data.owner.keyring.clone(),
                    selection: data.owner.selection,
                    retained: data.owner.retained,
                    leg,
                })
            })())
        })?
    }

    /// Resolve an opaque Activity choice and acquire current trusted receiving
    /// policy. This is a read. The isolated retained route uses its stopped
    /// owner, while a running native host uses its authenticated live reader.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_repeat_payment(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
        owner: Option<&NativeRetainedActivityOwner<'_>>,
    ) -> RepeatResult<NativeRepeatDraft> {
        let capture =
            self.capture_repeat(wallet, session, account, client, personal, window, key)?;
        let recipient = match (capture.retained, owner) {
            (true, Some(owner)) => {
                owner.check_scope(wallet, session)?;
                owner.with_read(|reader| reader.repeat_recipient(&capture.leg.payment))?
            }
            (false, None) => match client.repeat_recipient(&capture.leg.payment) {
                Ok(recipient) => recipient,
                Err(
                    crate::runtime_client::ClientError::ContactExpired
                    | crate::runtime_client::ClientError::ContactUnavailable
                    | crate::runtime_client::ClientError::ContactConflicted,
                ) => {
                    return Err(NativeRepeatError::ReceiverUpdateRequired);
                }
                Err(_) => return Err(WalletError::RecoveryGuarded.into()),
            },
            _ => return Err(WalletError::RecoveryGuarded.into()),
        };
        require(
            recipient.private_selection == capture.selection
                && recipient.leg == capture.leg.payment,
        )?;
        let (package, expectation, owner_checked_at, valid_until) = match recipient.receiving {
            RepeatReceiving::Current {
                receiving_package_b64,
                destination,
                delivery_generation,
                checked_at,
                valid_until,
            } => (
                receiving_package_b64,
                ReceivingDraftInput {
                    destination,
                    delivery_generation,
                },
                checked_at,
                valid_until,
            ),
            RepeatReceiving::NeedsCurrentRecipient => {
                return Err(NativeRepeatError::ReceiverUpdateRequired);
            }
            RepeatReceiving::AssetUnavailable => return Err(NativeRepeatError::AssetUnavailable),
        };
        let package = STANDARD
            .decode(package)
            .map_err(|_| NativeRepeatError::ReceiverUpdateRequired)?;
        let root =
            decode_id(&capture.leg.payment.root_hex).ok_or(NativeRepeatError::NotEligible)?;
        let root = ContactPublicKey::parse(root).map_err(|_| NativeRepeatError::NotEligible)?;
        let context = capture.context;
        let delivery = DeliveryContext::new(
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            Purpose::Delivery,
            1,
            expectation.delivery_generation,
        )
        .map_err(|_| WalletError::Network)?;
        let checked_at = clock()?;
        if checked_at < owner_checked_at {
            return Err(NativeRepeatError::ReceiverUpdateRequired);
        }
        let bytes = encode_complete_receiving(&package)
            .map_err(|_| NativeRepeatError::ReceiverUpdateRequired)?;
        let proposal =
            verify_complete_receiving(&bytes, root, &delivery, expectation.destination, checked_at)
                .map_err(|_| NativeRepeatError::ReceiverUpdateRequired)?;
        match_historical_receiving(&proposal, &capture.leg, checked_at)
            .map_err(|_| NativeRepeatError::ReceiverUpdateRequired)?;
        require(proposal.receiving().valid_until() == valid_until)?;

        // Receive no private host-supplied terms. The only stored input is the
        // current signed policy for the exact historical receiver and leg.
        let after = self.capture_repeat(wallet, session, account, client, personal, window, key)?;
        require(after.selection == capture.selection && after.leg == capture.leg)?;
        let draft = Draft {
            id: random()?,
            revision: random()?,
            parent: None,
            account: account.identity.clone(),
            fields: DraftFields {
                rows: vec![DraftRow {
                    input: bytes,
                    payment: capture.leg.payment.clone(),
                }],
                memo: String::new(),
                private_note: String::new(),
                request_id: None,
                fee: 0,
            },
            batch: None,
            repeat_payment: true,
            repeat_origin: Some(RepeatOrigin::new(
                key.0,
                capture.selection,
                capture.leg,
                checked_at,
            )),
            receiving_input: Some(expectation),
            fixed_request_input: None,
            composition: None,
        };
        let receipt = Self::repeat_draft_mutation(account, &draft)?;
        Ok(NativeRepeatDraft {
            draft,
            receipt,
            token: capture.token,
            window: NativeActivityWindow(window.0),
            key: *key,
            valid_until,
        })
    }

    pub(in crate::native_network) fn repeat_draft_mutation(
        account: &AccountRoute,
        draft: &Draft,
    ) -> Result<DraftMutation> {
        Ok(DraftMutation {
            operation: draft.revision,
            source: account.digest()?,
            intent: hash(&encode(&("verified-repeat-draft-v1", draft))?),
        })
    }

    /// Install only the exact candidate into the empty regular Send slot.
    /// After a lost reply, query the same identity. An uncertain local write
    /// uses open_saved with the candidate revision before querying it again.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_repeat_payment(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        candidate: &NativeRepeatDraft,
    ) -> RepeatResult<NativeRepeatDraftId> {
        self.commit_repeat_payment_guarded(
            wallet,
            session,
            account,
            client,
            personal,
            candidate,
            || Ok(()),
        )
    }

    /// The host's short, non-reentrant final admission runs with the native
    /// session and publication head held immediately before the protected CAS.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_repeat_payment_guarded(
        &mut self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        candidate: &NativeRepeatDraft,
        permit_write: impl FnOnce() -> Result<()>,
    ) -> RepeatResult<NativeRepeatDraftId> {
        require(account.digest()? == candidate.receipt.source)?;
        let identity = candidate.identity();
        if self
            .repeat_payment_result(wallet, session, account, &identity)?
            .is_some()
        {
            return Ok(identity);
        }
        self.token_matches(&candidate.token)?;
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let capture = self.capture_repeat(
            wallet,
            session,
            account,
            client,
            personal,
            &candidate.window,
            &candidate.key,
        )?;
        let origin = candidate
            .draft
            .repeat_origin
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        require(capture.selection == origin.selection && capture.leg == origin.historical)?;
        let head = &capture.keyring;
        let selection = capture.selection;
        // The live read command is also the live owner's support for the
        // short head fence. No owner RPC or provider operation occurs under it.
        let lease_head = || -> Result<HeadLeases> {
            let stopped = if capture.retained {
                Some(cec_abci::joint_head::lease_stopped_writer(head).map_err(refused)?)
            } else {
                require(!wallet.runtime_is_finished())?;
                None
            };
            let published = cec_abci::joint_head::lease_retained_publication(head, selection)
                .map_err(refused)?;
            Ok((stopped, published))
        };
        let check_policy_time = || {
            let now = clock()?;
            if now < origin.verified_at || now >= candidate.valid_until {
                return Err(WalletError::ContactExpired);
            }
            Ok(())
        };
        require(
            !self
                .state
                .drafts
                .iter()
                .any(|draft| draft.id == identity.id),
        )?;
        require(
            !self
                .state
                .app_drafts
                .iter()
                .any(|receipt| receipt.id == identity.id),
        )?;
        let mut state = self.state.clone();
        state.drafts.push(candidate.draft.clone());
        self.commit_guarded(identity.revision, candidate.receipt.intent, state, || {
            let lease = lease_head()?;
            check_policy_time()?;
            permit_write()?;
            Ok(lease)
        })
        .map_err(|error| match error {
            WalletError::ContactExpired => NativeRepeatError::ReceiverUpdateRequired,
            other => NativeRepeatError::Guarded(other),
        })?;
        Ok(identity)
    }

    /// Reconcile one exact Repeat draft identity, including after cold reopen.
    /// Querying a missing, replaced, or edited revision creates no new draft.
    pub fn repeat_payment_result(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        identity: &NativeRepeatDraftId,
    ) -> RepeatResult<Option<NativeRepeatDraftId>> {
        wallet.check_account_capability_scope()?;
        self.require_writable()?;
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        let (token, _, _, _) = self.ordinary_balance_binding(wallet, session, account)?;
        self.publish_selected(&token, || {
            if self.state.hide_amounts {
                return Err(NativeRepeatError::Hidden);
            }
            Ok(self
                .state
                .drafts
                .iter()
                .any(|draft| {
                    draft.repeat_payment
                        && draft.parent.is_none()
                        && draft.account == account.identity
                        && draft.id == identity.id
                        && draft.revision == identity.revision
                })
                .then_some(*identity))
        })?
    }
}
