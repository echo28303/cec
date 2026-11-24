//! Explicit Activity-to-draft shortcut. Ordinary Send owns financial review.
use super::*;
use crate::{
    pndr_api::{PaymentLeg, RepeatReceiving},
    pndr_send_contact::CheckedReceivingPolicy,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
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
    identity: NativeRepeatDraftId,
    token: ViewToken,
    window: NativeActivityWindow,
    key: NativeActivityKey,
    source_account: Id,
    selection: Id,
    fields: DraftFields,
    checked_at: u64,
    valid_until: u64,
}

impl NativeRepeatDraft {
    pub fn identity(&self) -> NativeRepeatDraftId {
        self.identity
    }
}

struct RepeatCapture {
    token: ViewToken,
    account: Id,
    context: AccountContext,
    keyring: PathBuf,
    selection: Id,
    retained: bool,
    leg: PaymentLeg,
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
                    account: data.source.account,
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
                owner.with_read(|reader| reader.repeat_recipient(&capture.leg))?
            }
            (false, None) => match client.repeat_recipient(&capture.leg) {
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
        require(recipient.private_selection == capture.selection && recipient.leg == capture.leg)?;
        let (signed_bundle_b64, owner_checked_at, valid_until) = match recipient.receiving {
            RepeatReceiving::Current {
                signed_bundle_b64,
                checked_at,
                valid_until,
            } => (signed_bundle_b64, checked_at, valid_until),
            RepeatReceiving::NeedsCurrentRecipient => {
                return Err(NativeRepeatError::ReceiverUpdateRequired);
            }
            RepeatReceiving::AssetUnavailable => return Err(NativeRepeatError::AssetUnavailable),
        };
        let bytes = STANDARD
            .decode(signed_bundle_b64)
            .map_err(|_| NativeRepeatError::ReceiverUpdateRequired)?;
        let root = decode_id(&capture.leg.root_hex).ok_or(NativeRepeatError::NotEligible)?;
        let context = capture.context;
        let delivery = DeliveryContext::new(
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
            Purpose::Delivery,
            1,
            1,
        )
        .map_err(|_| WalletError::Network)?;
        let checked_at = clock()?;
        if checked_at < owner_checked_at {
            return Err(NativeRepeatError::ReceiverUpdateRequired);
        }
        let policy = CheckedReceivingPolicy::verify(&bytes, root, &delivery, checked_at)
            .map_err(|_| NativeRepeatError::ReceiverUpdateRequired)?;
        require(policy.valid_until() == valid_until)?;

        // Receive no private host-supplied terms. The only stored input is the
        // current signed policy for the exact historical receiver and leg.
        let after = self.capture_repeat(wallet, session, account, client, personal, window, key)?;
        require(after.selection == capture.selection && after.leg == capture.leg)?;
        Ok(NativeRepeatDraft {
            identity: NativeRepeatDraftId {
                id: random()?,
                revision: random()?,
            },
            token: capture.token,
            window: NativeActivityWindow(window.0),
            key: *key,
            source_account: capture.account,
            selection: capture.selection,
            fields: DraftFields {
                rows: vec![DraftRow {
                    input: bytes,
                    payment: capture.leg,
                }],
                memo: String::new(),
                private_note: String::new(),
                request_id: None,
                fee: 0,
            },
            checked_at,
            valid_until,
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
        require(account.digest()? == candidate.source_account)?;
        let identity = candidate.identity;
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
        require(
            capture.selection == candidate.selection
                && capture.leg == candidate.fields.rows[0].payment,
        )?;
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
            if now < candidate.checked_at || now >= candidate.valid_until {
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
        let intent = hash(&encode(&(
            "draft-repeat-payment-v1",
            candidate.source_account,
            candidate.key,
            selection,
            identity.id,
            identity.revision,
            &candidate.fields,
        ))?);
        let mut state = self.state.clone();
        state.drafts.push(Draft {
            id: identity.id,
            revision: identity.revision,
            parent: None,
            account: account.identity.clone(),
            fields: candidate.fields.clone(),
            batch: None,
            repeat_payment: true,
            receiving_input: None,
            fixed_request_input: None,
        });
        self.commit_guarded(identity.revision, intent, state, || {
            let lease = lease_head()?;
            check_policy_time()?;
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
