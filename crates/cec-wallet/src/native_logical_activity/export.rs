//! Exact native review and one-use private publication for Activity.
use super::{
    export_file::{ExportDestination, ExportReadback},
    history_export::prepare_history,
    receipt_proof::prepare_proof,
    *,
};
use crate::{
    VerifiableReceiptReason, interactive_authority::LocalAction,
    pndr_disclosure::DisclosureSelector,
};
use serde_json::{Value, json};
use std::time::Instant;
use zeroize::Zeroizing;

const HISTORY_WARNINGS: &[&str] = &[
    "This local file exposes selected account activity. Choose a private location and check whether the folder is shared or synced.",
    "Import identifiers and atomic amounts as text in spreadsheets to preserve every digit.",
];
const PLAIN_WARNINGS: &[&str] = &[
    "This local summary is not independently cryptographically verifiable.",
    "Save privately and share only with the intended audience. Copies can persist.",
];
const DISCLOSURE_WARNINGS: &[&str] = &[
    "This file reveals the complete selected opening, including the owner field and rho.",
    "Save privately and share only with the intended audience. Copies can persist.",
    "Independent CEC-VIEW replay with trusted initial state and a signed successor is required to verify the selected output.",
];

/// Native-only approval handle. Dropping it discards its pending output.
pub struct NativeActivityExportAction {
    approval: ActionPreview,
    attempt_id: Id,
    pending: Weak<Mutex<Option<PreparedExport>>>,
}

impl NativeActivityExportAction {
    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }

    /// Keep the exact original for private reconciliation if the host loses
    /// the save acknowledgement. This retains no export bytes or grant.
    pub fn original(&self) -> Result<NativeActivityExportOriginal> {
        let pending = self.pending.upgrade().ok_or(WalletError::RecoveryGuarded)?;
        let pending = pending.lock().map_err(refused)?;
        let prepared = pending
            .as_ref()
            .filter(|p| p.attempt_id == self.attempt_id)
            .ok_or(WalletError::RecoveryGuarded)?;
        Ok(NativeActivityExportOriginal {
            attempt_id: prepared.attempt_id,
            binding: prepared.binding,
            source: prepared.source,
            destination: prepared.destination.readback(),
            sha256: prepared.sha256,
            byte_len: prepared.bytes.len(),
        })
    }
}

impl Drop for NativeActivityExportAction {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.upgrade() {
            if let Ok(mut pending) = pending.lock() {
                if pending
                    .as_ref()
                    .is_some_and(|p| p.attempt_id == self.attempt_id)
                {
                    *pending = None;
                }
            }
        }
    }
}

/// Exact review data for the trusted host. Keep copies private and conceal on Lock.
pub struct NativeActivityExportPreview<'a> {
    pub attempt_id: Id,
    pub details: &'a Value,
    pub destination: &'a Path,
    pub sha256: Id,
    pub byte_len: usize,
    pub warnings: &'static [&'static str],
}

/// A completely written and synced new file. The digest describes the saved bytes.
pub struct NativeActivityExportSaved {
    pub attempt_id: Id,
    pub sha256: Id,
    pub byte_len: usize,
}

/// Non-serializable continuation for an already reviewed exact file attempt.
pub struct NativeActivityExportOriginal {
    attempt_id: Id,
    binding: Id,
    source: ActivitySource,
    destination: ExportReadback,
    sha256: Id,
    byte_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeActivityExportReadback {
    ExactFile,
    MissingAtOriginalPath,
    Unconfirmed,
}

pub(super) struct PreparedExport {
    attempt_id: Id,
    binding: Id,
    source: ActivitySource,
    destination: ExportDestination,
    bytes: Zeroizing<Vec<u8>>,
    sha256: Id,
}

pub(super) struct ReceiptLeg {
    pub(super) selector: DisclosureSelector,
    pub(super) transaction: Id,
    pub(super) asset: Id,
    pub(super) amount: u64,
    pub(super) included_height: u64,
    pub(super) context: AccountContext,
    pub(super) cut: FeeCut,
    summary: Value,
}

fn receipt_leg(data: &ActivityData, key: NativeActivityKey, index: u16) -> Result<ReceiptLeg> {
    let detail = data
        .rows
        .iter()
        .find_map(|row| row.find(key))
        .ok_or(WalletError::UnknownOperation)?;
    let row = &detail.row;
    let transaction = row
        .transaction_id
        .as_deref()
        .and_then(decode_id)
        .ok_or(WalletError::NotSynchronized)?;
    let (selector, selection, asset, amount, included_height, recipient_root, protection) =
        match &detail.body {
            NativeActivityBody::Outgoing(outgoing)
                if row.kind == NativeLogicalActivityKind::Payment =>
            {
                let leg = outgoing
                    .recipients
                    .get(usize::from(index))
                    .ok_or(WalletError::Request)?;
                let confirmed = outgoing
                    .confirmation
                    .as_ref()
                    .ok_or(WalletError::NotSynchronized)?;
                require(confirmed.observation == data.owner.cut)?;
                let workflow_id = row
                    .original_id
                    .as_ref()
                    .and_then(|id| hex::decode(id).ok())
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(WalletError::Artifact)?;
                (
                    DisclosureSelector::Outgoing {
                        workflow_id,
                        output_index: index,
                        include_change: false,
                    },
                    "approved_recipient_leg",
                    decode_id(&leg.asset).ok_or(WalletError::Artifact)?,
                    leg.amount.exact(),
                    confirmed.inclusion.height,
                    Some(leg.recipient_root.as_str()),
                    Some(outgoing.initial_protection),
                )
            }
            NativeActivityBody::Incoming(incoming) => {
                let output = incoming
                    .outputs
                    .iter()
                    .find(|output| output.output_index == index)
                    .ok_or(WalletError::Request)?;
                require(incoming.observation_height == data.owner.cut.height)?;
                (
                    DisclosureSelector::Incoming {
                        transaction_id: transaction,
                        output_index: index,
                        include_change: false,
                    },
                    "incoming_output",
                    output.asset,
                    output.amount.exact(),
                    output.received_height,
                    None,
                    None,
                )
            }
            _ => return Err(WalletError::UnknownOperation),
        };
    let amount =
        u64::try_from(amount.ok_or(WalletError::RecoveryGuarded)?.atomic().0).map_err(refused)?;
    require(included_height > 0 && included_height <= data.owner.cut.height)?;
    let context = data.source.context;
    let cut = &data.owner.cut;
    let summary = json!({
        "schema": "cec-activity-plain-receipt-v1",
        "claim": "local_summary_not_independently_verifiable",
        "context": {
            "network": hex::encode(context.network),
            "configuration": hex::encode(context.configuration),
            "profile": hex::encode(context.profile),
            "genesis": hex::encode(context.genesis),
        },
        "transaction_id": hex::encode(transaction),
        "original_id": row.original_id,
        "selection": selection,
        "selected_index": index,
        "asset_id": hex::encode(asset),
        "atomic_amount": amount.to_string(),
        "approved_recipient_root": recipient_root,
        "included_height": included_height.to_string(),
        "signed_settlement_time": row.dates.authenticated_settlement_time.map(|t| json!({
            "seconds": t.seconds.to_string(),
            "nanos": t.nanos,
        })),
        "observation_cut": {
            "height": cut.height.to_string(),
            "state_hash": cut.state_hash_hex,
            "block_hash": cut.block_hash_hex,
        },
        "initial_protection": protection,
    });
    Ok(ReceiptLeg {
        selector,
        transaction,
        asset,
        amount,
        included_height,
        context,
        cut: cut.clone(),
        summary,
    })
}

fn check_audience(audience: &str) -> Result<()> {
    if audience.len() > 256 || audience.trim().is_empty() || audience.chars().any(char::is_control)
    {
        return Err(WalletError::Request);
    }
    Ok(())
}

impl NativeNetwork {
    /// Preview exact CSV or JSON from the already authenticated Activity window.
    /// The review callback runs inside the native publication guard.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_history_export<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        scope: &NativeHistoryExportScope,
        format: NativeHistoryExportFormat,
        path: &Path,
        review: impl FnOnce(NativeActivityExportPreview<'_>) -> T,
    ) -> Result<(NativeActivityExportAction, T)> {
        let (details, bytes) = self.with_activity_window(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            |data| {
                require(!data.hide_amounts)?;
                prepare_history(data, scope, format)
            },
        )?;
        self.review_activity_export(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            path,
            details,
            Zeroizing::new(bytes),
            HISTORY_WARNINGS,
            review,
        )
    }

    /// Preview one approved outgoing leg or one authenticated incoming output.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_plain_receipt<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        key: &NativeActivityKey,
        index: u16,
        intended_audience: &str,
        path: &Path,
        review: impl FnOnce(NativeActivityExportPreview<'_>) -> T,
    ) -> Result<(NativeActivityExportAction, T)> {
        check_audience(intended_audience)?;
        let summary = self.with_activity_window(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            |data| {
                require(!data.hide_amounts)?;
                Ok(receipt_leg(data, *key, index)?.summary)
            },
        )?;
        let bytes = Zeroizing::new(encode(&summary)?);
        let mut details = summary;
        let fields: Vec<_> = details
            .as_object()
            .ok_or(WalletError::Artifact)?
            .keys()
            .cloned()
            .collect();
        details["fields"] = json!(fields);
        details["intended_audience"] = json!(intended_audience);
        self.review_activity_export(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            path,
            details,
            bytes,
            PLAIN_WARNINGS,
            review,
        )
    }

    /// Preview the CEC-VIEW carrier for one selected output in stopped
    /// authenticated history. External verification has its own trust inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_retained_cec_view_receipt<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        owner: &NativeRetainedActivityOwner<'_>,
        trust: Option<&cec_abci::observer::VerifiedReplay>,
        key: &NativeActivityKey,
        index: u16,
        intended_audience: &str,
        path: &Path,
        review: impl FnOnce(NativeActivityExportPreview<'_>) -> T,
    ) -> Result<(NativeActivityExportAction, T)> {
        check_audience(intended_audience)?;
        let leg = self.with_activity_window(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            |data| {
                require(!data.hide_amounts)?;
                receipt_leg(data, *key, index).map_err(|error| match error {
                    WalletError::UnknownOperation | WalletError::NotSynchronized => {
                        WalletError::VerifiableReceiptUnavailable(
                            VerifiableReceiptReason::SelectedOutputUnavailable,
                        )
                    }
                    error => error,
                })
            },
        )?;
        let trust = trust.ok_or(WalletError::VerifiableReceiptUnavailable(
            VerifiableReceiptReason::IndependentHistoryRequired,
        ))?;
        let proof = prepare_proof(owner, wallet, session, &leg, trust)?;
        let details = json!({
            "schema": "cec-activity-cec-view-review-v1",
            "claim": "selected_output_requires_independent_verification",
            "intended_audience": intended_audience,
            "disclosure": proof.preview,
            "context": leg.summary["context"],
            "included_height": leg.included_height.to_string(),
            "cut_height": proof.cut_height.to_string(),
            "cut_state_hash": hex::encode(proof.cut_state_hash),
            "successor_height": proof.anchor_height.to_string(),
            "successor_hash": hex::encode(proof.anchor_hash),
            "fields": [
                "format", "context.bootstrap", "context.genesis", "context.proof", "context.policy",
                "transaction_id", "output_index", "asset", "amount", "owner", "rho",
            ],
        });
        self.review_activity_export(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            path,
            details,
            proof.record,
            DISCLOSURE_WARNINGS,
            review,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn review_activity_export<T>(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        path: &Path,
        details: Value,
        bytes: Zeroizing<Vec<u8>>,
        warnings: &'static [&'static str],
        review: impl FnOnce(NativeActivityExportPreview<'_>) -> T,
    ) -> Result<(NativeActivityExportAction, T)> {
        require(wallet.runtime_is_finished())?;
        let destination = ExportDestination::capture(path)?;
        let attempt_id = random()?;
        let sha256 = hash(&bytes);
        let byte_len = bytes.len();
        let binding = hash(&encode(&(
            "cec-activity-local-export-v1",
            window.0,
            attempt_id,
            &details,
            warnings,
            destination.binding(),
            sha256,
            byte_len,
        ))?);
        let approval = wallet
            .authority
            .preview_local(session, LocalAction::ActivityExport, &binding)
            .map_err(refused)?;
        self.with_activity_window(wallet, session, account, client, personal, window, |data| {
            require(!data.hide_amounts)?;
            let mut pending = data.pending_export.lock().map_err(refused)?;
            let presented = review(NativeActivityExportPreview {
                attempt_id,
                details: &details,
                destination: destination.path(),
                sha256,
                byte_len,
                warnings,
            });
            *pending = Some(PreparedExport {
                attempt_id,
                binding,
                source: data.source,
                destination,
                bytes,
                sha256,
            });
            Ok((
                NativeActivityExportAction {
                    approval,
                    attempt_id,
                    pending: Arc::downgrade(&data.pending_export),
                },
                presented,
            ))
        })
    }

    /// Consume the exact grant and publish the staged bytes under fresh native
    /// authority. On uncertain persistence, reconcile the original path and
    /// digest from its preview before considering a new export.
    #[allow(clippy::too_many_arguments)]
    pub fn save_activity_export(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        action: NativeActivityExportAction,
        authorization: &WireAuthorization,
    ) -> Result<NativeActivityExportSaved> {
        self.save_activity_export_guarded(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            action,
            authorization,
            |link| {
                link();
                Ok(())
            },
        )
    }

    /// Stage anonymously first. The host guards the single final link syscall
    /// against workspace retirement while native owner/selection guards are
    /// held. Post-link durability and readback run outside that host guard.
    #[allow(clippy::too_many_arguments)]
    pub fn save_activity_export_guarded(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        client: &RuntimeClient,
        personal: Option<&PersonalRecords>,
        window: &NativeActivityWindow,
        action: NativeActivityExportAction,
        authorization: &WireAuthorization,
        guard_link: impl FnOnce(Box<dyn FnOnce() + '_>) -> Result<()>,
    ) -> Result<NativeActivityExportSaved> {
        let deadline = wallet
            .authority
            .approved_preview_deadline(session, &action.approval, authorization)
            .map_err(refused)?;
        let prepared = self.with_activity_window(
            wallet,
            session,
            account,
            client,
            personal,
            window,
            |data| {
                require(!data.hide_amounts)?;
                let mut pending = data.pending_export.lock().map_err(refused)?;
                require(
                    pending
                        .as_ref()
                        .is_some_and(|p| p.attempt_id == action.attempt_id),
                )?;
                pending.take().ok_or(WalletError::RecoveryGuarded)
            },
        )?;
        wallet
            .authority
            .consume_local(
                authorization,
                LocalAction::ActivityExport,
                &prepared.binding,
            )
            .map_err(refused)?;
        let staged = prepared.destination.stage(&prepared.bytes)?;
        self.with_activity_window(wallet, session, account, client, personal, window, |data| {
            require(!data.hide_amounts && deadline > Instant::now())?;
            // Hold the same lock used by the financial writer through the
            // filesystem link, with CURRENT, selection and privacy still held.
            let _head = cec_abci::joint_head::lease_stopped_retained_selection(
                &data.owner.keyring,
                data.owner.selection,
            )
            .map_err(refused)?;
            staged.publish(&prepared.destination, deadline, guard_link)?;
            Ok(NativeActivityExportSaved {
                attempt_id: prepared.attempt_id,
                sha256: prepared.sha256,
                byte_len: prepared.bytes.len(),
            })
        })
    }

    /// Require a fresh sensitive grant for a read of the original destination.
    /// This preview never makes a previously approved save reusable.
    pub fn preview_activity_export_readback(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        original: &NativeActivityExportOriginal,
    ) -> Result<ActionPreview> {
        self.check_activity_export_original(wallet, session, account, original)?;
        wallet
            .authority
            .preview_local(
                session,
                LocalAction::ActivityExportReadback,
                &original.binding,
            )
            .map_err(refused)
    }

    /// Read the exact original file without publishing any of its contents.
    pub fn readback_activity_export(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        original: &NativeActivityExportOriginal,
        authorization: &WireAuthorization,
    ) -> Result<(NativeActivityExportSaved, NativeActivityExportReadback)> {
        let _current = crate::protected_setup::current_read_lease(&wallet.directory)?;
        self.check_activity_export_original(wallet, session, account, original)?;
        wallet
            .authority
            .consume_local(
                authorization,
                LocalAction::ActivityExportReadback,
                &original.binding,
            )
            .map_err(refused)?;
        let outcome = original
            .destination
            .check(original.sha256, original.byte_len);
        self.check_activity_export_original(wallet, session, account, original)?;
        Ok((
            NativeActivityExportSaved {
                attempt_id: original.attempt_id,
                sha256: original.sha256,
                byte_len: original.byte_len,
            },
            outcome,
        ))
    }

    fn check_activity_export_original(
        &self,
        wallet: &NativeWallet,
        session: &Session,
        account: &AccountRoute,
        original: &NativeActivityExportOriginal,
    ) -> Result<()> {
        self.sample_current()?;
        wallet.check_account_capability_scope()?;
        let (account, wallet_id, context) =
            self.selected_account_binding(wallet, session, account)?;
        require(
            wallet.runtime_is_finished()
                && !self.hide_amounts()?
                && account == original.source.account
                && wallet_id == original.source.wallet
                && context == original.source.context,
        )
    }
}
