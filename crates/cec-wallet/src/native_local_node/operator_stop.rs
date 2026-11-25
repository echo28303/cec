//! Protected original Stop for the selected local S12 operator.

use cec_node::operator::Action;
pub use cec_node::operator::{CriticalStopCut, StopReceipt};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{fs, io, path::PathBuf, time::Instant};

use super::test_service::{refused, same_context};
use crate::{
    Id, Result, WalletError,
    interactive_authority::{
        ActionPreview, AuthorityError, LocalAction, Session, WireAuthorization,
    },
    native_network::{AccountRoute, NativeNetwork},
    native_session::NativeWallet,
    protected_records::{OVERHEAD, RecordPurpose, SelectedRecordKey},
    secret_store::{read_private, write_new_atomic},
    wallet_accounts::AccountContext,
};

const RECORD_MAX: usize = 4096;

/// Opaque lookup reference. Possession of it grants no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(transparent)]
pub struct StopOriginalId(Id);

impl StopOriginalId {
    pub fn from_id(id: Id) -> Self {
        Self(id)
    }

    pub fn id(self) -> Id {
        self.0
    }
}

pub struct StopReview {
    intent: StopIntent,
    approval: ActionPreview,
}

impl StopReview {
    pub fn original(&self) -> StopOriginalId {
        self.intent.original
    }

    pub fn cut(&self) -> &CriticalStopCut {
        &self.intent.cut
    }

    pub fn authorization_preview(&self) -> &ActionPreview {
        &self.approval
    }
}

#[derive(Debug, Serialize)]
pub struct StopOriginal {
    pub original: StopOriginalId,
    pub installation: Id,
    pub cut: CriticalStopCut,
    pub outcome: StopOutcome,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopOutcome {
    Unknown,
    RefusedBeforeStop,
    Stopped(StopReceipt),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StopIntent {
    original: StopOriginalId,
    account: Id,
    context: [Id; 4],
    selection: Id,
    installation: Id,
    owner: Id,
    cut: CriticalStopCut,
}

impl StopIntent {
    fn binding(&self) -> Result<Id> {
        let bytes = serde_json::to_vec(self).map_err(refused)?;
        let domain: &[u8] = if self.cut.writer.is_some() {
            b"CEC/S12/critical-local-stop/v2"
        } else {
            b"CEC/S12/critical-local-stop/v1"
        };
        Ok(cec_nam::digest(domain, &[&bytes]))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StopCompletion {
    intent: Id,
    receipt: Option<StopReceipt>,
}

fn context_ids(context: AccountContext) -> [Id; 4] {
    [
        context.network,
        context.configuration,
        context.profile,
        context.genesis,
    ]
}

fn path(key: &SelectedRecordKey, original: StopOriginalId, completion: bool) -> PathBuf {
    let suffix = if completion { "completion" } else { "intent" };
    key.root().join(format!(
        "s12-stop-{}.{}.bin",
        hex::encode(original.id()),
        suffix
    ))
}

fn write_record(
    key: &SelectedRecordKey,
    original: StopOriginalId,
    completion: bool,
    record: &impl Serialize,
) -> Result<()> {
    let path = path(key, original, completion);
    let bytes = serde_json::to_vec(record).map_err(refused)?;
    let sealed = key
        .seal(&path, RecordPurpose::OperatorAction, &bytes, RECORD_MAX)
        .map_err(refused)?;
    write_new_atomic(&path, &sealed)
}

fn read_record<T: serde::de::DeserializeOwned>(
    key: &SelectedRecordKey,
    original: StopOriginalId,
    completion: bool,
) -> Result<Option<T>> {
    let path = path(key, original, completion);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(WalletError::Io),
        Ok(_) => {}
    }
    let sealed = read_private(&path, RECORD_MAX + OVERHEAD)?;
    let bytes = key
        .open(&path, RecordPurpose::OperatorAction, &sealed, RECORD_MAX)
        .map_err(refused)?;
    serde_json::from_slice(&bytes).map(Some).map_err(refused)
}

fn closes_approved_stop(intent: &StopIntent, receipt: &StopReceipt) -> bool {
    receipt.financial_drained
        && receipt.native_exited
        && receipt.application_joined
        && receipt.endpoints_closed
        && receipt.locks_released
        && receipt.final_durable_sequence >= receipt.drain_durable_sequence
        && receipt.private_height >= intent.cut.private_height
        && receipt.private_journal_sequence >= intent.cut.journal_sequence
        && intent.cut.writer.as_ref().is_none_or(|writer| {
            writer.height == intent.cut.committed_height
                && writer.state == intent.cut.app_hash
                && receipt.drain_durable_sequence >= writer.durable_sequence
        })
}

fn matches_approved_cut(mut current: CriticalStopCut, approved: &CriticalStopCut) -> bool {
    if approved.writer.is_none() || current.control_epoch < approved.control_epoch {
        return false;
    }
    // Ordinary STATUS traffic advances this read barrier without changing
    // the committed block or any private signing record.
    current.control_epoch = approved.control_epoch;
    current == *approved
}

impl NativeWallet {
    /// Review a local service Stop at the current selected guard and writer cut. The
    /// action has no network fee and leaves the protocol duties in force.
    pub fn preview_local_operator_stop(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
    ) -> Result<StopReview> {
        self.check_account_capability_scope()?;
        let (selection, account, context) = network.local_node_selection(self, session, account)?;
        let (owner, installation, cut) = {
            let mut slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
            let selected = slot.as_mut().ok_or(WalletError::RecoveryGuarded)?;
            selected.check(true, selection, account, context)?;
            let owner = selected
                .owner
                .action_binding(Action::Stop)
                .map_err(refused)?;
            let cut = selected.owner.critical_stop_cut().map_err(refused)?;
            (owner, selected.owner.installation_digest(), cut)
        };
        let mut id = [0; 32];
        OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| WalletError::Entropy)?;
        let intent = StopIntent {
            original: StopOriginalId(id),
            account,
            selection,
            context: context_ids(context),
            installation,
            owner,
            cut,
        };
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let _network = network.lease_local_node_selection()?;
        let approval = self
            .authority
            .preview_local(session, LocalAction::LocalOperatorStop, &intent.binding()?)
            .map_err(refused)?;
        Ok(StopReview { intent, approval })
    }

    /// Authenticate the reviewed cut and retain its approved original before
    /// quiescing. A dropped response needs only a read of that original.
    pub fn apply_local_operator_stop(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: StopReview,
        grant: &WireAuthorization,
    ) -> Result<StopReceipt> {
        self.apply_local_operator_stop_guarded(session, network, account, review, grant, || true)
    }

    /// Admit the exact original against the current desktop opening. Once
    /// Stop starts draining, finish its safety barriers and retain the result.
    pub fn apply_local_operator_stop_guarded(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        review: StopReview,
        grant: &WireAuthorization,
        current: impl Fn() -> bool,
    ) -> Result<StopReceipt> {
        self.check_account_capability_scope()?;
        let key = account.operator_record_key();
        let (selection, account, context) = network.local_node_selection(self, session, account)?;
        let approval_end = self
            .authority
            .approved_preview_deadline(session, &review.approval, grant)
            .map_err(refused)?;
        let intent = review.intent;
        if intent.selection != selection
            || intent.account != account
            || intent.context != context_ids(context)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let binding = intent.binding()?;
        let vault = crate::protected_setup::current_read_lease(&self.directory)?;
        let mut admitted = None;
        self.authority
            .consume_local_if(grant, LocalAction::LocalOperatorStop, &binding, || {
                let network = network
                    .lease_local_node_selection()
                    .map_err(|_| AuthorityError::Refused)?;
                let mut slot = self
                    .local_node
                    .try_lock()
                    .map_err(|_| AuthorityError::Unavailable)?;
                let selected = slot.as_mut().ok_or(AuthorityError::Refused)?;
                selected
                    .check(true, selection, account, context)
                    .map_err(|_| AuthorityError::Refused)?;
                let owner = &mut selected.owner;
                if owner.installation_digest() != intent.installation
                    || owner.action_binding(Action::Stop) != Ok(intent.owner)
                    || !owner
                        .critical_stop_cut()
                        .is_ok_and(|current| matches_approved_cut(current, &intent.cut))
                    || !current()
                {
                    return Err(AuthorityError::Refused);
                }
                write_record(key, intent.original, false, &intent)
                    .map_err(|_| AuthorityError::Unavailable)?;
                admitted = Some((network, slot));
                Ok(())
            })
            .map_err(refused)?;
        let (network_lease, mut slot) = admitted.ok_or(WalletError::RecoveryGuarded)?;
        let owner = &mut slot.as_mut().ok_or(WalletError::RecoveryGuarded)?.owner;
        if self.authority.check_session(session).is_err()
            || self.local_node_cancelled()
            || !owner
                .critical_stop_cut()
                .is_ok_and(|current| matches_approved_cut(current, &intent.cut))
            || Instant::now() >= approval_end
            || !current()
        {
            let completion = StopCompletion {
                intent: binding,
                receipt: None,
            };
            write_record(key, intent.original, true, &completion)?;
            return Err(WalletError::RecoveryGuarded);
        }
        let receipt = (|| {
            owner
                .apply_cancellable(Action::Stop, intent.owner, || false)
                .map_err(refused)?;
            let receipt = owner.stop_receipt().map_err(refused)?;
            if !closes_approved_stop(&intent, &receipt) {
                return Err(WalletError::RecoveryGuarded);
            }
            let completion = StopCompletion {
                intent: binding,
                receipt: Some(receipt.clone()),
            };
            write_record(key, intent.original, true, &completion)?;
            Ok(receipt)
        })()
        .inspect_err(|_| owner.guard_unrecorded_stop())?;
        drop((slot, network_lease, vault));
        self.authority
            .publish_session(session, || {
                if current() {
                    Ok(receipt)
                } else {
                    Err(WalletError::RecoveryGuarded)
                }
            })
            .map_err(refused)?
    }

    /// Read the exact historical original under the reopened protected
    /// account. A missing completion remains Unknown.
    pub fn local_operator_stop_original(
        &self,
        session: &Session,
        network: &NativeNetwork,
        account: &AccountRoute,
        original: StopOriginalId,
    ) -> Result<Option<StopOriginal>> {
        self.check_account_capability_scope()?;
        let key = account.operator_record_key();
        let (_, account, context) = network.local_node_selection(self, session, account)?;
        let observed = (|| {
            let Some(intent) = read_record::<StopIntent>(key, original, false)? else {
                return Ok(None);
            };
            if intent.original != original
                || intent.account != account
                || intent.context != context_ids(context)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let outcome = if let Some(result) = read_record::<StopCompletion>(key, original, true)?
            {
                if result.intent != intent.binding()? {
                    return Err(WalletError::RecoveryGuarded);
                }
                match result.receipt {
                    Some(receipt) if closes_approved_stop(&intent, &receipt) => {
                        StopOutcome::Stopped(receipt)
                    }
                    Some(_) => return Err(WalletError::RecoveryGuarded),
                    None => StopOutcome::RefusedBeforeStop,
                }
            } else {
                StopOutcome::Unknown
            };
            Ok(Some(StopOriginal {
                original,
                installation: intent.installation,
                cut: intent.cut,
                outcome,
            }))
        })()?;
        let _vault = crate::protected_setup::current_read_lease(&self.directory)?;
        self.authority
            .publish_session(session, || {
                let _network = network.lease_local_node_selection()?;
                let slot = self.local_node.try_lock().map_err(|_| WalletError::Busy)?;
                if let (Some(selected), Some(record)) = (slot.as_ref(), observed.as_ref()) {
                    if selected.account != account
                        || !same_context(context, &selected.context)
                        || selected.owner.installation_digest() != record.installation
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                Ok(observed)
            })
            .map_err(refused)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_node::operator::CriticalStopWriterCut;

    fn cut() -> CriticalStopCut {
        CriticalStopCut {
            signer_public_key: [1; 32],
            owner_generation: 3,
            control_epoch: 24,
            incarnation: "guard".into(),
            committed_height: 18,
            block_hash: [2; 32],
            app_hash: [3; 32],
            private_height: 19,
            private_round: 0,
            private_step: 2,
            journal_sequence: 42,
            journal_tip: [4; 32],
            writer: Some(CriticalStopWriterCut {
                height: 18,
                state: [3; 32],
                durable_sequence: 56,
                incarnation: "writer".into(),
                lifecycle_epoch: 2,
            }),
        }
    }

    #[test]
    fn crossed_writer_refuses_stop_even_with_the_same_signer_cut() {
        let approved = cut();
        let mut current = approved.clone();
        current.control_epoch += 1;
        assert!(matches_approved_cut(current.clone(), &approved));

        current.writer.as_mut().unwrap().durable_sequence += 1;
        assert!(!matches_approved_cut(current, &approved));

        let mut crossed_state = approved.clone();
        crossed_state.writer.as_mut().unwrap().state = [9; 32];
        assert!(!matches_approved_cut(crossed_state, &approved));

        let mut crossed_service = approved.clone();
        crossed_service.writer.as_mut().unwrap().lifecycle_epoch += 1;
        assert!(!matches_approved_cut(crossed_service, &approved));
    }

    #[test]
    fn legacy_stop_intent_retains_v1_binding_for_observation() {
        let mut legacy_cut = cut();
        legacy_cut.writer = None;
        let mut intent = StopIntent {
            original: StopOriginalId::from_id([5; 32]),
            account: [6; 32],
            context: [[7; 32]; 4],
            selection: [8; 32],
            installation: [9; 32],
            owner: [10; 32],
            cut: legacy_cut,
        };
        let encoded = serde_json::to_vec(&intent).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(json["cut"].get("writer").is_none());
        let decoded: StopIntent = serde_json::from_slice(&encoded).unwrap();
        assert!(decoded.cut.writer.is_none());
        let expected = cec_nam::digest(b"CEC/S12/critical-local-stop/v1", &[&encoded]);
        assert_eq!(decoded.binding().unwrap(), expected);
        assert!(!matches_approved_cut(decoded.cut.clone(), &decoded.cut));

        intent.cut = cut();
        assert_ne!(intent.binding().unwrap(), expected);
    }

    #[test]
    fn stop_receipt_requires_reviewed_writer_through_final_durability() {
        let intent = StopIntent {
            original: StopOriginalId::from_id([5; 32]),
            account: [6; 32],
            context: [[7; 32]; 4],
            selection: [8; 32],
            installation: [9; 32],
            owner: [10; 32],
            cut: cut(),
        };
        let mut receipt = StopReceipt {
            drain_durable_sequence: 56,
            final_durable_sequence: 57,
            private_height: 19,
            private_journal_sequence: 42,
            private_journal_sha256: [11; 32],
            financial_drained: true,
            native_exited: true,
            application_joined: true,
            endpoints_closed: true,
            locks_released: true,
            financial_duties_clear: false,
        };
        assert!(closes_approved_stop(&intent, &receipt));

        receipt.drain_durable_sequence = 55;
        assert!(!closes_approved_stop(&intent, &receipt));

        receipt.drain_durable_sequence = 58;
        assert!(!closes_approved_stop(&intent, &receipt));
    }
}
