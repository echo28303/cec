//! Read-only accounting for the exact disposable GUI S05 selection.
use super::*;
use crate::{
    native_network::{AccountRoute, NativeNetwork},
    ordinary_balances::OrdinaryBalances,
    pndr_api::{FeeCut, FeeFacts, FinancialState, IncomingActivityFacts, InitialProtection},
    pndr_owner_backend::passive_original_at_cut,
    wallet_store::{NamNoteData, pndr_workflow_store::WorkflowIntent},
    wallet_v2::WalletV2,
};
use cec_abci::incremental::VerifiedIncremental;
use cec_nam::{note::NATIVE, operation::Candidate, private::Payload};
use serde::Serialize;
use std::collections::BTreeSet;

#[doc(hidden)]
pub struct GuiS05Accounting {
    pub balances: OrdinaryBalances,
    pub remaining_locks: usize,
    pub genesis_inputs: Vec<GuiS05Input>,
    pub originals: Vec<GuiS05OriginalAccounting>,
}

#[doc(hidden)]
#[derive(Serialize)]
pub struct GuiS05OriginalAccounting {
    pub fees: FeeFacts,
    pub candidate: Id,
    pub candidate_sha256: Id,
    pub proof_sha256: Id,
    pub inputs: Vec<GuiS05Input>,
    pub outputs: Vec<GuiS05Output>,
}

#[derive(Serialize)]
pub struct GuiS05Input {
    pub nullifier: Id,
    pub commitment: Id,
    pub origin: Id,
    pub position: u64,
    pub asset: Id,
    pub atoms: u64,
}

#[derive(Serialize)]
pub struct GuiS05Output {
    pub index: u16,
    pub commitment: Id,
    pub asset: Id,
    pub atoms: u64,
    pub recipient_root: Option<String>,
}

#[doc(hidden)]
#[derive(Serialize)]
pub struct GuiS05Incoming {
    pub observed: FeeCut,
    pub balances: OrdinaryBalances,
    pub outputs: Vec<GuiS05OwnedOutput>,
    pub activity: Vec<IncomingActivityFacts>,
}

#[derive(Serialize)]
pub struct GuiS05OwnedOutput {
    pub candidate: Id,
    pub index: u16,
    pub commitment: Id,
    pub position: u64,
    pub asset: Id,
    pub atoms: u64,
    pub spent: bool,
}

fn checked_owner(
    wallet: &NativeWallet,
    session: &Session,
    env: &SetupEnvironment<'_>,
    role: Role,
) -> Result<()> {
    use cec_core::pndr_dpos_s06_binding::{gui_runtime_role_root, is_gui_s05_root, verify};

    let selected = wallet.selected(session)?;
    let descriptor = env.genesis.ledger().descriptor();
    let permit = descriptor
        .local_pndr_authorization()
        .ok_or(WalletError::Network)?;
    let binding = &permit.manifest()["pndr_binding"];
    let root = gui_runtime_role_root(&binding["schema_version"])
        .filter(|root| is_gui_s05_root(root))
        .ok_or(WalletError::Network)?;
    let index = match role {
        Role::Payer => 0,
        Role::Recipient => 1,
        Role::Onward => 2,
    };
    require(
        wallet.runtime_is_finished()
            && selected.directory() == root.join("custody").join(role.name()).join("account")
            && env.history_blocks == root.join("history")
            && descriptor.dpos_s06_local()
            && verify(binding).is_ok_and(|binding| {
                binding
                    .owners
                    .get(index)
                    .is_some_and(|owner| owner.owner_root == selected.directory())
            }),
    )
}

impl NativeWallet {
    /// Inspect original two-copy delivery DATA against verified signed replay
    /// with an independently unlocked, guarded Q/R owner. No import or actor.
    #[doc(hidden)]
    pub fn fixture_stopped_s05_recipient_receipts(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        role: Role,
        config: &crate::pndr_owner_runtime::OwnerRuntimeConfig,
        replay: &cec_abci::observer::VerifiedReplay,
        deadline: Instant,
    ) -> Result<serde_json::Value> {
        require(
            matches!(role, Role::Recipient | Role::Onward)
                && env.history_blocks == Fixture::GuiS05R2.root().join("history")
                && Instant::now() < deadline,
        )?;
        checked_owner(self, session, env, role)?;
        let selected = self.selected(session)?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let retained_height = view.height();
        let mut wallet = WalletV2::from_store(store);
        let (originals, more) = wallet.store.pndr_workflow_operation_page(None, 1)?;
        require(originals.is_empty() && !more)?;
        let services = crate::pndr_owner_runtime::fixture_stopped_s05_services(
            config, env.genesis.clone(), selected, deadline,
        ).map_err(|_| WalletError::RecoveryGuarded)?;
        let receipts = services.fixture_stopped_s05_receipts(
            &mut wallet, &mut view, replay, deadline,
        )?;
        require(matches!(
            wallet.store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(serde_json::json!({
            "role": role.name(),
            "contact_root": config.own_contact_root_hex,
            "retained_private_scan_height": retained_height,
            "matched_receipts": receipts,
            "availability": "historical_only",
        }))
    }

    /// Open the exact protected group in its original source account. The
    /// detached fixture reads membership and original digests only.
    #[doc(hidden)]
    pub fn fixture_s05_accounting_group(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        network: &NativeNetwork,
        account: &AccountRoute,
        draft: Id,
        revision: Id,
    ) -> Result<serde_json::Value> {
        checked_owner(self, session, env, Role::Payer)?;
        let record = network
            .fixture_s05_batch_record(self, session, account, draft, revision)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let parts = record
            .parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                Ok(serde_json::json!({
                    "original": record.child_id(index).ok_or(WalletError::RecoveryGuarded)?,
                    "request_sha256": part.request_hash.map(hex::encode),
                    "start": part.start,
                    "end": part.end,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        self.selected(session)?;
        Ok(serde_json::json!({
            "group": hex::encode(record.id), "draft": hex::encode(record.draft),
            "revision": hex::encode(record.revision), "rows": record.rows,
            "precision": record.precision, "parts": parts,
        }))
    }

    /// Authenticate the actual settled originals from the stopped encrypted
    /// payer store. No runtime starts and no request is retained or delivered.
    #[doc(hidden)]
    pub fn fixture_guarded_gui_s05_accounting(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        originals: &[[u8; 16]],
    ) -> Result<GuiS05Accounting> {
        self.gui_s05_accounting(session, env, originals, true)
    }

    /// The R2 cut can precede the payer's independent confirmation read. The
    /// native outbox and input restrictions remain authenticated at that cut.
    #[doc(hidden)]
    pub fn fixture_guarded_gui_s05_stopped_partial(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        originals: &[[u8; 16]; 2],
    ) -> Result<GuiS05Accounting> {
        require(env.history_blocks == Fixture::GuiS05R2.root().join("history"))?;
        self.gui_s05_accounting(session, env, originals, false)
    }

    fn gui_s05_accounting(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        originals: &[[u8; 16]],
        require_settled: bool,
    ) -> Result<GuiS05Accounting> {
        checked_owner(self, session, env, Role::Payer)?;
        require((2..=3).contains(&originals.len()))?;
        require(originals.iter().copied().collect::<BTreeSet<_>>().len() == originals.len())?;
        let selected = self.selected(session)?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let mut wallet = WalletV2::from_store(store);
        let (operations, more) = wallet.store.pndr_workflow_operation_page(None, 4)?;
        require(operations.len() == originals.len() && !more)?;
        let notes = wallet.store.nam_notes(None, 32)?;
        require(notes.len() < 32)?;
        let genesis_count = env.genesis.ledger().commitments().len() as u64;
        let genesis_inputs = notes
            .iter()
            .filter(|note| note.position < genesis_count)
            .map(|note| {
                require(
                    view.commitment(note.position)
                        .map_err(|_| WalletError::History)?
                        == note.commitment,
                )?;
                checked_input(note)
            })
            .collect::<Result<Vec<_>>>()?;
        let balance = wallet.ordinary_balances(&mut view)?;
        let mut rows = Vec::with_capacity(originals.len());
        let observed_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| WalletError::History)?
            .as_secs();
        for original in originals {
            let operation = operations
                .iter()
                .find(|row| row.command == *original)
                .ok_or(WalletError::History)?;
            require(matches!(&operation.intent, WorkflowIntent::Payment(_)))?;
            let command = operation.native_command;
            let quote = operation.payment_quote()?;
            require(quote.request_id.is_none() && quote.memo.is_empty())?;
            require(wallet.store.pndr_request_binding(command)?.is_none())?;
            let outbox = wallet
                .store
                .pndr_outbox(&command)?
                .ok_or(WalletError::History)?;
            let request = wallet
                .store
                .pndr_send_request(&command)?
                .ok_or(WalletError::History)?;
            let intent = wallet.store.intent_data(&command)?;
            let candidate = Candidate::decode(&outbox.bytes).map_err(|_| WalletError::Artifact)?;
            let candidate_id = candidate.identity().map_err(|_| WalletError::Artifact)?;
            let included = view
                .applied(&candidate_id)
                .map_err(|_| WalletError::History)?
                .is_some();
            require(included || !require_settled)?;
            require(
                outbox.command == command
                    && outbox.tx == candidate_id
                    && request.command == command
                    && request.matches_intent(&intent)?
                    && request.fee == quote.fee
                    && request.legs.len() == quote.legs.len()
                    && !request.legs.is_empty()
                    && outbox.outputs.len() == candidate.body.outputs.len()
                    && outbox.outputs.len() == request.legs.len() + request.changes.len()
                    && !candidate.proof.is_empty()
                    && wallet.store.pndr_workflow_initial_protection(&command)?
                    && wallet.store.pndr_workflow_proof_dispatched(&command)?
                    && wallet
                        .store
                        .pndr_submission_acknowledgment(&command, Some(&outbox))?
                        .is_some(),
            )?;

            let mut inputs = Vec::with_capacity(intent.inputs.len());
            for nullifier in &intent.inputs {
                let note = notes
                    .iter()
                    .find(|note| note.nullifier == *nullifier)
                    .ok_or(WalletError::Note)?;
                require(
                    view.commitment(note.position)
                        .map_err(|_| WalletError::History)?
                        == note.commitment
                        && view.spend(nullifier).map_err(|_| WalletError::History)?
                            == included.then_some(candidate_id)
                        && (!require_settled || wallet.store.lock_data(nullifier)?.is_none()),
                )?;
                inputs.push(checked_input(note)?);
            }

            let mut legs = BTreeSet::new();
            let mut changes = BTreeSet::new();
            let mut outputs = Vec::with_capacity(outbox.outputs.len());
            for (index, output) in outbox.outputs.iter().enumerate() {
                let payload =
                    Payload::decode(&output.payload).map_err(|_| WalletError::Artifact)?;
                let opening = &payload.opening;
                let commitment = opening.commitment().map_err(|_| WalletError::Artifact)?;
                require(
                    payload.transaction == candidate_id
                        && usize::from(payload.output_index) == index
                        && payload.request.is_none()
                        && commitment == candidate.body.outputs[index],
                )?;
                let recipient_root = match (output.role, output.leg) {
                    (1, Some(leg)) => {
                        let leg = usize::from(leg);
                        let approved = quote.legs.get(leg).ok_or(WalletError::Artifact)?;
                        let private = &request.legs[leg];
                        require(
                            legs.insert(leg)
                                && hex::encode(opening.asset) == approved.payment.asset_hex
                                && opening.amount == approved.payment.amount
                                && opening.asset == private.asset
                                && opening.amount == private.amount
                                && opening.owner.bytes() == private.recipient.owner()?,
                        )?;
                        Some(approved.payment.root_hex.clone())
                    }
                    (2, None) => {
                        require(
                            changes.insert((opening.asset, opening.amount))
                                && request.changes.contains(&(opening.asset, opening.amount)),
                        )?;
                        let note = notes
                            .iter()
                            .find(|note| note.commitment == commitment.bytes());
                        if let Some(note) = note {
                            require(
                                note.internal
                                    && note.origin == candidate_id
                                    && note.output_index == payload.output_index
                                    && (!require_settled
                                        || wallet.store.lock_data(&note.nullifier)?.is_none()),
                            )?;
                        } else {
                            require(!require_settled)?;
                        }
                        None
                    }
                    _ => return Err(WalletError::Artifact),
                };
                outputs.push(GuiS05Output {
                    index: payload.output_index,
                    commitment: commitment.bytes(),
                    asset: opening.asset,
                    atoms: opening.amount,
                    recipient_root,
                });
            }
            require(legs.len() == quote.legs.len() && changes.len() == request.changes.len())?;
            let observation =
                passive_original_at_cut(&mut wallet, &mut view, operation, observed_at)?;
            require(
                (observation.activity.financial == FinancialState::VerifiedFinal
                    || !require_settled)
                    && observation.activity.initial_protection == InitialProtection::Established
                    && observation.proof_dispatched
                    && observation.submitted
                    && observation.activity.transaction_id_hex.as_deref()
                        == Some(&hex::encode(candidate_id)),
            )?;
            let fees = observation.fees.ok_or(WalletError::History)?;
            require(
                fees.valid_for_original(&operation.fee_original()?)
                    && fees.context.cut == balance.cut
                    && (!require_settled
                        || (fees.collected.is_some() && fees.locked_funding.is_none()))
                    && fees.released_uncollected.is_none()
                    && fees.transaction_id_hex.as_deref() == Some(&hex::encode(candidate_id)),
            )?;
            rows.push(GuiS05OriginalAccounting {
                fees,
                candidate: candidate_id,
                candidate_sha256: Sha256::digest(&outbox.bytes).into(),
                proof_sha256: Sha256::digest(&candidate.proof).into(),
                inputs,
                outputs,
            });
        }
        let remaining_locks = wallet.store.inspection_locks()?.len();
        require(matches!(
            wallet.store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        Ok(GuiS05Accounting {
            balances: balance,
            genesis_inputs,
            originals: rows,
            remaining_locks,
        })
    }

    /// Read imported NAM note associations under the actual recipient's
    /// own stopped scope. Return only exact output DATA from the joined cut.
    #[doc(hidden)]
    pub fn fixture_guarded_gui_s05_incoming(
        &self,
        session: &Session,
        env: &SetupEnvironment<'_>,
        role: Role,
        candidates: &[Id],
    ) -> Result<GuiS05Incoming> {
        require(matches!(role, Role::Recipient | Role::Onward))?;
        require((2..=3).contains(&candidates.len()))?;
        checked_owner(self, session, env, role)?;
        let selected = self.selected(session)?;
        let _lease = selected.setup_lease()?;
        let store = selected.open_guarded_financial_store()?;
        let mut view = VerifiedIncremental::restore(
            &env.genesis,
            store.joint_head()?,
            &selected.directory().join("public-pages"),
        )
        .map_err(|_| WalletError::History)?;
        let mut wallet = WalletV2::from_store(store);
        let notes = wallet.store.nam_notes(None, 32)?;
        require(notes.len() < 32)?;
        let genesis_count = env.genesis.ledger().commitments().len() as u64;
        let mut outputs = Vec::new();
        for note in notes.iter().filter(|note| note.position >= genesis_count) {
            outputs.push(checked_incoming_note(note, &mut view)?);
        }
        let balances = wallet.ordinary_balances(&mut view)?;
        let activity = candidates
            .iter()
            .map(|candidate| wallet.pndr_incoming_activity(&mut view, *candidate, None))
            .collect::<Result<Vec<_>>>()?;
        require(matches!(
            wallet.store.check_native_writable(),
            Err(WalletError::PersistenceUncertain)
        ))?;
        self.selected(session)?;
        let height = view.height();
        let observed = FeeCut {
            height,
            state_hash_hex: hex::encode(view.state_hash()),
            block_hash_hex: Some(hex::encode(
                view.native_block_hash_at(height)
                    .map_err(|_| WalletError::History)?,
            )),
        };
        Ok(GuiS05Incoming {
            observed,
            balances,
            outputs,
            activity,
        })
    }
}

fn checked_input(note: &NamNoteData) -> Result<GuiS05Input> {
    let opening = note.opening()?;
    Ok(GuiS05Input {
        nullifier: note.nullifier,
        commitment: note.commitment,
        origin: note.origin,
        position: note.position,
        asset: opening.asset,
        atoms: opening.amount,
    })
}

fn checked_incoming_note(
    note: &NamNoteData,
    view: &mut VerifiedIncremental,
) -> Result<GuiS05OwnedOutput> {
    let opening = note.opening()?;
    require(
        !note.internal
            && (opening.asset == NATIVE || opening.asset == [1; 32])
            && view
                .commitment(note.position)
                .map_err(|_| WalletError::History)?
                == note.commitment,
    )?;
    let spent = view
        .spend(&note.nullifier)
        .map_err(|_| WalletError::History)?
        .is_some();
    Ok(GuiS05OwnedOutput {
        candidate: note.origin,
        index: note.output_index,
        commitment: note.commitment,
        position: note.position,
        asset: opening.asset,
        atoms: opening.amount,
        spent,
    })
}
