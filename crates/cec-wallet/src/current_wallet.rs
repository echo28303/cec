//! In-process current wallet composition. The sole protected store and genuine
//! incremental observer retain financial authority across every public call.
use crate::{Balances, Id, PaymentRequest, Result, Submission, WalletError};
use crate::{
    cli::Config,
    runtime_daemon::RuntimeEnvironment,
    wallet_store::{CurrentState, HistoryItem, HistoryKind},
    wallet_v2::{self, WalletV2},
};
use cec_abci::{
    genesis::ApplicationGenesis, incremental::VerifiedIncremental, observer::VerifiedReplay,
};
use cec_crypto::NativeCrypto;
use cec_ledger::Ledger;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

pub struct CurrentWallet {
    pub(crate) wallet: WalletV2,
    pub(crate) view: VerifiedIncremental,
    pub(crate) config: Config,
    pub(crate) genesis: Arc<ApplicationGenesis>,
}
impl CurrentWallet {
    pub fn open(configuration: &Path) -> Result<Self> {
        let environment =
            RuntimeEnvironment::load(configuration).map_err(|_| WalletError::History)?;
        let (mut wallet, view) = environment
            .open_wallet(configuration)
            .map_err(|_| WalletError::Artifact)?;
        let genesis = environment.genesis_arc();
        let config = Config::read(configuration).map_err(|_| WalletError::Artifact)?;
        config
            .admit_transport(&mut wallet.store, &genesis)
            .map_err(|_| WalletError::Network)?;
        Ok(Self {
            wallet,
            view,
            config,
            genesis,
        })
    }
    pub(crate) fn pages(&self) -> PathBuf {
        self.config
            .public_pages_v2
            .clone()
            .unwrap_or_else(|| self.config.wallet_dir.join("public-pages-v2"))
    }
    pub fn receiver(&mut self) -> Result<String> {
        let receiver = self.wallet.receiver()?;
        self.wallet.refresh_view(&mut self.view)?;
        Ok(receiver)
    }
    pub fn check_network(&mut self, ledger: &Ledger) -> Result<()> {
        let metadata = self.wallet.store.metadata()?;
        let binding = metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if metadata.network != ledger.context().network
            || metadata.profile != ledger.context().profile
            || binding.config != ledger.context().config
            || binding.genesis != ledger.genesis_hash()
            || binding.fee != ledger.descriptor().fee()
        {
            return Err(WalletError::Network);
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())
    }
    /// Current setup has already verified and selected genesis. This call only
    /// checks that the caller's independently verified genesis is the same one.
    pub fn initialize_genesis(
        &mut self,
        _crypto: &NativeCrypto,
        ledger: &Ledger,
        engine: Id,
    ) -> Result<()> {
        self.check_network(ledger)?;
        if self.view.height() != 0
            || ledger.height() != 0
            || self.view.state_hash() != ledger.state_hash()
            || self.genesis.ledger().genesis_hash() != engine
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub fn scan(&mut self, crypto: &NativeCrypto, history: &VerifiedReplay) -> Result<()> {
        let cache = self.config.history_cache.clone();
        self.scan_from_cache(crypto, history, &cache)
    }
    pub fn scan_from_cache(
        &mut self,
        crypto: &NativeCrypto,
        history: &VerifiedReplay,
        source_cache: &Path,
    ) -> Result<()> {
        self.check_network(history.ledger())?;
        if history.engine_genesis_sha256() != self.genesis.engine_sha256() {
            return Err(WalletError::History);
        }
        let target = history.ledger().height();
        if target < self.view.height() {
            return Err(WalletError::History);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
        while self.view.height() < target {
            let end = target.min(
                self.view
                    .height()
                    .saturating_add(crate::runtime_history::MAX_TURN),
            );
            let evidence = history
                .blocks()
                .iter()
                .find(|block| block.height == end)
                .ok_or(WalletError::History)?;
            self.advance_checked(
                crypto,
                end,
                Some(evidence.state_hash),
                Some(evidence.block_hash),
                Some(source_cache),
                deadline,
            )?;
        }
        if self.view.state_hash() != history.ledger().state_hash() {
            return Err(WalletError::History);
        }
        if self
            .view
            .authenticated_native_cursor()
            .map_err(|_| WalletError::History)?
            .0
            != history.native_tip()
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub(crate) fn advance_to(
        &mut self,
        crypto: &NativeCrypto,
        target: u64,
        expected: Option<Id>,
    ) -> Result<()> {
        self.advance_to_until(
            crypto,
            target,
            expected,
            std::time::Instant::now() + std::time::Duration::from_secs(1800),
        )
    }
    pub(crate) fn advance_to_until(
        &mut self,
        crypto: &NativeCrypto,
        target: u64,
        expected: Option<Id>,
        deadline: std::time::Instant,
    ) -> Result<()> {
        self.advance_checked(crypto, target, expected, None, None, deadline)
    }
    fn advance_checked(
        &mut self,
        crypto: &NativeCrypto,
        target: u64,
        expected: Option<Id>,
        expected_native: Option<Id>,
        source_cache: Option<&Path>,
        deadline: std::time::Instant,
    ) -> Result<()> {
        if target < self.view.height() {
            return Err(WalletError::History);
        }
        let pages = self.pages();
        while self.view.height() < target {
            let end = target.min(
                self.view
                    .height()
                    .saturating_add(crate::runtime_history::MAX_TURN),
            );
            let mut completed = self
                .wallet
                .begin_runtime_suffix(&self.genesis, &pages)?
                .replay_with_cancel(
                    &self.genesis,
                    &pages,
                    &self.config.native_observer,
                    &self.config.engine_genesis_file,
                    source_cache.unwrap_or(&self.config.history_cache),
                    end,
                    Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    deadline,
                )
                .map_err(|_| WalletError::History)?;
            if end == target && expected.is_some_and(|hash| hash != completed.app_hash()) {
                return Err(WalletError::History);
            }
            if end == target
                && expected_native.is_some_and(|expected| {
                    completed
                        .authenticated_native_cursor()
                        .map(|cursor| cursor.0 != expected)
                        .unwrap_or(true)
                })
            {
                return Err(WalletError::History);
            }
            if self.genesis.ledger().descriptor().dpos_enabled() {
                if !self.genesis.ledger().descriptor().network_admission_allowed()
                    || completed.network_descriptor().bytes()
                        != self.genesis.ledger().descriptor().bytes()
                {
                    return Err(WalletError::Network);
                }
                // Install current NAM public effects through its existing
                // coherent path. Private claim successors still require the
                // separate authenticated owner Confirm operation.
                self.view = crate::pndr_import_history::advance_completed(
                    &mut self.wallet,
                    &self.genesis,
                    completed,
                    &pages,
                )?;
            } else {
                let mut scan = self.wallet.begin_runtime_scan(completed)?;
                loop {
                    match self.wallet.scan_runtime_chunk(crypto, &mut scan, 32) {
                        Ok(true) => break,
                        Ok(false) => (),
                        Err(error) => {
                            self.wallet.cancel_runtime_scan(scan)?;
                            return Err(error);
                        }
                    }
                }
                self.view = self
                    .wallet
                    .commit_runtime_replay(scan, &self.genesis, &pages)?;
            }
        }
        if expected.is_some_and(|hash| hash != self.view.state_hash()) {
            return Err(WalletError::History);
        }
        Ok(())
    }
    pub fn pending_ids(&mut self) -> Result<Vec<Id>> {
        let mut ids = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .wallet
                .history(HistoryKind::Operations, cursor.as_ref(), 32)?;
            for item in page.items {
                if let HistoryItem::Operation(operation) = item {
                    if self
                        .wallet
                        .store
                        .state_data(&operation.tx)?
                        .is_some_and(|s| {
                            !matches!(
                                s.state,
                                CurrentState::Checkpointed | CurrentState::Recovered
                            )
                        })
                    {
                        ids.push(operation.tx);
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(ids)
    }
    pub fn retry(&mut self, tx: &Id) -> Result<Submission> {
        let metadata = self.wallet.store.metadata()?;
        if metadata.seed_only_guard || metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let operation = self
            .wallet
            .store
            .operation(tx)?
            .ok_or(WalletError::UnknownOperation)?;
        let mut bytes = Zeroizing::new(Vec::new());
        self.wallet
            .store
            .stream_blob(&operation.bytes, &mut *bytes)?;
        let context = self.wallet.check_observer(&mut self.view)?;
        let payment =
            wallet_v2::verify_payment(&self.genesis.crypto(), &mut self.view, &context, &bytes)?;
        if payment.tx_id() != tx
            || self
                .view
                .applied(tx)
                .map_err(|_| WalletError::History)?
                .is_some()
        {
            return Err(WalletError::TerminalOperation);
        }
        self.wallet.store.outbox_retry_data(tx)?;
        for nf in payment.nullifiers() {
            if self
                .view
                .spend(nf)
                .map_err(|_| WalletError::History)?
                .is_some()
                || self
                    .view
                    .sealed_by(nf)
                    .map_err(|_| WalletError::History)?
                    .is_some()
            {
                return Err(WalletError::TerminalOperation);
            }
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        Ok(Submission {
            tx: *tx,
            bytes: bytes.to_vec(),
        })
    }
    pub fn retained_payment_bytes(&mut self, tx: &Id) -> Result<Vec<u8>> {
        let operation = self
            .wallet
            .store
            .operation(tx)?
            .ok_or(WalletError::UnknownOperation)?;
        let mut bytes = Zeroizing::new(Vec::new());
        self.wallet
            .store
            .stream_blob(&operation.bytes, &mut *bytes)?;
        let context = self.wallet.check_observer(&mut self.view)?;
        let checked =
            wallet_v2::verify_payment(&self.genesis.crypto(), &mut self.view, &context, &bytes)?;
        if checked.tx_id() != tx
            || checked.nullifiers().as_slice() != operation.candidate_scope.as_slice()
        {
            return Err(WalletError::Artifact);
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        Ok(bytes.to_vec())
    }
    pub(crate) fn current_notes(&mut self) -> Result<Vec<crate::wallet_store::NoteData>> {
        let mut notes = Vec::new();
        let mut cursor = None;
        loop {
            let (page, next) = self.wallet.store.current_note_page(cursor.as_ref(), 32)?;
            notes.extend(page);
            cursor = next;
            if cursor.is_none() {
                return Ok(notes);
            }
        }
    }
    pub fn balances(&mut self) -> Result<Balances> {
        self.wallet.check_observer(&mut self.view)?;
        let metadata = self.wallet.store.metadata()?;
        let guarded = metadata.seed_only_guard || metadata.contradiction_guard;
        let notes = self.current_notes()?;
        let fvk = crate::retained_viewing_key(&self.wallet.spending_key()?);
        let mut balances = Balances {
            spendable: 0,
            final_not_yet_spendable: 0,
            pending: 0,
            guarded: 0,
        };
        for data in notes {
            let note = wallet_v2::reconstruct(&data, &fvk)?;
            if self
                .view
                .spend(&data.nullifier)
                .map_err(|_| WalletError::History)?
                .is_some()
            {
                continue;
            }
            let total = if guarded {
                &mut balances.guarded
            } else if self.wallet.store.lock_data(&data.nullifier)?.is_some()
                || self
                    .view
                    .sealed_by(&data.nullifier)
                    .map_err(|_| WalletError::History)?
                    .is_some()
            {
                &mut balances.pending
            } else if let Some(position) = data.position {
                if self
                    .view
                    .commitment(position)
                    .map_err(|_| WalletError::History)?
                    != data.commitment
                    || self
                        .view
                        .witness(position)
                        .map_err(|_| WalletError::History)?
                        .root(orchard::note::ExtractedNoteCommitment::from(
                            note.commitment(),
                        ))
                        .to_bytes()
                        != self.view.root()
                {
                    return Err(WalletError::Note);
                }
                &mut balances.spendable
            } else {
                &mut balances.final_not_yet_spendable
            };
            *total = total
                .checked_add(u128::from(data.value))
                .ok_or(WalletError::Arithmetic)?;
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        Ok(balances)
    }
    fn matches_received_request(&mut self, tx: &Id, request: &PaymentRequest) -> Result<bool> {
        self.wallet.check_observer(&mut self.view)?;
        if request.network != self.view.context().network {
            return Err(WalletError::Network);
        }
        let fvk = crate::retained_viewing_key(&self.wallet.spending_key()?);
        if fvk.scope_for_address(&request.receiver).is_none() {
            return Err(WalletError::Request);
        }
        let mut amount = 0_u128;
        for data in self.current_notes()?.iter().filter(|n| {
            n.origin == *tx && n.recipient.as_slice() == request.receiver.to_raw_address_bytes()
        }) {
            wallet_v2::reconstruct(data, &fvk)?;
            amount = amount
                .checked_add(u128::from(data.value))
                .ok_or(WalletError::Arithmetic)?;
        }
        Ok(amount == u128::from(request.amount))
    }
    fn checkpointed_received_notes(
        &mut self,
        tx: &Id,
        request: &PaymentRequest,
    ) -> Result<Vec<crate::wallet_store::NoteData>> {
        let (height, index) = self
            .view
            .applied(tx)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::Receipt)?;
        let position = self
            .wallet
            .store
            .payment_position(tx)?
            .ok_or(WalletError::History)?;
        let row = self
            .view
            .payment(position.global_index)
            .map_err(|_| WalletError::History)?;
        if row.tx != *tx
            || row.height != height
            || row.index != index
            || position.height != height
            || position.index != index
            || row.first_position != position.first_position
        {
            return Err(WalletError::History);
        }
        let context = self.wallet.check_observer(&mut self.view)?;
        if request.network != context.network_id {
            return Err(WalletError::Network);
        }
        let payment = wallet_v2::verify_payment(
            &self.genesis.crypto(),
            &mut self.view,
            &context,
            &row.payment,
        )?;
        if payment.tx_id() != tx {
            return Err(WalletError::Artifact);
        }
        let fvk = crate::retained_viewing_key(&self.wallet.spending_key()?);
        if fvk.scope_for_address(&request.receiver).is_none() {
            return Err(WalletError::Request);
        }
        let notes: Vec<_> = wallet_v2::payment_notes(&payment, &fvk, Some(row.first_position))?
            .into_iter()
            .filter(|n| n.recipient.as_slice() == request.receiver.to_raw_address_bytes())
            .collect();
        let mut amount = 0_u128;
        for data in &notes {
            amount = amount
                .checked_add(u128::from(data.value))
                .ok_or(WalletError::Arithmetic)?;
            let installed = self
                .wallet
                .store
                .note_data(&data.nullifier)?
                .ok_or(WalletError::Note)?;
            let note = wallet_v2::reconstruct(&installed, &fvk)?;
            if installed.origin != data.origin
                || installed.action != data.action
                || installed.commitment != data.commitment
                || installed.position != data.position
                || wallet_v2::reconstruct(data, &fvk)? != note
            {
                return Err(WalletError::Note);
            }
            let position = data.position.ok_or(WalletError::Note)?;
            let witness = self
                .view
                .witness(position)
                .map_err(|_| WalletError::History)?;
            if self
                .view
                .commitment(position)
                .map_err(|_| WalletError::History)?
                != data.commitment
                || u64::from(witness.position()) != position
                || witness
                    .root(orchard::note::ExtractedNoteCommitment::from(
                        note.commitment(),
                    ))
                    .to_bytes()
                    != self.view.root()
            {
                return Err(WalletError::Note);
            }
        }
        if amount != u128::from(request.amount) {
            return Err(WalletError::Request);
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        Ok(notes)
    }
    pub fn receive_final(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
        request: Option<&PaymentRequest>,
    ) -> Result<Id> {
        let receipt = cec_core::certificate::Receipt::decode(
            raw,
            &self.view.context(),
            self.view.network_descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
        )
        .map_err(|_| WalletError::Receipt)?;
        let tx = cec_crypto::transaction_id(receipt.payment);
        if let Some(request) = request {
            let context = self.wallet.check_observer(&mut self.view)?;
            let payment =
                wallet_v2::verify_payment(crypto, &mut self.view, &context, receipt.payment)?;
            let fvk = crate::retained_viewing_key(&self.wallet.spending_key()?);
            let notes = wallet_v2::payment_notes(&payment, &fvk, None)?;
            let amount = notes
                .iter()
                .filter(|n| n.recipient.as_slice() == request.receiver.to_raw_address_bytes())
                .try_fold(0_u128, |sum, n| {
                    sum.checked_add(u128::from(n.value))
                        .ok_or(WalletError::Arithmetic)
                })?;
            if request.network != self.view.context().network
                || fvk.scope_for_address(&request.receiver).is_none()
                || amount != u128::from(request.amount)
            {
                return Err(WalletError::Request);
            }
        }
        let tx = self.wallet.learn_receipt(crypto, &mut self.view, tx, raw)?;
        self.wallet.refresh_view(&mut self.view)?;
        if let Some(request) = request {
            if !self.matches_received_request(&tx, request)? {
                return Err(WalletError::Request);
            }
        }
        Ok(tx)
    }
    pub fn receive_checkpointed(&mut self, tx: &Id, request: &PaymentRequest) -> Result<()> {
        self.checkpointed_received_notes(tx, request).map(|_| ())
    }
    pub fn received_spendability(&mut self, tx: &Id, request: &PaymentRequest) -> Result<bool> {
        self.wallet.check_observer(&mut self.view)?;
        let metadata = self.wallet.store.metadata()?;
        if metadata.seed_only_guard || metadata.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        if self
            .view
            .applied(tx)
            .map_err(|_| WalletError::History)?
            .is_none()
        {
            return Ok(false);
        }
        let metadata = self.wallet.store.metadata()?;
        let private = metadata
            .private_floor
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if private.height != self.view.height()
            || private.state_hash != self.view.state_hash()
            || metadata.public_scan_count != self.view.payment_count()
            || metadata.observed_floor.as_ref().is_none_or(|floor| {
                floor.height != self.view.height() || floor.state_hash != self.view.state_hash()
            })
        {
            return Err(WalletError::NotSynchronized);
        }
        // The exact requested receiver is the eligibility unit. Other owned
        // outputs, such as independently reserved change from a self-payment,
        // cannot substitute for or invalidate this receiver's genuine notes.
        let notes = self.checkpointed_received_notes(tx, request)?;
        for note in notes.iter().filter(|note| note.value > 0) {
            if self
                .view
                .spend(&note.nullifier)
                .map_err(|_| WalletError::History)?
                .is_some()
                || self
                    .view
                    .sealed_by(&note.nullifier)
                    .map_err(|_| WalletError::History)?
                    .is_some()
                || self.wallet.store.lock_data(&note.nullifier)?.is_some()
            {
                return Ok(false);
            }
        }
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        Ok(notes.iter().any(|note| note.value > 0))
    }
    /// Proves exact prepared real-input consumption; outgoing inclusion remains
    /// a separate observation and is not inferred from this journal linkage.
    pub fn received_spent_by(
        &mut self,
        crypto: &NativeCrypto,
        prior: &Id,
        request: &PaymentRequest,
        outgoing: &Id,
    ) -> Result<bool> {
        if self
            .view
            .applied(prior)
            .map_err(|_| WalletError::History)?
            .is_none()
        {
            return Ok(false);
        }
        let notes = self.checkpointed_received_notes(prior, request)?;
        let Some(operation) = self.wallet.store.operation(outgoing)? else {
            return Ok(false);
        };
        let context = self.wallet.check_observer(&mut self.view)?;
        let mut bytes = Zeroizing::new(Vec::new());
        self.wallet
            .store
            .stream_blob(&operation.bytes, &mut *bytes)?;
        let payment = wallet_v2::verify_payment(crypto, &mut self.view, &context, &bytes)?;
        if payment.tx_id() != outgoing
            || operation.owned_real_inputs.is_empty()
            || operation
                .owned_real_inputs
                .iter()
                .any(|nf| !payment.nullifiers().contains(nf))
        {
            return Err(WalletError::Artifact);
        }
        let linked = notes
            .iter()
            .any(|note| note.value > 0 && operation.owned_real_inputs.contains(&note.nullifier));
        self.wallet
            .store
            .check_joint_selection(self.view.selection_hash())?;
        Ok(linked)
    }
}

/// Exact frozen bytes returned only after the current actor's durable input
/// reservation, genuine native proof checks and immutable outbox publication.
pub struct EscrowSubmission {
    lock_id: Id,
    bytes: Vec<u8>,
}
impl EscrowSubmission {
    pub fn lock_id(&self) -> Id {
        self.lock_id
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
pub enum EscrowPreparation {
    SelfPreparation(Submission),
    Ready(EscrowSubmission),
}
impl CurrentWallet {
    pub fn prepare_signed_escrow(
        &mut self,
        crypto: &NativeCrypto,
        intent: Id,
        quote: &cec_swap_core::terms::SignedAgreement,
        salt: &cec_swap_core::Secret,
        activation_cutoff: u64,
        minimum_remaining: u64,
    ) -> Result<EscrowPreparation> {
        quote.verify().map_err(|_| WalletError::Request)?;
        let a = &quote.terms;
        if activation_cutoff != a.cec_activation_cutoff
            || minimum_remaining != a.cec_minimum_remaining
        {
            return Err(WalletError::Request);
        }
        let context = self.wallet.check_observer(&mut self.view)?;
        if a.native_suite != 1
            || a.cec_genesis != self.view.genesis_hash()
            || a.cec_network != context.network_id
            || a.cec_configuration != context.config_hash
            || a.native_profile != context.profile_id
            || a.fees.cec_native_fee != context.fee
        {
            return Err(WalletError::Network);
        }
        let decode = |bytes: &[u8]| -> Result<cec_crypto::Address> {
            let raw: [u8; 43] = bytes.try_into().map_err(|_| WalletError::Address)?;
            Option::from(cec_crypto::Address::from_raw_address_bytes(&raw))
                .ok_or(WalletError::Address)
        };
        let claim = PaymentRequest {
            network: context.network_id,
            receiver: decode(&a.cec_claim_destination)?,
            amount: a.cec_min_receive,
        };
        let refund = PaymentRequest {
            network: context.network_id,
            receiver: decode(&a.cec_refund_destination)?,
            amount: a.cec_min_receive,
        };
        let terms = cec_crypto::swap::SwapPublicTerms {
            context,
            genesis_hash: a.cec_genesis,
            capability_version: cec_crypto::swap::SWAP_CAPABILITY_VERSION,
            nonce: a.nonce,
            secret_hash: a.hashlock,
            expiry_unix_seconds: a.cec_expiry,
            activation_cutoff_unix_seconds: activation_cutoff,
            minimum_remaining_seconds: minimum_remaining,
            fee_policy_id: a.cec_fee_policy,
            private_terms_commitment: a
                .private_commitment(salt)
                .map_err(|_| WalletError::Request)?,
        };
        let digest = WalletV2::swap_request_digest(&terms, &claim, &refund)?;
        if let Some(outbox) = self.wallet.swap_outbox(intent)? {
            if outbox.request_digest != digest {
                return Err(WalletError::Request);
            }
            return Ok(EscrowPreparation::Ready(EscrowSubmission {
                lock_id: outbox.lock_id,
                bytes: outbox.bytes,
            }));
        }
        let selected =
            self.wallet
                .reserve_swap_proof(&mut self.view, intent, &terms, &claim, &refund)?;
        let proof = selected.prove(crypto)?;
        let checked = self
            .wallet
            .check_swap_proof(crypto, &mut self.view, proof)?;
        let lock_id = self.wallet.publish_swap_proof(checked)?;
        self.wallet.refresh_view(&mut self.view)?;
        let outbox = self
            .wallet
            .swap_outbox(intent)?
            .ok_or(WalletError::Artifact)?;
        if outbox.lock_id != lock_id || outbox.request_digest != digest {
            return Err(WalletError::Artifact);
        }
        Ok(EscrowPreparation::Ready(EscrowSubmission {
            lock_id,
            bytes: outbox.bytes,
        }))
    }
}
