//! Rooted actor native half of the one shared swap engine. Exact effects are
//! encrypted before queuing; workers own only bounded already-selected requests.
use super::*;
use crate::runtime_ipc::{NativeSwapContext, SwapNativeCommand, SwapNativeResponse};
use cec_core::swap::Control;
use cec_crypto::swap::{SwapBranch, VerifiedSwapLock};
use cec_swap_core::{
    Secret,
    adapter::{
        Action, Assurance, Cursor as NativeCursor, FundedLeg, LegState, PreparedEffect, Receipt,
        SignerScheme,
    },
};

const QUEUE_PREFIX: &[u8] = b"native-active/";
const ROW_PREFIX: &[u8] = b"native-outbox/";
const RESTORED_FUNDING_GUARD: &[u8] = b"native-restored-funding-guard";
const RESTORED_EXPOSURE_GUARD: &[u8] = b"native-restored-exposure-guard";
const PUBLIC_RECOVERY_PREFIX: &[u8] = b"native-public-recovery/";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicRecoveryAuthorization {
    generation: u64,
    queue_id: Id,
    agreement: Id,
    payload: Id,
    lock_id: Id,
    original_disclosure_until: Option<u64>,
    height: u64,
    state_hash: Id,
    block_hash: Id,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeOutbox {
    context: NativeSwapContext,
    effect: PreparedEffect,
    lock_id: Id,
    generation: u64,
    after_ms: u64,
    terminal: bool,
    #[serde(default)]
    restore_uncertain: bool,
    #[serde(default)]
    funding_valid_until: Option<u64>,
    #[serde(default)]
    disclosure_valid_until: Option<u64>,
    #[serde(default)]
    authorization_intent: Option<Id>,
    #[serde(default)]
    authorization_sequence: u64,
}
impl NativeOutbox {
    fn control_identity(&self) -> Result<crate::wallet_store::NativeControlIdentity, ActorError> {
        Ok(crate::wallet_store::NativeControlIdentity {
            id: queue_id(&self.effect),
            agreement: self.effect.agreement_digest,
            payload: self.effect.payload_digest,
            lock_id: self.lock_id,
            action: match self.effect.action {
                Action::FundCec => 0,
                Action::ClaimCec => 1,
                Action::RefundCec => 2,
                _ => return Err(ActorError::Backend),
            },
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FundingAuthorizationAudit {
    sequence: u64,
    generation: u64,
    agreement: Id,
    payload: Id,
    intent: Id,
    lock_id: Id,
    original_wallet_intent: Id,
    previous_until: Option<u64>,
    renewed_until: u64,
    height: u64,
    state_hash: Id,
    block_hash: Id,
    consensus_time: cec_core::block_context::ConsensusTime,
}
pub(super) fn native_latest_time(uncertainty: u64) -> Result<u64, ActorError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ActorError::Backend)?;
    now.as_secs()
        .checked_add(u64::from(now.subsec_nanos() > 0))
        .and_then(|s| s.checked_add(uncertainty))
        .ok_or(ActorError::Counter)
}
fn funding_cutoff(
    a: &cec_swap_core::terms::Agreement,
    uncertainty: u64,
) -> Result<u64, ActorError> {
    let native_remaining = a
        .cec_expiry
        .checked_sub(a.cec_minimum_remaining)
        .and_then(|s| s.checked_sub(uncertainty.checked_mul(2)?))
        .ok_or(ActorError::Backend)?;
    let activation = a
        .cec_activation_cutoff
        .checked_sub(uncertainty.checked_mul(2).ok_or(ActorError::Counter)?)
        .ok_or(ActorError::Backend)?;
    Ok(activation
        .min(a.deadlines.latest_new_exposure)
        .min(a.quote_expiry)
        .min(native_remaining))
}
fn disclosure_cutoff(a: &cec_swap_core::terms::Agreement, captured: Option<u64>) -> u64 {
    // A serialized absence cannot authenticate external public disclosure.
    // Until the daemon has that independently verified capability, even a
    // recovery request keeps the signed first-disclosure upper bound.
    // The shared engine's ClaimCec cutoff is native expiry; ClaimExternal has
    // the earlier latest_new_exposure cutoff and is handled by its own adapter.
    a.cec_expiry.min(captured.unwrap_or(a.cec_expiry))
}
fn native_encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, ActorError> {
    let raw = Zeroizing::new(serde_json::to_vec(value).map_err(|_| ActorError::Backend)?);
    if raw.len() > crate::indexed_store::MAX_VALUE {
        return Err(ActorError::Backend);
    }
    Ok(raw)
}
fn native_decode<T: for<'de> Deserialize<'de>>(value: &[u8]) -> Result<T, ActorError> {
    if value.len() > crate::indexed_store::MAX_VALUE {
        return Err(ActorError::Backend);
    }
    serde_json::from_slice(value).map_err(|_| ActorError::Backend)
}
fn queue_id(effect: &PreparedEffect) -> Id {
    queue_identity(effect.agreement_digest, effect.payload_digest)
}
fn queue_identity(agreement: Id, payload: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-WALLET-NATIVE-OUTBOX-v1\0");
    h.update(agreement);
    h.update(payload);
    h.finalize().into()
}
/// The wallet archive alone cannot authenticate the separate engine's latest
/// exposure watermark. Restore conservatively disables captured new funding;
/// exact original locators remain monitored and claim/refund recovery survives.
pub(crate) fn mark_restored_native_funding_uncertain(
    store: &mut crate::wallet_store::WalletStore,
) -> Result<(), ActorError> {
    // Even a recipient watch wallet may have no owned native intent or queue.
    // Ordinary financial operations do not consult this native exposure gate.
    store
        .runtime_commit(&[(
            RESTORED_EXPOSURE_GUARD.to_vec(),
            Some(native_encode(&true)?),
        )])
        .map_err(wallet_error)?;
    // A frozen intent/outbox may precede its queue row. The archive cannot prove
    // the separate engine's latest authority, so this durable gate covers all
    // captured preparation, including terminal rows outside the active index.
    if store.metadata().map_err(wallet_error)?.swap_count > 0
        || !store
            .native_queue_ids(None)
            .map_err(wallet_error)?
            .is_empty()
    {
        store
            .runtime_commit(&[(RESTORED_FUNDING_GUARD.to_vec(), Some(native_encode(&true)?))])
            .map_err(wallet_error)?;
    }
    let mut after = None;
    loop {
        let ids = store
            .native_queue_ids(after.as_ref())
            .map_err(wallet_error)?;
        if ids.is_empty() {
            return Ok(());
        }
        let mut changes = Vec::new();
        for id in &ids {
            let raw = store
                .runtime_record(&key(ROW_PREFIX, id))
                .map_err(wallet_error)?
                .ok_or(ActorError::Backend)?;
            let mut row: NativeOutbox = native_decode(&raw)?;
            if row.effect.action == Action::FundCec && !row.restore_uncertain {
                row.restore_uncertain = true;
                changes.push((key(ROW_PREFIX, id), Some(native_encode(&row)?)));
            }
        }
        if !changes.is_empty() {
            store.runtime_commit(&changes).map_err(wallet_error)?;
        }
        after = ids.last().copied();
    }
}
pub(crate) fn mark_restored_swap_role_uncertain(
    store: &mut crate::wallet_store::WalletStore,
) -> Result<(), ActorError> {
    store
        .runtime_commit(&[(RESTORED_FUNDING_GUARD.to_vec(), Some(native_encode(&true)?))])
        .map_err(wallet_error)
}
impl RuntimeBackend {
    fn native_restored_authority_uncertain(&mut self) -> Result<bool, ActorError> {
        Ok(self
            .wallet
            .runtime_record(RESTORED_EXPOSURE_GUARD)
            .map_err(wallet_error)?
            .is_some()
            || self
                .wallet
                .runtime_record(RESTORED_FUNDING_GUARD)
                .map_err(wallet_error)?
                .is_some())
    }
    fn native_first_disclosure_guard(&mut self, captured: Option<u64>) -> Result<bool, ActorError> {
        Ok(captured.is_none() || !self.native_restored_authority_uncertain()?)
    }
    fn native_public_recovery_authorized(
        &mut self,
        row: &NativeOutbox,
    ) -> Result<bool, ActorError> {
        let id = queue_id(&row.effect);
        let Some(raw) = self
            .wallet
            .runtime_record(&key(PUBLIC_RECOVERY_PREFIX, &id))
            .map_err(wallet_error)?
        else {
            return Ok(false);
        };
        let audit: PublicRecoveryAuthorization = native_decode(&raw)?;
        if audit.queue_id != id
            || audit.agreement != row.effect.agreement_digest
            || audit.payload != row.effect.payload_digest
            || audit.lock_id != row.lock_id
            || audit.original_disclosure_until != row.disclosure_valid_until
        {
            return Err(ActorError::Backend);
        }
        Ok(true)
    }
    fn authorize_native_public_recovery(&mut self, row: &NativeOutbox) -> Result<(), ActorError> {
        if row.disclosure_valid_until.is_none() && !self.native_restored_authority_uncertain()? {
            return Ok(());
        }
        if row.effect.action != Action::ClaimCec
            || self
                .view
                .swap_record(&row.lock_id)
                .map_err(|_| ActorError::Backend)?
                .is_none_or(|r| r.status != cec_ledger::SwapStatus::Active)
        {
            return Err(ActorError::Backend);
        }
        if self.native_public_recovery_authorized(row)? {
            return Ok(());
        }
        // This is a new retained owner authorization, separate from selected
        // protective completion. Preserve that completion's existing backing
        // while admitting the audit plus the subsequent bounded queue commit.
        self.wallet
            .store
            .native_authorization_headroom()
            .map_err(wallet_error)?;
        let id = queue_id(&row.effect);
        let (block_hash, _) = self
            .view
            .authenticated_native_cursor()
            .map_err(|_| ActorError::Backend)?;
        let audit = PublicRecoveryAuthorization {
            generation: self.meta.generation()?,
            queue_id: id,
            agreement: row.effect.agreement_digest,
            payload: row.effect.payload_digest,
            lock_id: row.lock_id,
            original_disclosure_until: row.disclosure_valid_until,
            height: self.view.height(),
            state_hash: self.view.state_hash(),
            block_hash,
        };
        // Only explicit authenticated SubmitNone calls this function. This is
        // renewed owner-local financial authority, not an external public proof.
        // Keep the original Some refusal cap and append its exact recovery audit.
        self.wallet
            .runtime_commit(&[
                (
                    key(PUBLIC_RECOVERY_PREFIX, &id),
                    Some(native_encode(&audit)?),
                ),
                (META_KEY.to_vec(), Some(encode(&self.meta)?)),
            ])
            .map_err(wallet_error)?;
        self.wallet
            .refresh_view(&mut self.view)
            .map_err(wallet_error)
    }
    pub(super) fn completed_native_transitions(
        &mut self,
        completed: &mut cec_abci::incremental::CompletedReplay,
    ) -> Result<(bool, bool), ActorError> {
        let mut after = None;
        let mut count = 0usize;
        let (mut seal, mut fund) = (false, false);
        loop {
            let ids = self
                .wallet
                .store
                .native_queue_ids(after.as_ref())
                .map_err(wallet_error)?;
            if ids.is_empty() {
                return Ok((seal, fund));
            }
            for id in &ids {
                count += 1;
                if count > 128 {
                    return Err(ActorError::Backend);
                }
                let raw = self
                    .wallet
                    .runtime_record(&key(ROW_PREFIX, id))
                    .map_err(wallet_error)?
                    .ok_or(ActorError::Backend)?;
                let row: NativeOutbox = native_decode(&raw)?;
                if row.effect.action != Action::FundCec {
                    continue;
                }
                let old = self
                    .view
                    .swap_record(&row.lock_id)
                    .map_err(|_| ActorError::Backend)?;
                let new = completed
                    .swap_record(&row.lock_id)
                    .map_err(|_| ActorError::Backend)?;
                if let Some(new) = new {
                    if new.lock_id != row.lock_id
                        || cec_api::encode(&new.lock) != row.context.lock_b64
                    {
                        return Err(ActorError::Backend);
                    }
                    seal |= old.is_none();
                    fund |= matches!(
                        new.status,
                        cec_ledger::SwapStatus::Active
                            | cec_ledger::SwapStatus::Claimed
                            | cec_ledger::SwapStatus::Refunded
                    ) && old.as_ref().is_none_or(|r| {
                        !matches!(
                            r.status,
                            cec_ledger::SwapStatus::Active
                                | cec_ledger::SwapStatus::Claimed
                                | cec_ledger::SwapStatus::Refunded
                        )
                    });
                }
            }
            after = ids.last().copied();
        }
    }
    pub(super) fn native_queue_row(&mut self, id: Id) -> Result<bool, ActorError> {
        Ok(self
            .wallet
            .runtime_record(&key(ROW_PREFIX, &id))
            .map_err(wallet_error)?
            .is_some())
    }
    pub(super) fn apply_swap_network(
        &mut self,
        ticket: JobTicket,
        reported: bool,
    ) -> Result<Apply, ActorError> {
        let raw = self
            .wallet
            .runtime_record(&key(ROW_PREFIX, &ticket.id))
            .map_err(wallet_error)?
            .ok_or(ActorError::Backend)?;
        let mut row: NativeOutbox = native_decode(&raw)?;
        if row.terminal || row.generation != ticket.generation {
            return Ok(Apply::StaleRetained);
        }
        row.after_ms = self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
        self.wallet
            .native_control_commit(
                &row.control_identity()?,
                crate::wallet_store::NativeControlPhase::Result {
                    generation: ticket.generation,
                },
                &[(key(ROW_PREFIX, &ticket.id), Some(native_encode(&row)?))],
            )
            .map_err(wallet_error)?;
        self.wallet
            .refresh_view(&mut self.view)
            .map_err(wallet_error)?;
        Ok(if reported {
            Apply::Applied
        } else {
            Apply::DeferredRetained
        })
    }
    pub(super) fn select_swap_network(
        &mut self,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        let ids = self
            .wallet
            .store
            .native_queue_ids(self.meta.native_queue_cursor.as_ref())
            .map_err(wallet_error)?;
        if ids.is_empty() {
            self.meta.native_queue_cursor = None;
            return Ok(None);
        }
        let id = ids[0];
        self.meta.native_queue_cursor = Some(id);
        if self.flights.contains_key(&id) {
            return Ok(None);
        }
        let raw = self
            .wallet
            .runtime_record(&key(ROW_PREFIX, &id))
            .map_err(wallet_error)?
            .ok_or(ActorError::Backend)?;
        let mut row: NativeOutbox = native_decode(&raw)?;
        let now = self.clock()?;
        if row.terminal || self.meta.paused || now < row.after_ms.min(now.saturating_add(30_000)) {
            return Ok(None);
        }
        let lock = self.native_verified(&row.context)?;
        if row.lock_id != *lock.lock_id() || queue_id(&row.effect) != id {
            return Err(ActorError::Backend);
        }
        let control = self.native_control(&row.context, &row.effect, &lock)?;
        let record = self
            .view
            .swap_record(&row.lock_id)
            .map_err(|_| ActorError::Backend)?;
        let finalized = record.as_ref().is_some_and(|r| match row.effect.action {
            Action::FundCec => matches!(
                r.status,
                cec_ledger::SwapStatus::Active
                    | cec_ledger::SwapStatus::Claimed
                    | cec_ledger::SwapStatus::Refunded
            ),
            Action::ClaimCec => r.status == cec_ledger::SwapStatus::Claimed,
            Action::RefundCec => r.status == cec_ledger::SwapStatus::Refunded,
            _ => false,
        });
        if finalized {
            // Old queue schemas have no control backing. Establish it under
            // current admission before altering terminal bookkeeping; Observe
            // and protected release scanning remain available on refusal.
            match self.wallet.native_control_commit(
                &row.control_identity()?,
                crate::wallet_store::NativeControlPhase::Queue,
                &[],
            ) {
                Ok(()) => (),
                Err(WalletError::Limit) => return Ok(None),
                Err(error) => return Err(wallet_error(error)),
            }
            row.terminal = true;
            let mut next_meta = self.meta.clone();
            next_meta.swap_network_active = next_meta
                .swap_network_active
                .checked_sub(1)
                .ok_or(ActorError::Counter)?;
            self.wallet
                .native_control_commit(
                    &row.control_identity()?,
                    crate::wallet_store::NativeControlPhase::Terminal,
                    &[
                        (key(ROW_PREFIX, &id), Some(native_encode(&row)?)),
                        (key(QUEUE_PREFIX, &id), None),
                        (META_KEY.to_vec(), Some(encode(&next_meta)?)),
                    ],
                )
                .map_err(wallet_error)?;
            self.meta = next_meta;
            self.wallet
                .refresh_view(&mut self.view)
                .map_err(wallet_error)?;
            return Ok(None);
        }
        if row.restore_uncertain && row.effect.action == Action::FundCec {
            return Ok(None);
        }
        let uncertainty = self
            .swap_clock_uncertainty
            .ok_or(ActorError::Backend)?
            .max(row.context.agreement.deadlines.clock_uncertainty);
        let mut funding = None;
        let (request, deadline_unix) = match control {
            Control::Seal { lock } => {
                if self.native_funding_guard().is_err() {
                    return Ok(None);
                }
                let Some(captured_until) = row.funding_valid_until else {
                    return Ok(None);
                };
                let deadline =
                    funding_cutoff(&row.context.agreement, uncertainty)?.min(captured_until);
                let latest = native_latest_time(uncertainty)?;
                let context = cec_core::block_context::BlockContext {
                    height: self.view.height(),
                    time: self.view.consensus_time(),
                };
                if latest >= deadline
                    || crate::swap_native::validate_native_funding_time(
                        &row.context.agreement,
                        context,
                        latest,
                    )
                    .is_err()
                {
                    return Ok(None);
                }
                funding = Some((row.context.agreement.clone(), context));
                let request = match record.map(|r| (r.status, r.seal_id)) {
                    None => Request::SubmitSwapSeal {
                        lock_b64: cec_api::encode(&lock),
                    },
                    Some((cec_ledger::SwapStatus::Sealed, seal)) => Request::FundSwap {
                        seal_id_hex: hex::encode(seal),
                    },
                    _ => return Ok(None),
                };
                (request, Some(deadline))
            }
            Control::Claim { lock_id, secret } => {
                let public_recovery = self.native_public_recovery_authorized(&row)?;
                if !self.native_first_disclosure_guard(row.disclosure_valid_until)?
                    && !public_recovery
                {
                    return Ok(None);
                }
                if record.is_none_or(|r| r.status != cec_ledger::SwapStatus::Active)
                    || self.native_safety_time()? >= row.context.agreement.cec_expiry
                {
                    return Ok(None);
                }
                (
                    Request::ClaimSwap {
                        lock_id_hex: hex::encode(lock_id),
                        secret_b64: cec_api::encode(&secret),
                    },
                    Some(disclosure_cutoff(
                        &row.context.agreement,
                        if public_recovery {
                            None
                        } else {
                            row.disclosure_valid_until
                        },
                    )),
                )
            }
            Control::Refund { lock_id } => {
                let time = u64::try_from(
                    self.view
                        .consensus_time()
                        .ok_or(ActorError::Backend)?
                        .seconds,
                )
                .map_err(|_| ActorError::Backend)?;
                if record.is_none_or(|r| r.status != cec_ledger::SwapStatus::Active)
                    || time < row.context.agreement.cec_expiry
                {
                    return Ok(None);
                }
                (
                    Request::RefundSwap {
                        lock_id_hex: hex::encode(lock_id),
                    },
                    None,
                )
            }
            _ => return Err(ActorError::Backend),
        };
        // Initial protective dispatch/result/terminal are already backed. A
        // repeat atomically admits two new commit units, records the bounded
        // attempt and draws its selection unit before any worker can export.
        row.generation = self.meta.generation()?;
        row.after_ms = now.checked_add(1000).ok_or(ActorError::Counter)?;
        match self.wallet.native_control_commit(
            &row.control_identity()?,
            crate::wallet_store::NativeControlPhase::Select {
                generation: row.generation,
            },
            &[
                (key(ROW_PREFIX, &id), Some(native_encode(&row)?)),
                (META_KEY.to_vec(), Some(encode(&self.meta)?)),
            ],
        ) {
            Ok(()) => (),
            Err(WalletError::Limit) => return Ok(None),
            Err(error) => return Err(wallet_error(error)),
        }
        self.wallet
            .refresh_view(&mut self.view)
            .map_err(wallet_error)?;
        let ticket = JobTicket {
            id,
            generation: row.generation,
        };
        let clock = Arc::new(
            JobClock::new(self.report_origin)
                .with_submission_counter(self.financial_submissions.clone()),
        );
        self.flights.insert(
            id,
            Flight {
                ticket,
                pool: Pool::Network,
                clock: clock.clone(),
            },
        );
        let address = self.endpoint();
        Ok(Some(WorkJob::Network {
            ticket,
            job: NativeNetworkJob::Swap {
                clock,
                request,
                address,
                config: self.config.clone(),
                deadline_unix,
                uncertainty,
                funding,
            },
        }))
    }
    pub(crate) fn set_swap_clock_uncertainty(&mut self, uncertainty: Option<u64>) {
        self.swap_clock_uncertainty = uncertainty.filter(|v| *v > 0 && *v <= 86400);
    }
    fn native_safety_time(&self) -> Result<u64, ActorError> {
        let uncertainty = self.swap_clock_uncertainty.ok_or(ActorError::Backend)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ActorError::Backend)?;
        now.as_secs()
            .checked_add(u64::from(now.subsec_nanos() > 0))
            .and_then(|s| s.checked_add(uncertainty))
            .ok_or(ActorError::Counter)
    }
    fn native_verified(
        &mut self,
        context: &NativeSwapContext,
    ) -> Result<VerifiedSwapLock, ActorError> {
        if context.quote.verify().map_err(|_| ActorError::Backend)?
            != context
                .agreement
                .digest()
                .map_err(|_| ActorError::Backend)?
        {
            return Err(ActorError::Backend);
        }
        use cec_swap_core::terms::ExternalNetwork;
        match &context.agreement.external {
            ExternalNetwork::BaseUsdc {
                chain_id: 8453 | 84532,
                ..
            } => return Err(ActorError::Backend),
            ExternalNetwork::Bitcoin { genesis, .. }
                if hex::encode(genesis)
                    != "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f" =>
            {
                return Err(ActorError::Backend);
            }
            _ => {}
        }
        let bytes = Zeroizing::new(
            cec_api::decode(&context.lock_b64, cec_crypto::swap::SWAP_LOCK_BYTES)
                .map_err(|_| ActorError::Backend)?,
        );
        let raw = Zeroizing::new(
            cec_api::decode(&context.salt_b64, 32).map_err(|_| ActorError::Backend)?,
        );
        let salt = Secret::from_bytes(raw.as_slice().try_into().map_err(|_| ActorError::Backend)?);
        let lock = self
            .wallet
            .verified_swap_lock(&self.crypto, &mut self.view, &bytes)
            .map_err(wallet_error)?;
        crate::swap_native::validate_agreement_native_terms(&lock, &context.agreement, &salt)
            .map_err(|_| ActorError::Backend)?;
        let fvk = self.wallet.swap_viewing_key().map_err(wallet_error)?;
        crate::swap_native::validate_native_wallet_payout(
            &lock,
            &context.agreement,
            context.role,
            &fvk,
        )
        .map_err(|_| ActorError::Backend)?;
        Ok(lock)
    }
    fn native_control(
        &self,
        context: &NativeSwapContext,
        effect: &PreparedEffect,
        lock: &VerifiedSwapLock,
    ) -> Result<Control, ActorError> {
        if effect.agreement_digest
            != context
                .agreement
                .digest()
                .map_err(|_| ActorError::Backend)?
            || effect.adapter_version != 1
            || effect.signer.scheme != SignerScheme::CecNative
            || effect.payload_digest != <Id>::from(Sha256::digest(&effect.payload))
            || effect.replacement_of.is_some()
        {
            return Err(ActorError::Backend);
        }
        let c = Control::decode_entry(
            &effect.payload,
            &self.view.context(),
            self.view.network_descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
            effect.payload.len(),
            cec_crypto::swap::SWAP_LOCK_BYTES,
        )
        .map_err(|_| ActorError::Backend)?;
        match (&c, effect.action) {
            (Control::Seal { lock: bytes }, Action::FundCec)
                if cec_api::encode(bytes) == context.lock_b64
                    && context.role == cec_swap_core::terms::Role::CecContributor
                    && effect.fee == u128::from(context.agreement.fees.cec_native_fee) => {}
            (Control::Claim { lock_id, secret }, Action::ClaimCec)
                if lock_id == lock.lock_id()
                    && context.role == cec_swap_core::terms::Role::ExternalContributor
                    && cec_crypto::swap::secret_hash(secret) == context.agreement.hashlock
                    && effect.fee == 0 => {}
            (Control::Refund { lock_id }, Action::RefundCec)
                if lock_id == lock.lock_id()
                    && context.role == cec_swap_core::terms::Role::CecContributor
                    && effect.fee == 0 => {}
            _ => return Err(ActorError::Backend),
        }
        Ok(c)
    }
    fn native_funding_guard(&mut self) -> Result<(), ActorError> {
        let status = self.wallet.runtime_status().map_err(wallet_error)?.0;
        if status.seed_only_guard
            || status.contradiction_guard
            || self
                .wallet
                .runtime_record(RESTORED_FUNDING_GUARD)
                .map_err(wallet_error)?
                .is_some()
        {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
    fn native_funding_time_guard(
        &self,
        a: &cec_swap_core::terms::Agreement,
        captured_until: Option<u64>,
    ) -> Result<(), ActorError> {
        let uncertainty = self
            .swap_clock_uncertainty
            .ok_or(ActorError::Backend)?
            .max(a.deadlines.clock_uncertainty);
        let latest = native_latest_time(uncertainty)?;
        let cap = captured_until
            .ok_or(ActorError::Backend)?
            .min(funding_cutoff(a, uncertainty)?);
        if latest >= cap {
            return Err(ActorError::Backend);
        }
        let context = cec_core::block_context::BlockContext {
            height: self.view.height(),
            time: self.view.consensus_time(),
        };
        crate::swap_native::validate_native_funding_time(a, context, latest)
            .map_err(|_| ActorError::Backend)
    }
    pub(super) fn swap_native_command(
        &mut self,
        command: SwapNativeCommand,
    ) -> Result<RuntimeResponse, ActorError> {
        if self.scan.is_some() {
            return Ok(deferred());
        }
        let context = match &command {
            SwapNativeCommand::ReceivedSpent { context, .. }
            | SwapNativeCommand::Observe { context }
            | SwapNativeCommand::ObservePublic { context }
            | SwapNativeCommand::Prepare { context, .. }
            | SwapNativeCommand::Validate { context, .. }
            | SwapNativeCommand::Submit { context, .. }
            | SwapNativeCommand::AuthorizeFunding { context, .. } => context,
        };
        let lock = match self.native_verified(context) {
            Ok(lock) => lock,
            Err(_) => return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused)),
        };
        let record = self
            .view
            .swap_record(lock.lock_id())
            .map_err(|_| ActorError::Backend)?;
        if record.as_ref().is_some_and(|r| {
            r.lock_id != *lock.lock_id()
                || r.scope != *lock.nullifiers()
                || cec_api::encode(&r.lock) != context.lock_b64
        }) {
            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
        }
        let observed = u64::try_from(
            self.view
                .consensus_time()
                .ok_or(ActorError::Backend)?
                .seconds,
        )
        .map_err(|_| ActorError::Backend)?;
        let public_observation = matches!(&command, SwapNativeCommand::ObservePublic { .. });
        let result = match command {
            SwapNativeCommand::ReceivedSpent {
                context,
                branch,
                ordinary_txid,
            } => {
                if !matches!(
                    (context.role, branch),
                    (
                        cec_swap_core::terms::Role::ExternalContributor,
                        crate::runtime_ipc::NativeBranch::Claim
                    ) | (
                        cec_swap_core::terms::Role::CecContributor,
                        crate::runtime_ipc::NativeBranch::Refund
                    )
                ) {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                let Some(record) = record else {
                    return Ok(RuntimeResponse::refused(ResponseCode::HistoryNotReady));
                };
                let selected = match branch {
                    crate::runtime_ipc::NativeBranch::Claim => SwapBranch::Claim,
                    crate::runtime_ipc::NativeBranch::Refund => SwapBranch::Refund,
                };
                let (owned_outputs, spendable_outputs, consumed_by_ordinary_tx, ordinary_included) =
                    match self.wallet.native_release_provenance(
                        &mut self.view,
                        &self.crypto,
                        &lock,
                        &record,
                        selected,
                        ordinary_txid,
                        &context.agreement,
                    ) {
                        Ok(data) => data,
                        Err(_) => {
                            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                        }
                    };
                let (block_hash, parent_hash) = self
                    .view
                    .authenticated_native_cursor()
                    .map_err(|_| ActorError::Backend)?;
                SwapNativeResponse::ReceivedSpent {
                    lock_id: *lock.lock_id(),
                    branch,
                    ordinary_txid,
                    owned_outputs,
                    spendable_outputs,
                    consumed_by_ordinary_tx,
                    ordinary_included,
                    release_height: record.resolution_height.ok_or(ActorError::Backend)?,
                    release_index: record.resolution_index.ok_or(ActorError::Backend)?,
                    release_first_position: record.first_position.ok_or(ActorError::Backend)?,
                    checkpoint: NativeCursor {
                        height: self.view.height(),
                        block_hash,
                        parent_hash,
                        native_time: observed,
                        undo_digest: self.view.state_hash(),
                    },
                }
            }
            SwapNativeCommand::AuthorizeFunding {
                context,
                effect,
                intent,
                funding_valid_until,
            } => {
                if self.meta.paused
                    || self.native_funding_guard().is_err()
                    || effect.action != Action::FundCec
                    || self
                        .native_funding_time_guard(&context.agreement, Some(funding_valid_until))
                        .is_err()
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                self.native_control(&context, &effect, &lock)?;
                let original = self
                    .wallet
                    .store
                    .swap_outbox_for_lock(lock.lock_id())
                    .map_err(wallet_error)?
                    .ok_or(ActorError::Backend)?;
                let mut canonical_inputs = original.inputs;
                canonical_inputs.sort();
                if canonical_inputs != *lock.nullifiers()
                    || cec_api::encode(&original.bytes) != context.lock_b64
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                for nf in &original.inputs {
                    if self
                        .wallet
                        .store
                        .lock_data(nf)
                        .map_err(wallet_error)?
                        .is_none_or(|l| l.original != original.id || l.current_child.is_some())
                    {
                        return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                    }
                }
                let id = queue_id(&effect);
                let old = self
                    .wallet
                    .runtime_record(&key(ROW_PREFIX, &id))
                    .map_err(wallet_error)?;
                let is_new = old.is_none();
                let mut row = match old {
                    Some(raw) => {
                        let row: NativeOutbox = native_decode(&raw)?;
                        if row.restore_uncertain
                            || row.authorization_intent.is_some_and(|old| old != intent)
                            || native_encode(&row.effect)?.as_slice()
                                != native_encode(&effect)?.as_slice()
                            || row.context.lock_b64 != context.lock_b64
                            || row.context.quote.verify().ok() != context.quote.verify().ok()
                        {
                            return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                        }
                        row
                    }
                    None => {
                        if self.meta.swap_network_active >= 128 {
                            return Ok(RuntimeResponse::refused(ResponseCode::CapacityDeferred));
                        }
                        NativeOutbox {
                            context,
                            effect: effect.clone(),
                            lock_id: *lock.lock_id(),
                            generation: 0,
                            after_ms: 0,
                            terminal: false,
                            restore_uncertain: false,
                            funding_valid_until: None,
                            disclosure_valid_until: None,
                            authorization_intent: Some(intent),
                            authorization_sequence: 0,
                        }
                    }
                };
                if !row.terminal {
                    let uncertainty = self
                        .swap_clock_uncertainty
                        .ok_or(ActorError::Backend)?
                        .max(row.context.agreement.deadlines.clock_uncertainty);
                    let latest = native_latest_time(uncertainty)?;
                    let age = row
                        .context
                        .agreement
                        .deadlines
                        .max_observation_age
                        .min(row.context.agreement.deadlines.cec_clock_lag_max);
                    let native_seconds =
                        u64::try_from(observed).map_err(|_| ActorError::Backend)?;
                    let server_fresh_until = native_seconds
                        .checked_add(age)
                        .and_then(|s| s.checked_add(1))
                        .ok_or(ActorError::Counter)?;
                    let renewed = funding_valid_until
                        .min(funding_cutoff(&row.context.agreement, uncertainty)?)
                        .min(server_fresh_until);
                    if renewed <= latest {
                        return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                    }
                    // A duplicate current authorization leaves exact history unchanged.
                    if row
                        .funding_valid_until
                        .is_none_or(|old| old <= latest || renewed < old)
                    {
                        let previous_until = row.funding_valid_until;
                        row.authorization_sequence = row
                            .authorization_sequence
                            .checked_add(1)
                            .ok_or(ActorError::Counter)?;
                        if row.authorization_sequence > 128 {
                            return Ok(RuntimeResponse::refused(ResponseCode::CapacityDeferred));
                        }
                        row.authorization_intent = Some(intent);
                        row.funding_valid_until = Some(renewed);
                        row.after_ms = 0;
                        row.generation = self.meta.generation()?;
                        let (block_hash, _) = self
                            .view
                            .authenticated_native_cursor()
                            .map_err(|_| ActorError::Backend)?;
                        let audit = FundingAuthorizationAudit {
                            sequence: row.authorization_sequence,
                            generation: row.generation,
                            agreement: effect.agreement_digest,
                            payload: effect.payload_digest,
                            intent,
                            lock_id: row.lock_id,
                            original_wallet_intent: original.id,
                            previous_until,
                            renewed_until: renewed,
                            height: self.view.height(),
                            state_hash: self.view.state_hash(),
                            block_hash,
                            consensus_time: self
                                .view
                                .consensus_time()
                                .ok_or(ActorError::Backend)?,
                        };
                        let mut audit_key = key(b"native-funding-authorization/", &id);
                        audit_key.extend(row.authorization_sequence.to_be_bytes());
                        if self
                            .wallet
                            .runtime_record(&audit_key)
                            .map_err(wallet_error)?
                            .is_some()
                        {
                            return Err(ActorError::Backend);
                        }
                        if self.wallet.store.native_authorization_headroom().is_err() {
                            return Ok(RuntimeResponse::refused(ResponseCode::CapacityDeferred));
                        }
                        let mut next_meta = self.meta.clone();
                        if is_new {
                            next_meta.swap_network_active += 1;
                        }
                        if let Err(error) = self.wallet.native_control_commit(
                            &row.control_identity()?,
                            crate::wallet_store::NativeControlPhase::Queue,
                            &[
                                (key(ROW_PREFIX, &id), Some(native_encode(&row)?)),
                                (key(QUEUE_PREFIX, &id), Some(native_encode(&id)?)),
                                (audit_key, Some(native_encode(&audit)?)),
                                (META_KEY.to_vec(), Some(encode(&next_meta)?)),
                            ],
                        ) {
                            if matches!(error, WalletError::Limit) {
                                return Ok(RuntimeResponse::refused(
                                    ResponseCode::CapacityDeferred,
                                ));
                            }
                            return Err(wallet_error(error));
                        }
                        self.meta = next_meta;
                        self.wallet
                            .refresh_view(&mut self.view)
                            .map_err(wallet_error)?;
                    }
                }
                SwapNativeResponse::Queued {
                    receipt: Receipt {
                        locator: lock.lock_id().to_vec(),
                        payload_digest: effect.payload_digest,
                    },
                }
            }
            SwapNativeCommand::Observe { context }
            | SwapNativeCommand::ObservePublic { context } => {
                let (block_hash, parent_hash) = self
                    .view
                    .authenticated_native_cursor()
                    .map_err(|_| ActorError::Backend)?;
                let mut state = match record.as_ref().map(|r| r.status) {
                    None => LegState::Unfunded,
                    Some(cec_ledger::SwapStatus::Sealed) => LegState::Preparing,
                    Some(cec_ledger::SwapStatus::Active) => LegState::Funded(FundedLeg {
                        agreement_digest: context
                            .agreement
                            .digest()
                            .map_err(|_| ActorError::Backend)?,
                        locator: lock.lock_id().to_vec(),
                        assurance: Assurance::CanonicalFinalized,
                        block_hash,
                        cec_branches: Some([
                            Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
                            Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
                        ]),
                    }),
                    Some(cec_ledger::SwapStatus::Claimed) => LegState::Claimed {
                        locator: lock.lock_id().to_vec(),
                        assurance: Assurance::CanonicalFinalized,
                    },
                    Some(cec_ledger::SwapStatus::Refunded) => LegState::Refunded {
                        locator: lock.lock_id().to_vec(),
                        assurance: Assurance::CanonicalFinalized,
                    },
                    _ => LegState::Attention,
                };
                if matches!(state, LegState::Unfunded | LegState::Preparing) {
                    if self
                        .wallet
                        .runtime_record(RESTORED_FUNDING_GUARD)
                        .map_err(wallet_error)?
                        .is_some()
                    {
                        state = LegState::Attention;
                    }
                    let payload = Control::Seal {
                        lock: cec_api::decode(&context.lock_b64, cec_crypto::swap::SWAP_LOCK_BYTES)
                            .map_err(|_| ActorError::Backend)?,
                    }
                    .encode_entry()
                    .map_err(|_| ActorError::Backend)?;
                    let id = queue_identity(
                        context
                            .agreement
                            .digest()
                            .map_err(|_| ActorError::Backend)?,
                        Sha256::digest(payload).into(),
                    );
                    if let Some(raw) = self
                        .wallet
                        .runtime_record(&key(ROW_PREFIX, &id))
                        .map_err(wallet_error)?
                    {
                        if native_decode::<NativeOutbox>(&raw)?.restore_uncertain {
                            state = LegState::Attention;
                        }
                    }
                }
                let cursor = NativeCursor {
                    height: self.view.height(),
                    block_hash,
                    parent_hash,
                    native_time: observed,
                    undo_digest: self.view.state_hash(),
                };
                let latest = self.native_safety_time()?;
                if public_observation {
                    let selected = match (&state, context.role) {
                        (
                            LegState::Claimed { .. },
                            cec_swap_core::terms::Role::ExternalContributor,
                        ) => Some(SwapBranch::Claim),
                        (LegState::Refunded { .. }, cec_swap_core::terms::Role::CecContributor) => {
                            Some(SwapBranch::Refund)
                        }
                        _ => None,
                    };
                    let recipient_spendable = if let Some(branch) = selected {
                        match self.wallet.native_public_recipient_spendable(
                            &mut self.view,
                            &self.crypto,
                            &lock,
                            record.as_ref().ok_or(ActorError::Backend)?,
                            branch,
                            &context.agreement,
                        ) {
                            Ok(ready) => ready,
                            Err(_) => {
                                return Ok(RuntimeResponse::refused(ResponseCode::HistoryNotReady));
                            }
                        }
                    } else {
                        false
                    };
                    let evidence = crate::swap_native::native_public_evidence(
                        state,
                        cursor,
                        self.view.consensus_time().ok_or(ActorError::Backend)?,
                        [
                            Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
                            Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
                        ],
                        recipient_spendable,
                        latest,
                    )
                    .map_err(|_| ActorError::Backend)?;
                    SwapNativeResponse::ObservationPublic {
                        version: 2,
                        evidence,
                        common_now_latest: latest,
                    }
                } else {
                    SwapNativeResponse::Observation {
                        state,
                        cursor,
                        common_now_latest: latest,
                        common_now_earliest: observed,
                    }
                }
            }
            SwapNativeCommand::Prepare {
                context,
                action,
                intent: _,
                signer,
                secret_b64,
                funding_valid_until,
                disclosure_valid_until,
            } => {
                if action == Action::ClaimCec
                    && !self.native_first_disclosure_guard(disclosure_valid_until)?
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                if action == Action::FundCec
                    && (self.native_funding_guard().is_err()
                        || self
                            .native_funding_time_guard(&context.agreement, funding_valid_until)
                            .is_err())
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                if signer.scheme != SignerScheme::CecNative {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                let control = match action {
                    Action::FundCec
                        if context.role == cec_swap_core::terms::Role::CecContributor =>
                    {
                        Control::Seal {
                            lock: cec_api::decode(
                                &context.lock_b64,
                                cec_crypto::swap::SWAP_LOCK_BYTES,
                            )
                            .map_err(|_| ActorError::Backend)?,
                        }
                    }
                    Action::ClaimCec
                        if context.role == cec_swap_core::terms::Role::ExternalContributor
                            && observed < context.agreement.cec_expiry
                            && self.native_safety_time()? < context.agreement.cec_expiry
                            && native_latest_time(
                                self.swap_clock_uncertainty
                                    .unwrap_or(0)
                                    .max(context.agreement.deadlines.clock_uncertainty),
                            )
                            .is_ok_and(|latest| {
                                latest
                                    < disclosure_cutoff(&context.agreement, disclosure_valid_until)
                            })
                            && record
                                .as_ref()
                                .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active) =>
                    {
                        let secret = Zeroizing::new(
                            cec_api::decode(secret_b64.as_deref().ok_or(ActorError::Backend)?, 32)
                                .map_err(|_| ActorError::Backend)?,
                        );
                        let secret = secret
                            .as_slice()
                            .try_into()
                            .map_err(|_| ActorError::Backend)?;
                        if cec_crypto::swap::secret_hash(&secret) != context.agreement.hashlock {
                            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                        }
                        Control::Claim {
                            lock_id: *lock.lock_id(),
                            secret,
                        }
                    }
                    Action::RefundCec
                        if context.role == cec_swap_core::terms::Role::CecContributor
                            && observed >= context.agreement.cec_expiry
                            && record
                                .as_ref()
                                .is_some_and(|r| r.status == cec_ledger::SwapStatus::Active) =>
                    {
                        Control::Refund {
                            lock_id: *lock.lock_id(),
                        }
                    }
                    _ => return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused)),
                };
                let payload = control.encode_entry().map_err(|_| ActorError::Backend)?;
                SwapNativeResponse::Prepared {
                    effect: PreparedEffect {
                        action,
                        agreement_digest: context
                            .agreement
                            .digest()
                            .map_err(|_| ActorError::Backend)?,
                        adapter_version: 1,
                        payload_digest: Sha256::digest(&payload).into(),
                        payload,
                        signer,
                        fee: if action == Action::FundCec {
                            u128::from(context.agreement.fees.cec_native_fee)
                        } else {
                            0
                        },
                        replacement_of: None,
                    },
                }
            }
            SwapNativeCommand::Validate { context, effect } => {
                if self.native_control(&context, &effect, &lock).is_err() {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                SwapNativeResponse::Validated
            }
            SwapNativeCommand::Submit {
                context,
                effect,
                funding_valid_until,
                disclosure_valid_until,
            } => {
                if effect.action == Action::ClaimCec
                    && !self.native_first_disclosure_guard(disclosure_valid_until)?
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                if effect.action == Action::FundCec {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                if self.meta.paused {
                    return Ok(deferred());
                }
                if effect.action == Action::FundCec
                    && (self.native_funding_guard().is_err()
                        || self
                            .native_funding_time_guard(&context.agreement, funding_valid_until)
                            .is_err())
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                self.native_control(&context, &effect, &lock)?;
                if effect.action == Action::ClaimCec
                    && native_latest_time(
                        self.swap_clock_uncertainty
                            .unwrap_or(0)
                            .max(context.agreement.deadlines.clock_uncertainty),
                    )
                    .map_or(true, |latest| {
                        latest >= disclosure_cutoff(&context.agreement, disclosure_valid_until)
                    })
                {
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
                let id = queue_id(&effect);
                let old = self
                    .wallet
                    .runtime_record(&key(ROW_PREFIX, &id))
                    .map_err(wallet_error)?;
                if let Some(old) = old {
                    let row: NativeOutbox = native_decode(&old)?;
                    if row.restore_uncertain && effect.action == Action::FundCec {
                        return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                    }
                    if native_encode(&row.effect)?.as_slice() != native_encode(&effect)?.as_slice()
                        || row.context.lock_b64 != context.lock_b64
                        || row.context.agreement.digest().ok() != context.agreement.digest().ok()
                    {
                        return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                    }
                    if effect.action == Action::ClaimCec && disclosure_valid_until.is_none() {
                        self.authorize_native_public_recovery(&row)?;
                    }
                } else {
                    if self.meta.swap_network_active >= 128 {
                        return Ok(RuntimeResponse::refused(ResponseCode::CapacityDeferred));
                    }
                    let row = NativeOutbox {
                        context,
                        effect: effect.clone(),
                        lock_id: *lock.lock_id(),
                        generation: 0,
                        after_ms: 0,
                        terminal: false,
                        restore_uncertain: false,
                        funding_valid_until,
                        disclosure_valid_until,
                        authorization_intent: None,
                        authorization_sequence: 0,
                    };
                    if effect.action == Action::ClaimCec && disclosure_valid_until.is_none() {
                        self.authorize_native_public_recovery(&row)?;
                    }
                    let mut next_meta = self.meta.clone();
                    next_meta.swap_network_active += 1;
                    if let Err(error) = self.wallet.native_control_commit(
                        &row.control_identity()?,
                        crate::wallet_store::NativeControlPhase::Queue,
                        &[
                            (key(ROW_PREFIX, &id), Some(native_encode(&row)?)),
                            (key(QUEUE_PREFIX, &id), Some(native_encode(&id)?)),
                            (META_KEY.to_vec(), Some(encode(&next_meta)?)),
                        ],
                    ) {
                        if matches!(error, WalletError::Limit) {
                            return Ok(RuntimeResponse::refused(ResponseCode::CapacityDeferred));
                        }
                        return Err(wallet_error(error));
                    }
                    self.meta = next_meta;
                    self.wallet
                        .refresh_view(&mut self.view)
                        .map_err(wallet_error)?;
                }
                SwapNativeResponse::Queued {
                    receipt: Receipt {
                        locator: lock.lock_id().to_vec(),
                        payload_digest: effect.payload_digest,
                    },
                }
            }
        };
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.swap_native = Some(result);
        Ok(response)
    }
}
