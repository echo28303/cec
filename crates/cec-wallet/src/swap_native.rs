//! Native half of BTC/Base pair adapters. Every observation comes from the
//! wallet's protected replay; transport acknowledgements never grant finality.
use crate::Wallet;
use cec_core::swap::Control;
use cec_crypto::{
    NativeCrypto,
    swap::{SwapBranch, VerifiedSwapLock},
};
use cec_swap_core::{
    Error, Result, Secret,
    adapter::*,
    terms::{Agreement, Role},
};
use sha2::{Digest, Sha256};

/// Read-only recognition binds the retained control's canonical bytes and its
/// original locator. The caller must independently authenticate native finality.
pub(crate) fn completed_control_binding(
    a: &Agreement,
    e: &PreparedEffect,
    lock: &[u8],
    id: [u8; 32],
) -> Result<()> {
    if e.agreement_digest != a.digest()?
        || e.adapter_version != 1
        || e.signer.scheme != SignerScheme::CecNative
        || e.replacement_of.is_some()
        || e.payload_digest != <[u8; 32]>::from(Sha256::digest(&e.payload))
    {
        return Err(Error::Terms);
    }
    let (control, fee) = match e.action {
        Action::FundCec => (
            Control::Seal {
                lock: lock.to_vec(),
            },
            u128::from(a.fees.cec_native_fee),
        ),
        Action::ClaimCec => {
            let secret: [u8; 32] = e
                .payload
                .get(e.payload.len().checked_sub(32).ok_or(Error::Terms)?..)
                .ok_or(Error::Terms)?
                .try_into()
                .map_err(|_| Error::Terms)?;
            if cec_crypto::swap::secret_hash(&secret) != a.hashlock {
                return Err(Error::Terms);
            }
            (
                Control::Claim {
                    lock_id: id,
                    secret,
                },
                0,
            )
        }
        Action::RefundCec => (Control::Refund { lock_id: id }, 0),
        _ => return Err(Error::Network),
    };
    if e.fee != fee || control.encode_entry().map_err(|_| Error::Terms)? != e.payload {
        return Err(Error::Terms);
    }
    Ok(())
}
pub(crate) fn completed_native_locator(
    a: &Agreement,
    e: &PreparedEffect,
    lock: &[u8],
    observed: &LegState,
) -> Result<Option<[u8; 32]>> {
    let (locator, assurance) = match (e.action, observed) {
        (Action::FundCec, LegState::Funded(f)) => {
            if lock.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
                return Err(Error::Terms);
            }
            let start = lock.len() - 2 * cec_crypto::GENESIS_BYTES;
            let branches = [
                <[u8; 32]>::from(Sha256::digest(
                    &lock[start..start + cec_crypto::GENESIS_BYTES],
                )),
                <[u8; 32]>::from(Sha256::digest(&lock[start + cec_crypto::GENESIS_BYTES..])),
            ];
            if f.agreement_digest != a.digest()? || f.cec_branches != Some(branches) {
                return Err(Error::Observation);
            }
            (&f.locator, &f.assurance)
        }
        (Action::FundCec | Action::ClaimCec, LegState::Claimed { locator, assurance })
        | (Action::FundCec | Action::RefundCec, LegState::Refunded { locator, assurance }) => {
            (locator, assurance)
        }
        _ => return Ok(None),
    };
    if *assurance != Assurance::CanonicalFinalized {
        return Ok(None);
    }
    Ok(Some(
        locator
            .as_slice()
            .try_into()
            .map_err(|_| Error::Observation)?,
    ))
}

fn post_native_guarded(
    address: std::net::SocketAddr,
    request: &cec_api::Request,
    mut guard: impl FnMut() -> Result<()>,
) -> Result<()> {
    let refusal = std::cell::RefCell::new(None);
    let response = cec_api::http::post_blocking_guarded(
        address,
        request,
        64 * 1024 * 1024,
        std::time::Duration::from_secs(90),
        || {
            guard().map_err(|error| {
                refusal.replace(Some(error));
                cec_api::Code::RecoveryGuarded
            })
        },
    );
    if let Some(error) = refusal.into_inner() {
        return Err(error);
    }
    response
        .map_err(|_| Error::Adapter)?
        .into_result()
        .map_err(|_| Error::Adapter)?;
    Ok(())
}

/// Shared by the legacy and rooted serialized wallet backends. Verification of
/// native proofs/root membership must precede this exact signed-terms check.
pub fn validate_agreement_native_terms(
    lock: &VerifiedSwapLock,
    a: &Agreement,
    salt: &Secret,
) -> Result<()> {
    a.validate()?;
    let t = lock.terms();
    if a.native_suite != 1
        || t.context.network_id != a.cec_network
        || t.context.config_hash != a.cec_configuration
        || t.context.profile_id != a.native_profile
        || t.genesis_hash != a.cec_genesis
        || t.secret_hash != a.hashlock
        || t.nonce != a.nonce
        || t.expiry_unix_seconds != a.cec_expiry
        || t.context.fee != a.fees.cec_native_fee
        || t.private_terms_commitment != a.private_commitment(salt)?
        || t.activation_cutoff_unix_seconds != a.cec_activation_cutoff
        || t.minimum_remaining_seconds != a.cec_minimum_remaining
        || t.fee_policy_id != a.cec_fee_policy
    {
        return Err(Error::Terms);
    }
    Ok(())
}
pub fn validate_native_wallet_payout(
    lock: &VerifiedSwapLock,
    a: &Agreement,
    role: Role,
    fvk: &cec_crypto::FullViewingKey,
) -> Result<()> {
    let (branch, raw) = match role {
        Role::CecContributor => (SwapBranch::Refund, &a.cec_refund_destination),
        Role::ExternalContributor => (SwapBranch::Claim, &a.cec_claim_destination),
    };
    let raw: [u8; 43] = raw.as_slice().try_into().map_err(|_| Error::Terms)?;
    let address = Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(&raw))
        .ok_or(Error::Terms)?;
    let scope = fvk.scope_for_address(&address).ok_or(Error::Terms)?;
    lock.check_private_output(branch, &fvk.to_ivk(scope), &address, a.cec_min_receive)
        .map_err(|_| Error::Terms)?;
    Ok(())
}

/// Refusal-only check at the actual native funding boundary. Authentication of
/// `context` belongs to the protected wallet replay; clocks never grant maturity.
pub fn validate_native_funding_time(
    a: &Agreement,
    context: cec_core::block_context::BlockContext,
    latest: u64,
) -> Result<()> {
    a.validate()?;
    let native = context
        .time
        .ok_or(Error::Stale)?
        .validate()
        .map_err(|_| Error::Observation)?;
    let now = u64::try_from(native.seconds).map_err(|_| Error::Observation)?;
    if context.height == 0
        || latest.saturating_sub(now) > a.deadlines.cec_clock_lag_max
        || latest.saturating_sub(now) > a.deadlines.max_observation_age
        || now > latest.saturating_add(a.deadlines.clock_uncertainty)
    {
        return Err(Error::Stale);
    }
    if latest >= a.quote_expiry
        || latest >= a.deadlines.latest_new_exposure
        || !native.at_or_before_second(a.cec_activation_cutoff)
        || !native.at_or_before_second(
            a.cec_expiry
                .checked_sub(a.cec_minimum_remaining)
                .ok_or(Error::Deadline)?,
        )
    {
        return Err(Error::Deadline);
    }
    Ok(())
}

/// Implementations refresh through the existing independently verifying wallet
/// observer. Funding drives seal -> committed seal -> report/fence -> FundSwap;
/// an acknowledgement remains pending until a later authenticated refresh.
pub trait NativeTransport {
    /// Fresh upper common-time bound; used only to refuse unsafe activity.
    /// An old signed chain tip cannot supply its own observation freshness.
    fn safety_time(&mut self) -> Result<u64> {
        Err(Error::Deadline)
    }
    fn refresh(&mut self, wallet: &mut Wallet, crypto: &NativeCrypto) -> Result<()>;
    /// Recovery must retain one absolute budget through every HTTP page and
    /// independently verifying native observer. Unbounded implementations refuse.
    fn refresh_until(
        &mut self,
        _wallet: &mut Wallet,
        _crypto: &NativeCrypto,
        _deadline: std::time::Instant,
    ) -> Result<()> {
        Err(Error::Adapter)
    }
    fn fund(
        &mut self,
        wallet: &mut Wallet,
        crypto: &NativeCrypto,
        agreement: &Agreement,
        permit: &FundingPermit,
        lock: &[u8],
        payload_digest: [u8; 32],
    ) -> Result<Receipt>;
    fn release(
        &mut self,
        control: &Control,
        payload_digest: [u8; 32],
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt>;
}
pub struct NativeCecWallet<'a, T> {
    wallet: &'a mut Wallet,
    crypto: &'a NativeCrypto,
    transport: T,
    lock: Vec<u8>,
    salt: Secret,
    role: Role,
    observed_agreement: Option<Agreement>,
}
impl<'a, T: NativeTransport> NativeCecWallet<'a, T> {
    pub fn new(
        wallet: &'a mut Wallet,
        crypto: &'a NativeCrypto,
        transport: T,
        lock: Vec<u8>,
        salt: Secret,
        role: Role,
    ) -> Self {
        Self {
            wallet,
            crypto,
            transport,
            lock,
            salt,
            role,
            observed_agreement: None,
        }
    }
    /// Secret-free reconciliation after a failed exact terminal submission.
    /// The shared engine retains the original effect; this method performs no
    /// signing, disclosure or submission and cannot authorize new funding.
    pub(crate) fn reconcile_failed_release(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        deadline: std::time::Instant,
    ) -> Result<Receipt> {
        if !matches!(e.action, Action::ClaimCec | Action::RefundCec) {
            return Err(Error::Adapter);
        }
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(Error::Adapter);
            }
            if self
                .transport
                .refresh_until(self.wallet, self.crypto, deadline)
                .is_err()
            {
                return Err(Error::Adapter);
            }
            let lock = self.verified(a, &self.lock)?;
            let record = self
                .wallet
                .synchronized_ledger()
                .map_err(|_| Error::Observation)?
                .swap_record(lock.lock_id());
            let state = match record {
                Some(r) if r.lock == self.lock && r.scope == *lock.nullifiers() => {
                    match (e.action, r.status) {
                        (Action::ClaimCec, cec_ledger::SwapStatus::Claimed) => LegState::Claimed {
                            locator: r.lock_id.to_vec(),
                            assurance: Assurance::CanonicalFinalized,
                        },
                        (Action::RefundCec, cec_ledger::SwapStatus::Refunded) => {
                            LegState::Refunded {
                                locator: r.lock_id.to_vec(),
                                assurance: Assurance::CanonicalFinalized,
                            }
                        }
                        (_, cec_ledger::SwapStatus::Active) => {
                            if std::time::Instant::now() >= deadline {
                                return Err(Error::Adapter);
                            }
                            std::thread::sleep(std::time::Duration::from_millis(500).min(
                                deadline.saturating_duration_since(std::time::Instant::now()),
                            ));
                            continue;
                        }
                        _ => return Err(Error::Adapter),
                    }
                }
                _ => return Err(Error::Adapter),
            };
            if std::time::Instant::now() >= deadline {
                return Err(Error::Adapter);
            }
            let receipt = self
                .confirmed_native_effect(a, e, &state)?
                .ok_or(Error::Adapter)?;
            if std::time::Instant::now() >= deadline {
                return Err(Error::Adapter);
            }
            return Ok(receipt);
        }
    }
    fn verified(&self, a: &Agreement, bytes: &[u8]) -> Result<VerifiedSwapLock> {
        a.validate()?;
        if a.native_suite != 1 {
            return Err(Error::Network);
        }
        let l = self.wallet.ledger.as_ref().ok_or(Error::Stale)?;
        if (
            a.cec_network,
            a.cec_configuration,
            a.cec_genesis,
            a.native_profile,
        ) != (
            l.context().network,
            l.context().config,
            l.genesis_hash(),
            l.context().profile,
        ) {
            return Err(Error::Network);
        }
        let lock = self
            .crypto
            .verify_swap_lock(
                bytes,
                &l.payment_context(),
                &l.genesis_hash(),
                l.accepted_roots(),
            )
            .map_err(|_| Error::Observation)?;
        validate_agreement_native_terms(&lock, a, &self.salt)?;
        let fvk = self.wallet.viewing_key().map_err(|_| Error::Observation)?;
        validate_native_wallet_payout(&lock, a, self.role, &fvk)?;
        Ok(lock)
    }
}
impl<T: NativeTransport> NativeCecLeg for NativeCecWallet<'_, T> {
    fn confirmed_native_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        observed: &LegState,
    ) -> Result<Option<Receipt>> {
        let Some(id) = completed_native_locator(a, e, &self.lock, observed)? else {
            return Ok(None);
        };
        // A caller-supplied leg/status is insufficient: inspect our protected
        // replay and genuine frozen lock plus permanent consumed native scope.
        let record = self
            .wallet
            .finalized_escrow(self.crypto, id)
            .map_err(|_| Error::Observation)?;
        if record.lock != self.lock {
            return Err(Error::Observation);
        }
        let matches = match e.action {
            Action::FundCec => matches!(
                record.status,
                cec_ledger::SwapStatus::Active
                    | cec_ledger::SwapStatus::Claimed
                    | cec_ledger::SwapStatus::Refunded
            ),
            Action::ClaimCec => record.status == cec_ledger::SwapStatus::Claimed,
            Action::RefundCec => record.status == cec_ledger::SwapStatus::Refunded,
            _ => false,
        };
        if !matches {
            return Ok(None);
        }
        self.validate_native_effect(a, e)?;
        completed_control_binding(a, e, &self.lock, id)?;
        Ok(Some(Receipt {
            locator: id.to_vec(),
            payload_digest: e.payload_digest,
        }))
    }
    fn observe_native(&mut self, a: &Agreement) -> Result<(LegState, Cursor, u64, u64)> {
        self.transport.refresh(self.wallet, self.crypto)?;
        let lock = self.verified(a, &self.lock)?;
        let l = self.wallet.ledger.as_ref().ok_or(Error::Stale)?;
        let tip = self.wallet.replay_tip.as_ref().ok_or(Error::Stale)?;
        if tip.height != l.height() || tip.state_hash != l.state_hash() {
            return Err(Error::Observation);
        }
        let now = u64::try_from(tip.consensus_time.ok_or(Error::Observation)?.seconds)
            .map_err(|_| Error::Observation)?;
        let cursor = Cursor {
            height: tip.height,
            block_hash: tip.block_hash,
            parent_hash: self.wallet.replay_parent_hash.ok_or(Error::Observation)?,
            native_time: now,
            undo_digest: tip.state_hash,
        };
        let state = match l.swap_record(lock.lock_id()) {
            None => LegState::Unfunded,
            Some(r) => {
                if r.lock != self.lock || r.scope != *lock.nullifiers() {
                    return Err(Error::Observation);
                }
                use cec_ledger::SwapStatus::*;
                match r.status {
                    Sealed => LegState::Preparing,
                    Active => {
                        self.wallet
                            .finalized_escrow(self.crypto, r.lock_id)
                            .map_err(|_| Error::Observation)?;
                        LegState::Funded(FundedLeg {
                            agreement_digest: a.digest()?,
                            locator: r.lock_id.to_vec(),
                            assurance: Assurance::CanonicalFinalized,
                            block_hash: tip.block_hash,
                            cec_branches: Some([
                                Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
                                Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
                            ]),
                        })
                    }
                    Claimed => LegState::Claimed {
                        locator: r.lock_id.to_vec(),
                        assurance: Assurance::CanonicalFinalized,
                    },
                    Refunded => LegState::Refunded {
                        locator: r.lock_id.to_vec(),
                        assurance: Assurance::CanonicalFinalized,
                    },
                    OrdinarySelected | Guarded => LegState::Attention,
                }
            }
        };
        let latest = self.transport.safety_time()?;
        if latest < now {
            return Err(Error::Observation);
        }
        self.observed_agreement = Some(a.clone());
        Ok((state, cursor, latest, now))
    }
    fn validate_native_artifacts(
        &mut self,
        a: &Agreement,
        claim: &[u8],
        refund: &[u8],
    ) -> Result<()> {
        let v = self.verified(a, &self.lock)?;
        if v.branch_bytes(SwapBranch::Claim) != claim
            || v.branch_bytes(SwapBranch::Refund) != refund
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
    fn validate_native_lock(&mut self, a: &Agreement, lock: &[u8]) -> Result<()> {
        if self.lock != lock {
            return Err(Error::Terms);
        }
        self.verified(a, lock)?;
        Ok(())
    }
    fn prepare_native(
        &mut self,
        a: &Agreement,
        action: Action,
        _intent: [u8; 32],
        signer: &SignerRef,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<PreparedEffect> {
        if signer.scheme != SignerScheme::CecNative {
            return Err(Error::Signer);
        }
        let lock = self.verified(a, &self.lock)?;
        let payload = match action {
            Action::FundCec => return Err(Error::State),
            Action::ClaimCec => {
                let p = permit.ok_or(Error::State)?;
                if p.agreement_digest() != a.digest()? {
                    return Err(Error::Terms);
                }
                self.wallet
                    .escrow_claim_entry(self.crypto, *lock.lock_id(), p)
                    .map_err(|_| Error::State)?
            }
            Action::RefundCec => self
                .wallet
                .escrow_refund_entry(self.crypto, *lock.lock_id())
                .map_err(|_| Error::Deadline)?,
            _ => return Err(Error::Network),
        };
        let fee = if action == Action::FundCec {
            u128::from(a.fees.cec_native_fee)
        } else {
            0
        };
        Ok(PreparedEffect {
            action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload_digest: Sha256::digest(&payload).into(),
            payload,
            signer: signer.clone(),
            fee,
            replacement_of: None,
        })
    }
    fn validate_native_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> Result<()> {
        if e.agreement_digest != a.digest()?
            || e.adapter_version != 1
            || e.signer.scheme != SignerScheme::CecNative
            || e.payload_digest != <[u8; 32]>::from(Sha256::digest(&e.payload))
        {
            return Err(Error::Terms);
        }
        let lock = self.verified(a, &self.lock)?;
        let l = self.wallet.ledger.as_ref().ok_or(Error::Stale)?;
        let c = Control::decode_entry(
            &e.payload,
            &l.context(),
            l.descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
            e.payload.len(),
            cec_crypto::swap::SWAP_LOCK_BYTES,
        )
        .map_err(|_| Error::Terms)?;
        match (&c, e.action) {
            (Control::Seal { lock }, Action::FundCec)
                if lock == &self.lock && e.fee == u128::from(a.fees.cec_native_fee) => {}
            (Control::Claim { lock_id, secret }, Action::ClaimCec)
                if lock_id == lock.lock_id()
                    && cec_crypto::swap::secret_hash(secret) == a.hashlock
                    && e.fee == 0 => {}
            (Control::Refund { lock_id }, Action::RefundCec)
                if lock_id == lock.lock_id() && e.fee == 0 => {}
            _ => return Err(Error::Terms),
        };
        Ok(())
    }
    fn prepare_native_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: [u8; 32],
        signer: &SignerRef,
        permit: &FundingPermit,
    ) -> Result<PreparedEffect> {
        if self.wallet.imported_swaps_uncertain() {
            return Err(Error::State);
        }
        if action != Action::FundCec
            || permit.action() != action
            || permit.intent() != intent
            || permit.agreement_digest() != a.digest()?
            || signer.scheme != SignerScheme::CecNative
        {
            return Err(Error::Terms);
        }
        permit.check_funding_time()?;
        self.verified(a, &self.lock)?;
        let payload = Control::Seal {
            lock: self.lock.clone(),
        }
        .encode_entry()
        .map_err(|_| Error::Terms)?;
        self.observed_agreement = Some(a.clone());
        Ok(PreparedEffect {
            action,
            agreement_digest: a.digest()?,
            adapter_version: 1,
            payload_digest: Sha256::digest(&payload).into(),
            payload,
            signer: signer.clone(),
            fee: u128::from(a.fees.cec_native_fee),
            replacement_of: None,
        })
    }
    fn submit_native_with_funding_guard(
        &mut self,
        effect: &PreparedEffect,
        permit: &FundingPermit,
    ) -> Result<Receipt> {
        if self.wallet.imported_swaps_uncertain() {
            return Err(Error::State);
        }
        if effect.action != Action::FundCec
            || permit.action() != effect.action
            || permit.agreement_digest() != effect.agreement_digest
        {
            return Err(Error::Terms);
        }
        let a = self.observed_agreement.clone().ok_or(Error::State)?;
        self.validate_native_effect(&a, effect)?;
        permit.check_funding_time()?;
        self.transport.fund(
            self.wallet,
            self.crypto,
            &a,
            permit,
            &self.lock,
            effect.payload_digest,
        )
    }
    fn submit_native(
        &mut self,
        e: &PreparedEffect,
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        if e.action == Action::FundCec {
            return Err(Error::State);
        }
        let l = self.wallet.ledger.as_ref().ok_or(Error::Stale)?;
        let c = Control::decode_entry(
            &e.payload,
            &l.context(),
            l.descriptor().roster(),
            cec_crypto::PAYMENT_BYTES,
            e.payload.len(),
            cec_crypto::swap::SWAP_LOCK_BYTES,
        )
        .map_err(|_| Error::Terms)?;
        if matches!(c, Control::Claim { .. }) {
            let guard = permit.ok_or(Error::State)?;
            if self.wallet.imported_swaps_uncertain() && guard.valid_until().is_some() {
                return Err(Error::State);
            }
            if guard.agreement_digest() != e.agreement_digest {
                return Err(Error::Terms);
            }
            guard.check_disclosure_time()?;
        }
        match self.transport.release(&c, e.payload_digest, permit) {
            Err(Error::Adapter) => {
                // An accepted exact control may still be in the native engine's
                // pending cache after an ACK-before-journal crash. A duplicate
                // transport refusal grants nothing. Only independently verified
                // desired finality can recover this exact retained receipt.
                let a = self.observed_agreement.clone().ok_or(Error::State)?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
                self.reconcile_failed_release(&a, e, deadline)
            }
            result => result,
        }
    }
}

/// Loopback production HTTP composition reusing the current wallet config,
/// protected signed-block observer, replay cache and native genesis bootstrap.
pub struct HttpNativeTransport {
    config: crate::cli::Config,
    genesis: cec_abci::genesis::ApplicationGenesis,
}
impl HttpNativeTransport {
    pub fn open(config_file: &std::path::Path) -> Result<Self> {
        let config = crate::cli::Config::read(config_file).map_err(|_| Error::Network)?;
        let genesis = config.bootstrap().map_err(|_| Error::Network)?;
        Ok(Self { config, genesis })
    }
    /// Expose the existing fixed, secret-safe synchronization error vocabulary
    /// to maintained consumers. This distinguishes public history IO/replay
    /// from protected wallet scan refusal without dumping runtime state.
    pub fn refresh_with_diagnostics(
        &mut self,
        wallet: &mut Wallet,
    ) -> std::result::Result<(), crate::cli::CliError> {
        crate::cli::synchronize(wallet, &self.config, &self.genesis, None, None)?;
        Ok(())
    }
    fn check_funding_boundary(
        &mut self,
        wallet: &Wallet,
        a: &Agreement,
        permit: &FundingPermit,
    ) -> Result<()> {
        if wallet.imported_swaps_uncertain() {
            return Err(Error::State);
        }
        let context = wallet
            .synchronized_ledger()
            .map_err(|_| Error::Observation)?
            .block_context();
        validate_native_funding_time(a, context, self.safety_time()?)?;
        permit.check_funding_time()
    }
    fn post(&self, request: &cec_api::Request) -> Result<()> {
        self.config.request(request).map_err(|_| Error::Adapter)?;
        Ok(())
    }
    fn post_guarded(
        &self,
        request: &cec_api::Request,
        guard: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        post_native_guarded(self.config.api_address, request, guard)
    }
    fn post_funding(
        &self,
        request: &cec_api::Request,
        wallet: &Wallet,
        agreement: &Agreement,
        permit: &FundingPermit,
    ) -> Result<()> {
        let context = wallet
            .synchronized_ledger()
            .map_err(|_| Error::Observation)?
            .block_context();
        let uncertainty = self
            .config
            .swap_clock_uncertainty_seconds
            .ok_or(Error::Deadline)?
            .max(agreement.deadlines.clock_uncertainty);
        self.post_guarded(request, || {
            let wall = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::Stale)?;
            let latest = wall
                .as_secs()
                .checked_add(u64::from(wall.subsec_nanos() > 0))
                .and_then(|now| now.checked_add(uncertainty))
                .ok_or(Error::Deadline)?;
            validate_native_funding_time(agreement, context, latest)?;
            permit.check_funding_time()
        })
    }
}
impl NativeTransport for HttpNativeTransport {
    fn safety_time(&mut self) -> Result<u64> {
        let uncertainty = self
            .config
            .swap_clock_uncertainty_seconds
            .ok_or(Error::Deadline)?;
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Stale)?;
        wall.as_secs()
            .checked_add(u64::from(wall.subsec_nanos() > 0))
            .and_then(|s| s.checked_add(uncertainty))
            .ok_or(Error::Deadline)
    }
    fn refresh(&mut self, wallet: &mut Wallet, _crypto: &NativeCrypto) -> Result<()> {
        self.refresh_with_diagnostics(wallet)
            .map_err(|_| Error::Observation)?;
        Ok(())
    }
    fn refresh_until(
        &mut self,
        wallet: &mut Wallet,
        _crypto: &NativeCrypto,
        deadline: std::time::Instant,
    ) -> Result<()> {
        crate::cli::synchronize_until(wallet, &self.config, &self.genesis, deadline)
            .map_err(|_| Error::Observation)?;
        Ok(())
    }
    fn fund(
        &mut self,
        wallet: &mut Wallet,
        crypto: &NativeCrypto,
        agreement: &Agreement,
        permit: &FundingPermit,
        bytes: &[u8],
        payload_digest: [u8; 32],
    ) -> Result<Receipt> {
        let ledger = wallet.ledger.as_ref().ok_or(Error::Stale)?;
        let lock = crypto
            .verify_swap_lock(
                bytes,
                &ledger.payment_context(),
                &ledger.genesis_hash(),
                ledger.accepted_roots(),
            )
            .map_err(|_| Error::Observation)?;
        if permit.agreement_digest() != agreement.digest()? || permit.action() != Action::FundCec {
            return Err(Error::Terms);
        }
        let id = *lock.lock_id();
        let seal_id = Control::Seal {
            lock: bytes.to_vec(),
        }
        .id()
        .map_err(|_| Error::Terms)?;
        self.refresh(wallet, crypto)?;
        let observed = wallet.ledger.as_ref().ok_or(Error::Stale)?.swap_record(&id);
        if let Some(record) = observed {
            if record.lock != bytes || record.seal_id != seal_id {
                return Err(Error::Observation);
            }
            if matches!(
                record.status,
                cec_ledger::SwapStatus::Active
                    | cec_ledger::SwapStatus::Claimed
                    | cec_ledger::SwapStatus::Refunded
            ) {
                if record.status == cec_ledger::SwapStatus::Active {
                    crate::swap_fault::point("fund-resolution-after").map_err(|_| Error::Io)?;
                }
                return Ok(Receipt {
                    locator: id.to_vec(),
                    payload_digest,
                });
            }
        } else {
            self.check_funding_boundary(wallet, agreement, permit)?;
            crate::swap_fault::point("seal-before").map_err(|_| Error::Io)?;
            self.post_funding(
                &cec_api::Request::SubmitSwapSeal {
                    lock_b64: cec_api::encode(bytes),
                },
                wallet,
                agreement,
                permit,
            )?;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
        loop {
            self.refresh(wallet, crypto)?;
            if let Some(record) = wallet.ledger.as_ref().ok_or(Error::Stale)?.swap_record(&id) {
                if record.lock != bytes || record.seal_id != seal_id {
                    return Err(Error::Observation);
                }
                match record.status {
                    cec_ledger::SwapStatus::Sealed => break,
                    cec_ledger::SwapStatus::Active
                    | cec_ledger::SwapStatus::Claimed
                    | cec_ledger::SwapStatus::Refunded => {
                        return Ok(Receipt {
                            locator: id.to_vec(),
                            payload_digest,
                        });
                    }
                    _ => return Err(Error::State),
                }
            }
            self.check_funding_boundary(wallet, agreement, permit)?;
            if std::time::Instant::now() >= deadline {
                return Err(Error::Stale);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        crate::swap_fault::point("seal-after").map_err(|_| Error::Io)?;
        crate::swap_fault::point("fund-resolution-before").map_err(|_| Error::Io)?;
        self.check_funding_boundary(wallet, agreement, permit)?;
        crate::swap_fault::point("fund-before").map_err(|_| Error::Io)?;
        self.post_funding(
            &cec_api::Request::FundSwap {
                seal_id_hex: hex::encode(seal_id),
            },
            wallet,
            agreement,
            permit,
        )?;
        crate::swap_fault::point("fund-after").map_err(|_| Error::Io)?;
        // Only the explicitly selected acceptance cut waits here. Receipt ACK
        // remains pending in normal operation; this hook needs independently
        // authenticated exact Active funding, not an HTTP status or local flag.
        if crate::swap_fault::selected("fund-resolution-after") {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
            loop {
                self.refresh(wallet, crypto)?;
                let record = wallet
                    .synchronized_ledger()
                    .map_err(|_| Error::Observation)?
                    .swap_record(&id);
                if let Some(record) = record {
                    if record.lock != bytes
                        || record.seal_id != seal_id
                        || record.scope != *lock.nullifiers()
                    {
                        return Err(Error::Observation);
                    }
                    match record.status {
                        cec_ledger::SwapStatus::Active => {
                            crate::swap_fault::point("fund-resolution-after")
                                .map_err(|_| Error::Io)?;
                            break;
                        }
                        cec_ledger::SwapStatus::Sealed => {}
                        _ => return Err(Error::State),
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Stale);
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
        // The engine retains FundingPending until later protected replay observes
        // active funding; this response deliberately carries no assurance.
        Ok(Receipt {
            locator: id.to_vec(),
            payload_digest,
        })
    }
    fn release(
        &mut self,
        control: &Control,
        payload_digest: [u8; 32],
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        let lock_id = match control {
            Control::Claim { lock_id, secret } => {
                let permit = permit.ok_or(Error::State)?;
                permit.check_disclosure_time()?;
                self.post_guarded(
                    &cec_api::Request::ClaimSwap {
                        lock_id_hex: hex::encode(lock_id),
                        secret_b64: cec_api::encode(secret),
                    },
                    || permit.check_disclosure_time(),
                )?;
                *lock_id
            }
            Control::Refund { lock_id } => {
                self.post(&cec_api::Request::RefundSwap {
                    lock_id_hex: hex::encode(lock_id),
                })?;
                *lock_id
            }
            _ => return Err(Error::State),
        };
        Ok(Receipt {
            locator: lock_id.to_vec(),
            payload_digest,
        })
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use cec_swap_core::terms::{DeadlinePolicy, ExternalNetwork, FeePolicy};
    fn agreement() -> Agreement {
        let epoch = 1_800_000_000;
        Agreement {
            schema: 1,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::Bitcoin {
                genesis: hex::decode(
                    "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f",
                )
                .unwrap()
                .try_into()
                .unwrap(),
                script_template: [4; 32],
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 1000,
            external_min_receive: 900,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: 10,
                external_claim_max: 10,
                external_refund_max: 10,
                external_withdrawal_max: 0,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![1; 43],
            cec_refund_destination: vec![2; 43],
            external_claim_destination: vec![3; 22],
            external_refund_destination: vec![4; 22],
            hashlock: [7; 32],
            cec_expiry: epoch + 500,
            cec_activation_cutoff: epoch + 100,
            cec_minimum_remaining: 200,
            cec_fee_policy: [5; 32],
            external_expiry: epoch + 200,
            quote_expiry: epoch + 100,
            confirmation_policy: [5; 32],
            deadlines: DeadlinePolicy {
                cec_refund_earliest: epoch + 498,
                external_refund_earliest: epoch + 199,
                external_refund_latest: epoch + 231,
                external_resolution_budget: 30,
                secret_observation_budget: 10,
                cec_claim_budget: 20,
                cec_recovery_budget: 20,
                external_claim_budget: 10,
                safety_margin: 5,
                max_observation_age: 10,
                cec_clock_lag_max: 60,
                external_clock_lag_max: 30,
                clock_uncertainty: 1,
                latest_new_exposure: epoch + 180,
            },
            nonce: [6; 32],
            cec_identity: [8; 32],
            external_identity: [9; 32],
            adapter_version: 1,
        }
    }
    #[test]
    fn normal_actor_claim_validation_sends_only_secret_free_observe() {
        use rand_core::RngCore;
        use std::{
            io::{Read, Write},
            os::unix::{
                fs::{DirBuilderExt, PermissionsExt},
                net::UnixListener,
            },
        };
        let mut a = agreement();
        let secret = [44; 32];
        a.hashlock = cec_crypto::swap::secret_hash(&secret);
        let cec = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let external = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        a.cec_identity = cec.verifying_key().to_bytes();
        a.external_identity = external.verifying_key().to_bytes();
        let quote =
            cec_swap_core::terms::SignedAgreement::sign(a.clone(), &cec, &external).unwrap();
        // The repository path exceeds Linux's Unix-socket pathname limit.
        let mut suffix = [0; 8];
        rand_core::OsRng.fill_bytes(&mut suffix);
        let root = std::env::temp_dir().join(format!("cec-ipc-{}", hex::encode(suffix)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let socket = root.join("actor.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => panic!("ACTOR_VALIDATION_SOCKET_TIMEOUT"),
                }
            };
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut size = [0; 4];
            stream.read_exact(&mut size).unwrap();
            let size = u32::from_be_bytes(size) as usize;
            assert!(size <= crate::runtime_ipc::MAX_FRAME);
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes).unwrap();
            // Diagnose only a fixed parser class; never print the private frame.
            let parsed = serde_json::from_slice::<crate::runtime_ipc::RuntimeRequest>(&bytes);
            if let Err(error) = &parsed {
                if error.to_string().contains("u128") {
                    panic!("ACTOR_IPC_UNSUPPORTED_U128");
                }
                panic!("ACTOR_IPC_REQUEST_CODEC_FAILURE");
            }
            let request = crate::runtime_ipc::decode_request(&bytes).unwrap();
            assert!(matches!(
                request.command,
                crate::runtime_ipc::TypedRuntimeCommand::SwapNative {
                    operation: crate::runtime_ipc::SwapNativeCommand::Observe { .. }
                }
            ));
            assert!(
                !bytes
                    .windows(cec_api::encode(&secret).len())
                    .any(|w| w == cec_api::encode(&secret).as_bytes())
            );
            let response = crate::runtime_ipc::RuntimeResponse::refused(
                crate::runtime_ipc::ResponseCode::RuntimeRefused,
            );
            let bytes = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
        });
        let payload = Control::Claim {
            lock_id: [19; 32],
            secret,
        }
        .encode_entry()
        .unwrap();
        let effect = PreparedEffect {
            action: Action::ClaimCec,
            agreement_digest: a.digest().unwrap(),
            adapter_version: 1,
            payload_digest: Sha256::digest(&payload).into(),
            payload,
            signer: SignerRef {
                provider: "native-local".into(),
                key_reference: "original-owner".into(),
                scheme: SignerScheme::CecNative,
            },
            fee: 0,
            replacement_of: None,
        };
        let mut actor = crate::swap_actor_client::ActorCecWallet::new(
            socket.clone(),
            quote,
            vec![23; cec_crypto::swap::SWAP_LOCK_BYTES],
            Secret::from_bytes([33; 32]),
            Role::ExternalContributor,
        )
        .unwrap();
        assert!(matches!(
            actor.validate_native_effect(&a, &effect),
            Err(Error::Adapter)
        ));
        server.join().unwrap();
        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    fn retained_native_control_binding_rejects_changed_locator_and_framing() {
        // Framing/binding only. These synthetic bytes cannot establish native
        // finality; production confirmation separately requires protected replay.
        let mut a = agreement();
        let secret = [44; 32];
        a.hashlock = cec_crypto::swap::secret_hash(&secret);
        let id = [19; 32];
        let lock = vec![23; cec_crypto::swap::SWAP_LOCK_BYTES];
        for (action, control, fee) in [
            (
                Action::FundCec,
                Control::Seal { lock: lock.clone() },
                u128::from(a.fees.cec_native_fee),
            ),
            (
                Action::ClaimCec,
                Control::Claim {
                    lock_id: id,
                    secret,
                },
                0,
            ),
            (Action::RefundCec, Control::Refund { lock_id: id }, 0),
        ] {
            let payload = control.encode_entry().unwrap();
            let mut e = PreparedEffect {
                action,
                agreement_digest: a.digest().unwrap(),
                adapter_version: 1,
                payload_digest: Sha256::digest(&payload).into(),
                payload,
                signer: SignerRef {
                    provider: "native-local".into(),
                    key_reference: "original-owner".into(),
                    scheme: SignerScheme::CecNative,
                },
                fee,
                replacement_of: None,
            };
            assert!(completed_control_binding(&a, &e, &lock, id).is_ok());
            if action != Action::FundCec {
                assert!(matches!(
                    completed_control_binding(&a, &e, &lock, [20; 32]),
                    Err(Error::Terms)
                ));
            }
            e.payload.push(0);
            e.payload_digest = Sha256::digest(&e.payload).into();
            assert!(matches!(
                completed_control_binding(&a, &e, &lock, id),
                Err(Error::Terms)
            ));
        }
    }
    #[test]
    fn pending_or_unconfirmed_native_state_never_completes_original_effect() {
        let a = agreement();
        let lock = vec![23; cec_crypto::swap::SWAP_LOCK_BYTES];
        let payload = Control::Seal { lock: lock.clone() }.encode_entry().unwrap();
        let e = PreparedEffect {
            action: Action::FundCec,
            agreement_digest: a.digest().unwrap(),
            adapter_version: 1,
            payload_digest: Sha256::digest(&payload).into(),
            payload,
            signer: SignerRef {
                provider: "native-local".into(),
                key_reference: "original-owner".into(),
                scheme: SignerScheme::CecNative,
            },
            fee: 1,
            replacement_of: None,
        };
        assert!(
            completed_native_locator(&a, &e, &lock, &LegState::Unfunded)
                .unwrap()
                .is_none()
        );
        assert!(
            completed_native_locator(&a, &e, &lock, &LegState::Preparing)
                .unwrap()
                .is_none()
        );
        assert!(
            completed_native_locator(
                &a,
                &e,
                &lock,
                &LegState::FundingPending {
                    locator: vec![19; 32]
                }
            )
            .unwrap()
            .is_none()
        );
        assert!(
            completed_native_locator(
                &a,
                &e,
                &lock,
                &LegState::Claimed {
                    locator: vec![19; 32],
                    assurance: Assurance::Unconfirmed
                }
            )
            .unwrap()
            .is_none()
        );
    }
    #[test]
    fn delayed_seal_funding_refuses_actual_socket_write_at_cutoff() {
        use std::io::Read;
        let agreement = agreement();
        agreement.validate().unwrap();
        // Retain the same observed Seal context while a connection delay moves
        // the refusal clock across the signed quote cutoff. This is a transport
        // component regression; genuine Seal inclusion is tested by the lab.
        let context = cec_core::block_context::BlockContext {
            height: 2,
            time: Some(cec_core::block_context::ConsensusTime {
                seconds: (agreement.quote_expiry - 1) as i64,
                nanos: 0,
            }),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let received = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).unwrap();
            bytes
        });
        let mut checks = 0;
        let result = post_native_guarded(
            address,
            &cec_api::Request::FundSwap {
                seal_id_hex: "01".repeat(32),
            },
            || {
                checks += 1;
                let latest = if checks == 1 {
                    agreement.quote_expiry - 1
                } else {
                    agreement.quote_expiry
                };
                validate_native_funding_time(&agreement, context, latest)
            },
        );
        assert!(matches!(result, Err(Error::Deadline)));
        assert!(checks >= 2);
        assert!(received.join().unwrap().is_empty());
    }
    #[test]
    fn funding_deadline_check_preserves_authenticated_time_and_freshness() {
        let agreement = agreement();
        let mut context = cec_core::block_context::BlockContext {
            height: 2,
            time: Some(cec_core::block_context::ConsensusTime {
                seconds: 1_800_000_000,
                nanos: 0,
            }),
        };
        assert!(validate_native_funding_time(&agreement, context, 1_800_000_001).is_ok());
        assert!(matches!(
            validate_native_funding_time(&agreement, context, 1_800_000_011),
            Err(Error::Stale)
        ));
        context.time = None;
        assert!(matches!(
            validate_native_funding_time(&agreement, context, 1_800_000_001),
            Err(Error::Stale)
        ));
    }
}
