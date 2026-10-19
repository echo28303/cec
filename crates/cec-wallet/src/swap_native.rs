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

/// Binds public evidence to the exact authenticated native cursor, consensus time,
/// branch bytes and verified recipient readiness. No private note or witness leaves
/// the wallet. A seconds-only legacy observation cannot supply this object.
pub(crate) fn native_public_evidence(
    state: LegState,
    cursor: Cursor,
    consensus_time: cec_core::block_context::ConsensusTime,
    branches: [[u8; 32]; 2],
    recipient_spendable: bool,
    observed_at: u64,
) -> Result<cec_swap_core::public_policy::CecVerifiedEvidence> {
    use cec_swap_core::public_policy::{CecVerifiedEvidence, NativeTime};
    let time = NativeTime {
        seconds: u64::try_from(consensus_time.seconds).map_err(|_| Error::Observation)?,
        nanoseconds: consensus_time.nanos,
    };
    time.validate()?;
    if cursor.native_time != time.seconds {
        return Err(Error::Observation);
    }
    let encoded = serde_json::to_vec(&(
        &state,
        &cursor,
        time,
        branches,
        recipient_spendable,
        observed_at,
    ))
    .map_err(|_| Error::Observation)?;
    let mut binding = Sha256::new();
    binding.update(b"cec-native-public-observation-v2\0");
    binding.update(encoded);
    Ok(CecVerifiedEvidence {
        cursor,
        time,
        state,
        observed_at,
        branches,
        recipient_spendable,
        evidence_ref: binding.finalize().into(),
    })
}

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
/// Complete configured native storage surfaces. These paths remain local DATA;
/// the adapter compares wallet/keyring roots with its actual held store before
/// the shared policy ledger can accept a physical census.
#[derive(Clone)]
pub struct NativePublicStoragePaths {
    pub wallet_dir: std::path::PathBuf,
    pub keyring_dir: std::path::PathBuf,
    pub history_cache: std::path::PathBuf,
    pub public_pages: Option<std::path::PathBuf>,
}

fn held_native_census_roots(
    store: &crate::secret_store::EncryptedStore,
    paths: &NativePublicStoragePaths,
    role_root: &std::path::Path,
) -> Result<Vec<cec_swap_core::public_store::NativeCensusRoot>> {
    use cec_swap_core::public_store::{NativeCensusDomain, NativeCensusRoot};
    let (wallet, keyring) = store
        .native_census_paths()
        .map_err(|_| Error::Persistence)?;
    for (actual, configured) in [(&wallet, &paths.wallet_dir), (&keyring, &paths.keyring_dir)] {
        if actual.canonicalize().map_err(|_| Error::Permissions)?
            != configured.canonicalize().map_err(|_| Error::Permissions)?
        {
            return Err(Error::Terms);
        }
    }
    let mut roots = Vec::new();
    for (path, domain) in [
        (&paths.keyring_dir, NativeCensusDomain::Metadata),
        (&paths.wallet_dir, NativeCensusDomain::Native),
        (&paths.history_cache, NativeCensusDomain::Native),
    ]
    .into_iter()
    .chain(
        paths
            .public_pages
            .as_ref()
            .map(|p| (p, NativeCensusDomain::Native)),
    ) {
        let relative = path
            .strip_prefix(role_root)
            .map_err(|_| Error::Permissions)?;
        if relative.as_os_str().is_empty()
            || !relative
                .components()
                .all(|p| matches!(p, std::path::Component::Normal(_)))
        {
            return Err(Error::Permissions);
        }
        roots.push(NativeCensusRoot {
            member: relative.to_str().ok_or(Error::Permissions)?.into(),
            domain,
        });
    }
    roots.sort_by(|a, b| a.member.cmp(&b.member));
    roots.dedup();
    Ok(roots)
}

fn measure_held_native_census(
    store: &crate::secret_store::EncryptedStore,
    paths: &NativePublicStoragePaths,
    role_root: &std::path::Path,
    height: u64,
) -> Result<cec_swap_core::public_store::LiveNativeCensus> {
    let roots = held_native_census_roots(store, paths, role_root)?;
    let census =
        cec_swap_core::public_store::measure_live_native_census(role_root, &roots, height)?;
    // The lease was never released. Refuse a changed protected head before the
    // census can be persisted as authority for a public operation.
    store.check_current().map_err(|_| Error::Persistence)?;
    Ok(census)
}

fn persist_held_native_census(
    store: &crate::secret_store::EncryptedStore,
    paths: &NativePublicStoragePaths,
    a: &Agreement,
    budget: &cec_swap_core::public_store::SharedRoleBudget,
    height: u64,
    class: cec_swap_core::public_store::WriteClass,
) -> Result<()> {
    let (root, _, _) = budget.paths()?;
    let census = measure_held_native_census(store, paths, &root, height)?;
    let binding = budget.native_census_binding(a, &census.roots)?;
    budget.observe_live_native_census(census.usage, binding, &census.roots, class)?;
    store.check_current().map_err(|_| Error::Persistence)?;
    if class == cec_swap_core::public_store::WriteClass::Routine && !budget.exposure_capacity()? {
        return Err(Error::Limit);
    }
    Ok(())
}

/// Local qualification transports use the same actual held-store body census
/// as the production native transport. The opaque loan cannot be deserialized.
#[cfg(any(test, feature = "local-fault-tests"))]
pub fn qualification_refresh_native_body_census(
    wallet: &Wallet,
    paths: &NativePublicStoragePaths,
    loan: &cec_swap_core::public_policy::NativePublicStoragePermit,
) -> Result<()> {
    loan.check()?;
    let a = loan.agreement_terms();
    let height = native_census_wallet_height(wallet, a)?;
    persist_held_native_census(
        &wallet.store,
        paths,
        a,
        &loan.budget(),
        height,
        loan.write_class(),
    )?;
    loan.check()
}

fn native_census_wallet_height(wallet: &Wallet, a: &Agreement) -> Result<u64> {
    a.validate()?;
    let ledger = wallet.ledger.as_ref().ok_or(Error::Observation)?;
    if (
        a.cec_genesis,
        a.cec_network,
        a.cec_configuration,
        a.native_profile,
    ) != (
        ledger.genesis_hash(),
        ledger.context().network,
        ledger.context().config,
        ledger.context().profile,
    ) {
        return Err(Error::Network);
    }
    Ok(ledger.height())
}

pub trait NativeTransport {
    /// Historical transports supply no public storage authority by default.
    fn public_native_storage_paths(&self) -> Result<NativePublicStoragePaths> {
        Err(Error::ProductionDisabled)
    }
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
    /// Public-origin disclosure requires the actual held wallet at the body
    /// guard. Historical transports cannot silently discard that authority.
    fn release_with_storage_guard(
        &mut self,
        _wallet: &Wallet,
        control: &Control,
        payload_digest: [u8; 32],
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        if permit.is_some_and(|p| p.public_native_storage().is_some()) {
            return Err(Error::ProductionDisabled);
        }
        self.release(control, payload_digest, permit)
    }
}
/// Local cooperating recipients can hand off historical readiness from the
/// actual held wallet. This capability is neither a wire DTO nor a remote
/// cryptographic attestation. It contains only signed terms/public commitments;
/// private keys, viewing keys, output nullifiers and witnesses never leave.
#[cfg(any(test, feature = "local-fault-tests"))]
#[derive(Clone)]
pub struct VerifiedNativeRecipientSpendabilitySnapshot {
    pub(crate) agreement: [u8; 32],
    pub(crate) context: [[u8; 32]; 4],
    pub(crate) cursor: Cursor,
    pub(crate) lock_id: [u8; 32],
    pub(crate) lock_digest: [u8; 32],
    pub(crate) branch: SwapBranch,
    pub(crate) branches: [[u8; 32]; 2],
    pub(crate) recipient_role: Role,
    pub(crate) recipient_identity: [u8; 32],
    pub(crate) recipient: [u8; 43],
    pub(crate) commitment: [u8; 32],
    pub(crate) position: u64,
    pub(crate) action: usize,
    pub(crate) release_height: u64,
    pub(crate) release_index: u32,
    pub(crate) captured_at: u64,
}
#[cfg(any(test, feature = "local-fault-tests"))]
impl VerifiedNativeRecipientSpendabilitySnapshot {
    /// Retain this capture time when presenting the historical readiness fact.
    pub fn captured_at(&self) -> u64 {
        self.captured_at
    }
    /// Shared public binding for the actual Joint observer and its frontend.
    /// Monetary/private readiness is proved only by the original recipient
    /// wallet; the receiver independently checks signed release commitments.
    pub(crate) fn check_actor_binding(
        &self,
        a: &Agreement,
        role: Role,
        lock_bytes: &[u8],
        state: &LegState,
        cursor: &Cursor,
        native_ceiling: u64,
        latest: u64,
        branches: [[u8; 32]; 2],
    ) -> Result<()> {
        let (branch, recipient_role, identity, destination) = match state {
            LegState::Claimed {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => (
                SwapBranch::Claim,
                Role::ExternalContributor,
                a.external_identity,
                &a.cec_claim_destination,
            ),
            LegState::Refunded {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => (
                SwapBranch::Refund,
                Role::CecContributor,
                a.cec_identity,
                &a.cec_refund_destination,
            ),
            _ => return Err(Error::State),
        };
        if role == recipient_role
            || self.agreement != a.digest()?
            || self.context
                != [
                    a.cec_network,
                    a.cec_configuration,
                    a.cec_genesis,
                    a.native_profile,
                ]
            || self.cursor != *cursor
            || self.lock_digest != <[u8; 32]>::from(Sha256::digest(lock_bytes))
            || self.branch != branch
            || self.branches != branches
            || self.recipient_role != recipient_role
            || self.recipient_identity != identity
            || destination.as_slice() != self.recipient
            || self.captured_at < native_ceiling
            || self.captured_at > latest
            || self.release_height == 0
            || self.release_height > cursor.height
        {
            return Err(Error::Observation);
        }
        let safety_now = latest.checked_add(5).ok_or(Error::Deadline)?;
        if safety_now
            .checked_sub(self.captured_at)
            .ok_or(Error::Stale)?
            > a.deadlines.max_observation_age
        {
            return Err(Error::Stale);
        }
        let locator = match state {
            LegState::Claimed { locator, .. } | LegState::Refunded { locator, .. } => locator,
            _ => return Err(Error::State),
        };
        if locator.as_slice() != self.lock_id {
            return Err(Error::Observation);
        }
        Ok(())
    }
}

pub struct NativeCecWallet<'a, T> {
    wallet: &'a mut Wallet,
    crypto: &'a NativeCrypto,
    transport: T,
    lock: Vec<u8>,
    salt: Secret,
    role: Role,
    observed_agreement: Option<Agreement>,
    #[cfg(any(test, feature = "local-fault-tests"))]
    recipient_snapshot: Option<VerifiedNativeRecipientSpendabilitySnapshot>,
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
            #[cfg(any(test, feature = "local-fault-tests"))]
            recipient_snapshot: None,
        }
    }
    /// Capture only a presently healthy, witnessed, unspent and privately
    /// unlocked recipient payout after genuine authenticated release replay.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn recipient_spendability(
        &mut self,
        a: &Agreement,
    ) -> Result<VerifiedNativeRecipientSpendabilitySnapshot> {
        let (state, cursor, latest, _) = self.observe_native(a)?;
        let native_time = self
            .wallet
            .replay_tip
            .as_ref()
            .and_then(|tip| tip.consensus_time)
            .ok_or(Error::Observation)?;
        let native_ceiling = u64::try_from(native_time.seconds)
            .map_err(|_| Error::Observation)?
            .checked_add(u64::from(native_time.nanos > 0))
            .ok_or(Error::Observation)?;
        if latest < native_ceiling {
            return Err(Error::Observation);
        }
        let branch = match (&state, self.role) {
            (LegState::Claimed { .. }, Role::ExternalContributor) => SwapBranch::Claim,
            (LegState::Refunded { .. }, Role::CecContributor) => SwapBranch::Refund,
            _ => return Err(Error::State),
        };
        let lock = self.verified(a, &self.lock)?;
        if !self
            .wallet
            .native_public_recipient_spendable(self.crypto, &lock, branch, a)
            .map_err(|_| Error::Observation)?
        {
            return Err(Error::State);
        }
        let recipient: [u8; 43] = match branch {
            SwapBranch::Claim => &a.cec_claim_destination,
            SwapBranch::Refund => &a.cec_refund_destination,
        }
        .as_slice()
        .try_into()
        .map_err(|_| Error::Terms)?;
        let address =
            Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(&recipient))
                .ok_or(Error::Terms)?;
        let fvk = self.wallet.viewing_key().map_err(|_| Error::Observation)?;
        let scope = fvk.scope_for_address(&address).ok_or(Error::Terms)?;
        let payout = lock
            .check_private_output(branch, &fvk.to_ivk(scope), &address, a.cec_min_receive)
            .map_err(|_| Error::Observation)?;
        let mut matching = self
            .wallet
            .notes
            .values()
            .filter(|n| n.origin == *lock.lock_id() && n.action == payout.action_index);
        let note = matching.next().ok_or(Error::Observation)?;
        if matching.next().is_some() {
            return Err(Error::Observation);
        }
        let record = self
            .wallet
            .finalized_escrow(self.crypto, *lock.lock_id())
            .map_err(|_| Error::Observation)?;
        Ok(VerifiedNativeRecipientSpendabilitySnapshot {
            agreement: a.digest()?,
            context: [
                a.cec_network,
                a.cec_configuration,
                a.cec_genesis,
                a.native_profile,
            ],
            cursor,
            lock_id: *lock.lock_id(),
            lock_digest: Sha256::digest(&self.lock).into(),
            branch,
            branches: [
                Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
                Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
            ],
            recipient_role: self.role,
            recipient_identity: match self.role {
                Role::CecContributor => a.cec_identity,
                Role::ExternalContributor => a.external_identity,
            },
            recipient,
            commitment: note.commitment,
            position: note.position.ok_or(Error::Observation)?,
            action: payout.action_index,
            release_height: record.resolution_height.ok_or(Error::Observation)?,
            release_index: record.resolution_index.ok_or(Error::Observation)?,
            captured_at: latest,
        })
    }
    /// Accept the other recipient's opaque local snapshot against this wallet's
    /// own exact authenticated checkpoint. No recipient viewing-key decoding is
    /// performed here and acceptance does not grant monetary execution authority.
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub fn accept_recipient_spendability(
        &mut self,
        a: &Agreement,
        snapshot: &VerifiedNativeRecipientSpendabilitySnapshot,
    ) -> Result<()> {
        let (state, cursor, latest, _) = self.observe_native(a)?;
        let lock = self.verified(a, &self.lock)?;
        self.check_recipient_snapshot(a, snapshot, &lock, &state, &cursor, latest)?;
        self.recipient_snapshot = Some(snapshot.clone());
        Ok(())
    }
    #[cfg(any(test, feature = "local-fault-tests"))]
    fn check_recipient_snapshot(
        &self,
        a: &Agreement,
        snapshot: &VerifiedNativeRecipientSpendabilitySnapshot,
        lock: &VerifiedSwapLock,
        state: &LegState,
        cursor: &Cursor,
        latest: u64,
    ) -> Result<()> {
        let native_time = self
            .wallet
            .replay_tip
            .as_ref()
            .and_then(|tip| tip.consensus_time)
            .ok_or(Error::Observation)?;
        let native_ceiling = u64::try_from(native_time.seconds)
            .map_err(|_| Error::Observation)?
            .checked_add(u64::from(native_time.nanos > 0))
            .ok_or(Error::Observation)?;
        let (branch, role, identity, destination) = match state {
            LegState::Claimed {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => (
                SwapBranch::Claim,
                Role::ExternalContributor,
                a.external_identity,
                &a.cec_claim_destination,
            ),
            LegState::Refunded {
                assurance: Assurance::CanonicalFinalized,
                ..
            } => (
                SwapBranch::Refund,
                Role::CecContributor,
                a.cec_identity,
                &a.cec_refund_destination,
            ),
            _ => return Err(Error::State),
        };
        if self.role == role
            || snapshot.agreement != a.digest()?
            || snapshot.context
                != [
                    a.cec_network,
                    a.cec_configuration,
                    a.cec_genesis,
                    a.native_profile,
                ]
            || snapshot.cursor != *cursor
            || snapshot.lock_id != *lock.lock_id()
            || snapshot.lock_digest != <[u8; 32]>::from(Sha256::digest(&self.lock))
            || snapshot.branch != branch
            || snapshot.recipient_role != role
            || snapshot.recipient_identity != identity
            || destination.as_slice() != snapshot.recipient
            || snapshot.captured_at < native_ceiling
            || snapshot.captured_at > latest
            || snapshot.branches
                != [
                    <[u8; 32]>::from(Sha256::digest(lock.branch_bytes(SwapBranch::Claim))),
                    <[u8; 32]>::from(Sha256::digest(lock.branch_bytes(SwapBranch::Refund))),
                ]
        {
            return Err(Error::Observation);
        }
        let record = self
            .wallet
            .finalized_escrow(self.crypto, *lock.lock_id())
            .map_err(|_| Error::Observation)?;
        let ledger = self
            .wallet
            .synchronized_ledger()
            .map_err(|_| Error::Observation)?;
        let commitment = lock
            .commitments(branch)
            .get(snapshot.action)
            .copied()
            .ok_or(Error::Observation)?;
        if record.resolution_height != Some(snapshot.release_height)
            || record.resolution_index != Some(snapshot.release_index)
            || record
                .first_position
                .and_then(|p| p.checked_add(snapshot.action as u64))
                != Some(snapshot.position)
            || snapshot.commitment != commitment
            || ledger
                .commitments()
                .get(usize::try_from(snapshot.position).map_err(|_| Error::Observation)?)
                != Some(&commitment)
        {
            return Err(Error::Observation);
        }
        Ok(())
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
    fn refresh_native_public_census(
        &mut self,
        a: &Agreement,
        budget: &cec_swap_core::public_store::SharedRoleBudget,
        class: cec_swap_core::public_store::WriteClass,
    ) -> Result<()> {
        let height = native_census_wallet_height(self.wallet, a)?;
        let expected_address: [u8; 20] = match self.role {
            Role::CecContributor => a.external_claim_destination.as_slice(),
            Role::ExternalContributor => a.external_refund_destination.as_slice(),
        }
        .try_into()
        .map_err(|_| Error::Terms)?;
        budget.check_identity(
            cec_swap_core::public_policy::CHAIN_ID,
            expected_address,
            a.digest()?,
        )?;
        let paths = self.transport.public_native_storage_paths()?;
        persist_held_native_census(&self.wallet.store, &paths, a, budget, height, class)
    }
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
    fn observe_native_public(
        &mut self,
        a: &Agreement,
    ) -> Result<(cec_swap_core::public_policy::CecVerifiedEvidence, u64)> {
        let (state, cursor, latest, _) = self.observe_native(a)?;
        let lock = self.verified(a, &self.lock)?;
        let time = self
            .wallet
            .replay_tip
            .as_ref()
            .and_then(|t| t.consensus_time)
            .ok_or(Error::Observation)?;
        let selected = match (&state, self.role) {
            (LegState::Claimed { .. }, Role::ExternalContributor) => Some(SwapBranch::Claim),
            (LegState::Refunded { .. }, Role::CecContributor) => Some(SwapBranch::Refund),
            _ => None,
        };
        let recipient_spendable = if let Some(branch) = selected {
            self.wallet
                .native_public_recipient_spendable(self.crypto, &lock, branch, a)
                .map_err(|_| Error::Observation)?
        } else {
            false
        };
        #[cfg(any(test, feature = "local-fault-tests"))]
        let (recipient_spendable, observed_at) = if let Some(snapshot) = self
            .recipient_snapshot
            .as_ref()
            .filter(|snapshot| snapshot.cursor == cursor)
        {
            self.check_recipient_snapshot(a, snapshot, &lock, &state, &cursor, latest)?;
            // This is the recipient's historical capture, not a fresh claim
            // about its current private reservations. Repeated observations
            // retain capture time so existing policy freshness still applies.
            (true, snapshot.captured_at)
        } else {
            (recipient_spendable, latest)
        };
        #[cfg(not(any(test, feature = "local-fault-tests")))]
        let observed_at = latest;
        let branches = [
            Sha256::digest(lock.branch_bytes(SwapBranch::Claim)).into(),
            Sha256::digest(lock.branch_bytes(SwapBranch::Refund)).into(),
        ];
        Ok((
            native_public_evidence(
                state,
                cursor,
                time,
                branches,
                recipient_spendable,
                observed_at,
            )?,
            latest,
        ))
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
        match self
            .transport
            .release_with_storage_guard(self.wallet, &c, e.payload_digest, permit)
        {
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
    fn public_storage_cache_lock(&self) -> Result<crate::cli::CacheLock> {
        // Do not let CacheLock's historical create-on-open behavior turn an
        // absent public census root into a zero-usage observation.
        crate::secret_store::private_dir(&self.config.history_cache)
            .map_err(|_| Error::Permissions)?;
        crate::cli::CacheLock::open(&self.config).map_err(|_| Error::Persistence)
    }
    fn refresh_public_body_storage(
        &self,
        wallet: &Wallet,
        loan: &cec_swap_core::public_policy::NativePublicStoragePermit,
    ) -> Result<()> {
        let a = loan.agreement_terms();
        let height = native_census_wallet_height(wallet, a)?;
        let paths = self.public_native_storage_paths()?;
        persist_held_native_census(
            &wallet.store,
            &paths,
            a,
            &loan.budget(),
            height,
            loan.write_class(),
        )?;
        // Recompute from the original accepted basis after measuring growth;
        // never reset the baseline or extend the accepted retention horizon.
        loan.check()
    }
    fn post_funding(
        &self,
        request: &cec_api::Request,
        wallet: &Wallet,
        agreement: &Agreement,
        permit: &FundingPermit,
    ) -> Result<()> {
        let loan = permit.public_native_storage();
        // Retain this separate shared-cache writer lock through census,
        // connect, every body-write callback and the response. Synchronization
        // has already released its cache lock before entering this function.
        let _cache = loan.map(|_| self.public_storage_cache_lock()).transpose()?;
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
            if let Some(loan) = loan {
                self.refresh_public_body_storage(wallet, loan)?;
            }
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
    fn release_guarded(
        &self,
        wallet: Option<&Wallet>,
        control: &Control,
        payload_digest: [u8; 32],
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        let lock_id = match control {
            Control::Claim { lock_id, secret } => {
                let permit = permit.ok_or(Error::State)?;
                let loan = permit.public_native_storage();
                if loan.is_some() && wallet.is_none() {
                    return Err(Error::ProductionDisabled);
                }
                let _cache = loan.map(|_| self.public_storage_cache_lock()).transpose()?;
                permit.check_disclosure_time()?;
                self.post_guarded(
                    &cec_api::Request::ClaimSwap {
                        lock_id_hex: hex::encode(lock_id),
                        secret_b64: cec_api::encode(secret),
                    },
                    || {
                        if let Some(loan) = loan {
                            self.refresh_public_body_storage(
                                wallet.ok_or(Error::ProductionDisabled)?,
                                loan,
                            )?;
                        }
                        permit.check_disclosure_time()
                    },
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
impl NativeTransport for HttpNativeTransport {
    fn public_native_storage_paths(&self) -> Result<NativePublicStoragePaths> {
        Ok(NativePublicStoragePaths {
            wallet_dir: self.config.wallet_dir.clone(),
            keyring_dir: self.config.keyring_dir.clone(),
            history_cache: self.config.history_cache.clone(),
            public_pages: self.config.public_pages_v2.clone(),
        })
    }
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
        self.release_guarded(None, control, payload_digest, permit)
    }
    fn release_with_storage_guard(
        &mut self,
        wallet: &Wallet,
        control: &Control,
        payload_digest: [u8; 32],
        permit: Option<&ExposurePermit<'_>>,
    ) -> Result<Receipt> {
        self.release_guarded(Some(wallet), control, payload_digest, permit)
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use cec_swap_core::terms::{DeadlinePolicy, ExternalNetwork, FeePolicy};
    pub(super) fn agreement() -> Agreement {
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

impl Wallet {
    fn native_public_recipient_spendable(
        &self,
        crypto: &NativeCrypto,
        lock: &VerifiedSwapLock,
        branch: SwapBranch,
        a: &Agreement,
    ) -> crate::Result<bool> {
        if self.healthy().is_err() {
            return Ok(false);
        }
        let record = self.finalized_escrow(crypto, *lock.lock_id())?;
        let expected_status = match branch {
            SwapBranch::Claim => cec_ledger::SwapStatus::Claimed,
            SwapBranch::Refund => cec_ledger::SwapStatus::Refunded,
        };
        if record.status != expected_status || record.scope != *lock.nullifiers() {
            return Err(crate::WalletError::History);
        }
        let fvk = self.viewing_key()?;
        let raw: [u8; 43] = match branch {
            SwapBranch::Claim => &a.cec_claim_destination,
            SwapBranch::Refund => &a.cec_refund_destination,
        }
        .as_slice()
        .try_into()
        .map_err(|_| crate::WalletError::Address)?;
        let address =
            Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(&raw))
                .ok_or(crate::WalletError::Address)?;
        let scope = fvk
            .scope_for_address(&address)
            .ok_or(crate::WalletError::Address)?;
        let payout = lock
            .check_private_output(branch, &fvk.to_ivk(scope), &address, a.cec_min_receive)
            .map_err(|_| crate::WalletError::Note)?;
        let matching = self
            .notes
            .values()
            .filter(|n| n.origin == *lock.lock_id() && n.action == payout.action_index)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return Err(crate::WalletError::Note);
        }
        let n = matching[0];
        let l = self.synchronized_ledger()?;
        let position = n.position.ok_or(crate::WalletError::Note)?;
        let commitment = orchard::note::ExtractedNoteCommitment::from(n.note.commitment());
        if n.note.recipient() != address
            || n.note.value().inner() != a.cec_min_receive
            || n.note.nullifier(&fvk).to_bytes() != n.nullifier
            || commitment.to_bytes() != n.commitment
            || l.commitments()
                .get(usize::try_from(position).map_err(|_| crate::WalletError::Note)?)
                != Some(&n.commitment)
            || l.tree()
                .witness(position)
                .map_err(|_| crate::WalletError::Note)?
                .root(commitment)
                != l.tree().root()
        {
            return Err(crate::WalletError::Note);
        }
        Ok(n.state == crate::NoteState::Spendable && !l.spends().contains_key(&n.nullifier))
    }
}

#[cfg(test)]
mod joint_recipient_binding_tests {
    use super::*;

    // Public binding component only. This does not construct a protected wallet,
    // mint a recipient capability through IPC or claim genuine payment proof.
    fn fixture(
        branch: SwapBranch,
    ) -> (
        Agreement,
        VerifiedNativeRecipientSpendabilitySnapshot,
        LegState,
        Vec<u8>,
        Role,
    ) {
        let mut a = boundary_tests::agreement();
        a.deadlines.max_observation_age = 30;
        let lock_bytes = vec![42; 128];
        let cursor = Cursor {
            height: 7,
            block_hash: [7; 32],
            parent_hash: [6; 32],
            native_time: 1_800_000_000,
            undo_digest: [8; 32],
        };
        let (recipient_role, receiver, recipient, identity, state) = match branch {
            SwapBranch::Claim => (
                Role::ExternalContributor,
                Role::CecContributor,
                a.cec_claim_destination.clone(),
                a.external_identity,
                LegState::Claimed {
                    locator: vec![9; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
            ),
            SwapBranch::Refund => (
                Role::CecContributor,
                Role::ExternalContributor,
                a.cec_refund_destination.clone(),
                a.cec_identity,
                LegState::Refunded {
                    locator: vec![9; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
            ),
        };
        let snapshot = VerifiedNativeRecipientSpendabilitySnapshot {
            agreement: a.digest().unwrap(),
            context: [
                a.cec_network,
                a.cec_configuration,
                a.cec_genesis,
                a.native_profile,
            ],
            cursor,
            lock_id: [9; 32],
            lock_digest: Sha256::digest(&lock_bytes).into(),
            branch,
            branches: [[10; 32], [11; 32]],
            recipient_role,
            recipient_identity: identity,
            recipient: recipient.try_into().unwrap(),
            commitment: [12; 32],
            position: 20,
            action: 0,
            release_height: 6,
            release_index: 1,
            captured_at: 1_800_000_005,
        };
        (a, snapshot, state, lock_bytes, receiver)
    }
    #[test]
    fn joint_recipient_snapshot_binds_both_roles_identity_cursor_and_signed_state() {
        for branch in [SwapBranch::Claim, SwapBranch::Refund] {
            let (a, snapshot, state, lock_bytes, receiver) = fixture(branch);
            let check = |candidate: &VerifiedNativeRecipientSpendabilitySnapshot,
                         terms: &Agreement,
                         state: &LegState,
                         cursor: &Cursor,
                         role: Role| {
                candidate.check_actor_binding(
                    terms,
                    role,
                    &lock_bytes,
                    state,
                    cursor,
                    cursor.native_time,
                    1_800_000_005,
                    snapshot.branches,
                )
            };
            check(&snapshot, &a, &state, &snapshot.cursor, receiver).unwrap();
            assert!(
                check(
                    &snapshot,
                    &a,
                    &state,
                    &snapshot.cursor,
                    snapshot.recipient_role
                )
                .is_err()
            );
            let mut wrong = a.clone();
            wrong.nonce[0] ^= 1;
            assert!(check(&snapshot, &wrong, &state, &snapshot.cursor, receiver).is_err());
            let mut cursor = snapshot.cursor.clone();
            cursor.undo_digest[0] ^= 1;
            assert!(check(&snapshot, &a, &state, &cursor, receiver).is_err());
            let mut candidate = snapshot.clone();
            candidate.recipient_identity[0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            candidate = snapshot.clone();
            candidate.context[2][0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            candidate = snapshot.clone();
            candidate.branches[0][0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            let wrong_locator = match branch {
                SwapBranch::Claim => LegState::Claimed {
                    locator: vec![8; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
                SwapBranch::Refund => LegState::Refunded {
                    locator: vec![8; 32],
                    assurance: Assurance::CanonicalFinalized,
                },
            };
            assert!(check(&snapshot, &a, &wrong_locator, &snapshot.cursor, receiver).is_err());
            candidate = snapshot.clone();
            candidate.lock_digest[0] ^= 1;
            assert!(check(&candidate, &a, &state, &snapshot.cursor, receiver).is_err());
            assert!(
                check(
                    &snapshot,
                    &a,
                    &LegState::Unknown,
                    &snapshot.cursor,
                    receiver
                )
                .is_err()
            );
            let unproven = match branch {
                SwapBranch::Claim => LegState::Claimed {
                    locator: vec![9; 32],
                    assurance: Assurance::LocalDevelopment,
                },
                SwapBranch::Refund => LegState::Refunded {
                    locator: vec![9; 32],
                    assurance: Assurance::Unconfirmed,
                },
            };
            assert!(check(&snapshot, &a, &unproven, &snapshot.cursor, receiver).is_err());
        }
    }
    #[test]
    fn joint_recipient_snapshot_age_uses_engine_safety_and_never_redates_readiness() {
        let (a, snapshot, state, lock_bytes, receiver) = fixture(SwapBranch::Claim);
        let original_capture = snapshot.captured_at();
        let check = |latest| {
            snapshot.check_actor_binding(
                &a,
                receiver,
                &lock_bytes,
                &state,
                &snapshot.cursor,
                snapshot.cursor.native_time,
                latest,
                snapshot.branches,
            )
        };
        // Current common upper + policy allowance is the engine safety domain.
        check(original_capture + a.deadlines.max_observation_age - 5).unwrap();
        assert_eq!(
            check(original_capture + a.deadlines.max_observation_age - 4),
            Err(Error::Stale)
        );
        assert_eq!(check(original_capture - 1), Err(Error::Observation));
        assert_eq!(snapshot.captured_at(), original_capture);
        let mut future = snapshot.clone();
        future.captured_at = u64::MAX;
        assert_eq!(
            future.check_actor_binding(
                &a,
                receiver,
                &lock_bytes,
                &state,
                &snapshot.cursor,
                snapshot.cursor.native_time,
                original_capture,
                snapshot.branches
            ),
            Err(Error::Observation)
        );
    }
}

#[cfg(test)]
mod public_evidence_tests {
    use super::*;
    #[test]
    fn public_native_time_is_exact_and_not_legacy_seconds() {
        let cursor = Cursor {
            height: 2,
            block_hash: [1; 32],
            parent_hash: [2; 32],
            native_time: 100,
            undo_digest: [3; 32],
        };
        let observe = |nanos| {
            native_public_evidence(
                LegState::Unfunded,
                cursor.clone(),
                cec_core::block_context::ConsensusTime {
                    seconds: 100,
                    nanos,
                },
                [[4; 32], [5; 32]],
                false,
                101,
            )
        };
        let subsecond = observe(7).unwrap();
        assert_eq!(subsecond.time.nanoseconds, 7);
        assert!(!subsecond.time.at_or_before(100));
        assert!(subsecond.time.mature(100));
        assert_ne!(subsecond.evidence_ref, observe(0).unwrap().evidence_ref);
        assert!(observe(1_000_000_000).is_err());
        assert!(
            native_public_evidence(
                LegState::Unfunded,
                cursor,
                cec_core::block_context::ConsensusTime {
                    seconds: 99,
                    nanos: 7
                },
                [[4; 32], [5; 32]],
                false,
                101
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod public_storage_tests {
    use super::*;
    use cec_swap_core::public_store::{RoleLease, SharedRoleBudget, Usage, WriteClass};
    use rand_core::RngCore;
    use std::{fs, os::unix::fs::OpenOptionsExt, path::PathBuf};

    struct Fixture {
        root: PathBuf,
        store: Option<crate::secret_store::EncryptedStore>,
        paths: NativePublicStoragePaths,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "cec-public-native-census-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            crate::secret_store::create_private_dir(&root).unwrap();
            let paths = NativePublicStoragePaths {
                wallet_dir: root.join("wallet"),
                keyring_dir: root.join("keys"),
                history_cache: root.join("history"),
                public_pages: Some(root.join("pages")),
            };
            let store = crate::secret_store::EncryptedStore::create(
                &paths.wallet_dir,
                &paths.keyring_dir,
                b"synthetic census component payload",
            )
            .unwrap();
            crate::secret_store::create_private_dir(&paths.history_cache).unwrap();
            crate::secret_store::create_private_dir(paths.public_pages.as_ref().unwrap()).unwrap();
            Self {
                root,
                store: Some(store),
                paths,
            }
        }
        fn store(&self) -> &crate::secret_store::EncryptedStore {
            self.store.as_ref().unwrap()
        }
        fn cache_config(&self) -> crate::cli::Config {
            // Only CacheLock consumes this component configuration. No genesis,
            // observer, proof, signing or native monetary operation is invoked.
            crate::cli::Config {
                private_network: None,
                admitted_network: std::sync::OnceLock::new(),
                schema: "cec-wallet-cli-v1".into(),
                wallet_dir: self.paths.wallet_dir.clone(),
                keyring_dir: self.paths.keyring_dir.clone(),
                api_address: "127.0.0.1:1".parse().unwrap(),
                engine_genesis_file: self.root.join("unused-genesis"),
                expected_engine_sha256: "00".repeat(32),
                expected_config_hash: "00".repeat(32),
                native_observer: self.root.join("unused-observer"),
                crypto_profile: self.root.join("unused-profile"),
                crypto_lock: self.root.join("unused-crypto-lock"),
                verification_key: self.root.join("unused-vk"),
                cargo_lock: self.root.join("unused-cargo-lock"),
                history_cache: self.paths.history_cache.clone(),
                public_pages_v2: self.paths.public_pages.clone(),
                proof_threads: 1,
                swap_clock_uncertainty_seconds: Some(1),
            }
        }
        fn budget(
            &self,
            version: cec_swap_core::public_policy::PolicyVersion,
        ) -> (Agreement, SharedRoleBudget) {
            let mut a = boundary_tests::agreement();
            let mut account = [0; 20];
            rand_core::OsRng.try_fill_bytes(&mut account).unwrap();
            a.schema = 2;
            a.external = cec_swap_core::terms::ExternalNetwork::EthereumEth {
                chain_id: cec_swap_core::public_policy::CHAIN_ID,
                genesis: cec_swap_core::public_policy::GENESIS,
                contract: [7; 20],
                bytecode: cec_swap_core::public_policy::RUNTIME_HASH,
                template: cec_swap_core::public_policy::DOMAIN_HASH,
            };
            a.external_min_receive = a.external_gross;
            a.external_claim_destination = account.to_vec();
            a.external_refund_destination = vec![2; 20];
            a.confirmation_policy = version.digest();
            let profile = cec_swap_core::public_policy::deadline_profile(1_700_000_000).unwrap();
            a.external_expiry = profile.external_expiry;
            a.cec_expiry = profile.cec_expiry;
            a.cec_activation_cutoff = profile.activation;
            a.cec_minimum_remaining = profile.minimum_remaining;
            a.quote_expiry = profile.activation;
            a.deadlines = profile.deadlines;
            let fees = version.action_fee();
            a.fees.external_funding_max = fees[0];
            a.fees.external_claim_max = fees[1];
            a.fees.external_refund_max = fees[2];
            a.fees.external_withdrawal_max = fees[3];
            a.validate().unwrap();
            let lease =
                RoleLease::acquire(cec_swap_core::public_policy::CHAIN_ID, account).unwrap();
            let budget = SharedRoleBudget::create(
                &self.root,
                &self.root.join("budget"),
                &self.root.join("budget-keys"),
                version.digest(),
                Usage::default(),
                lease,
                a.digest().unwrap(),
            )
            .unwrap();
            (a, budget)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.store.take();
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn actor_public_authority_keeps_single_registration_and_exact_role_budget() {
        use crate::swap_actor_client::{ActorPublicAuthority, actor_public_authority_for_pages};
        let f = Fixture::new();
        let mut a = boundary_tests::agreement();
        let mut address = [0; 20];
        rand_core::OsRng.try_fill_bytes(&mut address).unwrap();
        a.schema = 2;
        a.external = cec_swap_core::terms::ExternalNetwork::EthereumEth {
            chain_id: cec_swap_core::public_policy::CHAIN_ID,
            genesis: cec_swap_core::public_policy::GENESIS,
            contract: [7; 20],
            bytecode: cec_swap_core::public_policy::RUNTIME_HASH,
            template: cec_swap_core::public_policy::DOMAIN_HASH,
        };
        a.external_min_receive = a.external_gross;
        a.external_claim_destination = address.to_vec();
        a.external_refund_destination = vec![2; 20];
        a.fees.external_withdrawal_max = 10;
        a.confirmation_policy = cec_swap_core::public_policy::PolicyVersion::V1_1.digest();
        a.deadlines.external_refund_earliest =
            a.external_expiry - 2 * a.deadlines.clock_uncertainty;
        let profile = cec_swap_core::public_policy::deadline_profile(1_700_000_000).unwrap();
        a.external_expiry = profile.external_expiry;
        a.cec_expiry = profile.cec_expiry;
        a.cec_activation_cutoff = profile.activation;
        a.cec_minimum_remaining = profile.minimum_remaining;
        a.quote_expiry = profile.activation;
        a.deadlines = profile.deadlines;
        let fees = cec_swap_core::public_policy::PolicyVersion::V1_1.action_fee();
        a.fees.external_funding_max = fees[0];
        a.fees.external_claim_max = fees[1];
        a.fees.external_refund_max = fees[2];
        a.fees.external_withdrawal_max = fees[3];
        let b = SharedRoleBudget::create(
            &f.root,
            &f.root.join("budget"),
            &f.root.join("budget-keys"),
            a.confirmation_policy,
            Usage::default(),
            RoleLease::acquire(cec_swap_core::public_policy::CHAIN_ID, address).unwrap(),
            a.digest().unwrap(),
        )
        .unwrap();
        for digest in [
            [0; 32],
            cec_swap_core::public_policy::PolicyVersion::V1.digest(),
        ] {
            let mut mismatched = a.clone();
            mismatched.confirmation_policy = digest;
            assert!(
                ActorPublicAuthority::register(
                    f.paths.clone(),
                    mismatched,
                    Role::CecContributor,
                    b.clone()
                )
                .is_err()
            );
        }
        let mut mainnet = a.clone();
        if let cec_swap_core::terms::ExternalNetwork::EthereumEth { chain_id, .. } =
            &mut mainnet.external
        {
            *chain_id = 1;
        }
        assert!(
            ActorPublicAuthority::register(
                f.paths.clone(),
                mainnet,
                Role::CecContributor,
                b.clone()
            )
            .is_err()
        );
        let authority = ActorPublicAuthority::register(
            f.paths.clone(),
            a.clone(),
            Role::CecContributor,
            b.clone(),
        )
        .unwrap();
        assert!(authority.budget().same_budget(&b));
        assert!(authority.matches(&a, Role::ExternalContributor).is_err());
        for _ in 0..16 {
            authority.record_public_class("actor.ipc.response", "observed".into());
        }
        authority.record_public_error("actor.loan.selection_refused", &Error::Limit);
        let original_ring = authority.qualification_diagnostics();
        assert_eq!(original_ring.len(), 16);
        assert_eq!(
            original_ring[0],
            ("actor.ipc.response".into(), "observed".into())
        );
        assert_eq!(
            original_ring[15],
            (
                "actor.loan.selection_refused".into(),
                Error::Limit.to_string()
            )
        );
        for stage in [
            "actor.loan.body_refused",
            "actor.loan.fund_selection_refused",
            "actor.census.selection_refused",
        ] {
            authority.record_first_public_error(stage, &Error::Limit);
            for _ in 0..64 {
                authority.record_first_public_error(stage, &Error::Deadline);
            }
            assert_eq!(authority.qualification_diagnostics(), original_ring);
            let first = authority.qualification_first_refusals();
            let event = first.iter().find(|(name, _, _)| name == stage).unwrap();
            assert_eq!(event.1, Error::Limit.to_string());
        }
        assert_eq!(authority.qualification_first_refusals().len(), 4);
        assert!(matches!(
            ActorPublicAuthority::register(
                f.paths.clone(),
                a.clone(),
                Role::CecContributor,
                b.clone()
            ),
            Err(Error::Busy)
        ));
        let worker =
            actor_public_authority_for_pages(f.paths.public_pages.as_ref().unwrap()).unwrap();
        drop(authority);
        assert!(matches!(
            ActorPublicAuthority::register(
                f.paths.clone(),
                a.clone(),
                Role::CecContributor,
                b.clone()
            ),
            Err(Error::Busy)
        ));
        assert!(worker.operation(1, [0; 32]).is_err());
        drop(worker);
        assert!(actor_public_authority_for_pages(f.paths.public_pages.as_ref().unwrap()).is_none());
        let replacement =
            ActorPublicAuthority::register(f.paths.clone(), a, Role::CecContributor, b).unwrap();
        drop(replacement);
    }

    #[test]
    fn direct_public_census_persists_actual_held_roots_and_live_growth() {
        for version in [
            cec_swap_core::public_policy::PolicyVersion::V1,
            cec_swap_core::public_policy::PolicyVersion::V1_1,
        ] {
            direct_public_census_persists_actual_held_roots_and_live_growth_for_version(version);
        }
    }

    fn direct_public_census_persists_actual_held_roots_and_live_growth_for_version(
        version: cec_swap_core::public_policy::PolicyVersion,
    ) {
        use std::io::Write;
        let fixture = Fixture::new();
        let (a, budget) = fixture.budget(version);
        assert!(
            !budget.exposure_capacity().unwrap(),
            "MISSING_NATIVE_CENSUS_REFUSES_EXPOSURE"
        );
        persist_held_native_census(
            fixture.store(),
            &fixture.paths,
            &a,
            &budget,
            7,
            WriteClass::Routine,
        )
        .unwrap();
        let (_, roots, before) = budget.live_native_census().unwrap().unwrap();
        assert_eq!(roots.len(), 4);
        assert_eq!(before.native_heights, 7);
        assert!(before.native_bytes > 0 && before.metadata_bytes > 0 && before.files > 0);
        assert!(budget.exposure_capacity().unwrap());
        assert!(
            crate::secret_store::EncryptedStore::open(
                &fixture.paths.wallet_dir,
                &fixture.paths.keyring_dir
            )
            .is_err(),
            "ORIGINAL_NATIVE_LEASE_REMAINS_HELD"
        );
        let file = fixture.paths.history_cache.join("new-native-frame");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .unwrap()
            .write_all(b"abc")
            .unwrap();
        fs::hard_link(
            &file,
            fixture.paths.public_pages.as_ref().unwrap().join("alias"),
        )
        .unwrap();
        persist_held_native_census(
            fixture.store(),
            &fixture.paths,
            &a,
            &budget,
            8,
            WriteClass::EssentialRecovery,
        )
        .unwrap();
        let (_, _, after) = budget.live_native_census().unwrap().unwrap();
        assert_eq!(after.files, before.files + 2);
        assert_eq!(after.native_bytes, before.native_bytes + 6);
        assert_eq!(after.native_heights, 8);
        let mut other = a.clone();
        other.nonce[0] ^= 1;
        assert!(
            persist_held_native_census(
                fixture.store(),
                &fixture.paths,
                &other,
                &budget,
                8,
                WriteClass::Routine
            )
            .is_err(),
            "DIFFERENT_AGREEMENT_REFUSED"
        );
        assert_eq!(budget.live_native_census().unwrap().unwrap().2, after);
    }

    #[test]
    fn direct_public_census_refuses_missing_and_substituted_native_roots() {
        let mut fixture = Fixture::new();
        let alternate = fixture.root.join("other-wallet");
        crate::secret_store::create_private_dir(&alternate).unwrap();
        fixture.paths.wallet_dir = alternate;
        assert!(matches!(
            measure_held_native_census(fixture.store(), &fixture.paths, &fixture.root, 7),
            Err(Error::Terms)
        ));
        fixture.paths.wallet_dir = fixture.root.join("wallet");
        fs::remove_dir(&fixture.paths.history_cache).unwrap();
        assert!(
            measure_held_native_census(fixture.store(), &fixture.paths, &fixture.root, 7).is_err(),
            "ABSENT_NATIVE_ROOT_IS_NOT_ZERO_USAGE"
        );
    }

    #[test]
    fn direct_public_census_refuses_changed_original_native_head() {
        for version in [
            cec_swap_core::public_policy::PolicyVersion::V1,
            cec_swap_core::public_policy::PolicyVersion::V1_1,
        ] {
            direct_public_census_refuses_changed_original_native_head_for_version(version);
        }
    }

    fn direct_public_census_refuses_changed_original_native_head_for_version(
        version: cec_swap_core::public_policy::PolicyVersion,
    ) {
        let fixture = Fixture::new();
        let (a, budget) = fixture.budget(version);
        persist_held_native_census(
            fixture.store(),
            &fixture.paths,
            &a,
            &budget,
            7,
            WriteClass::Routine,
        )
        .unwrap();
        let before = budget.live_native_census().unwrap().unwrap().2;
        fs::write(
            fixture.paths.keyring_dir.join("current-head"),
            b"invalid changed head",
        )
        .unwrap();
        assert!(matches!(
            persist_held_native_census(
                fixture.store(),
                &fixture.paths,
                &a,
                &budget,
                7,
                WriteClass::Routine
            ),
            Err(Error::Persistence)
        ));
        assert_eq!(
            budget.live_native_census().unwrap().unwrap().2,
            before,
            "CHANGED_NATIVE_HEAD_CANNOT_MINT_NEW_CENSUS"
        );
    }

    #[test]
    fn direct_public_native_growth_before_body_refuses_all_socket_bytes() {
        for version in [
            cec_swap_core::public_policy::PolicyVersion::V1,
            cec_swap_core::public_policy::PolicyVersion::V1_1,
        ] {
            direct_public_native_growth_before_body_refuses_all_socket_bytes_for_version(version);
        }
    }

    fn direct_public_native_growth_before_body_refuses_all_socket_bytes_for_version(
        version: cec_swap_core::public_policy::PolicyVersion,
    ) {
        use std::io::Read;
        let fixture = Fixture::new();
        let (a, budget) = fixture.budget(version);
        let config = fixture.cache_config();
        // Match the production outer-call lifetime: hold the shared-cache
        // writer lease across both census checks and the actual socket write.
        let cache = crate::cli::CacheLock::open(&config).unwrap();
        persist_held_native_census(
            fixture.store(),
            &fixture.paths,
            &a,
            &budget,
            7,
            WriteClass::Routine,
        )
        .unwrap();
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
                assert!(
                    crate::cli::CacheLock::open(&config).is_err(),
                    "CACHE_LEASE_HELD_THROUGH_BODY_GUARD"
                );
                if checks == 2 {
                    // A real sparse file's logical length is measured by the
                    // same filesystem census. No large allocation or native
                    // payment proof is claimed by this quota regression.
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(fixture.paths.history_cache.join("native-growth"))
                        .unwrap()
                        .set_len(4 * 1024 * 1024 * 1024 + 1)
                        .unwrap();
                }
                persist_held_native_census(
                    fixture.store(),
                    &fixture.paths,
                    &a,
                    &budget,
                    8,
                    WriteClass::Routine,
                )
            },
        );
        assert!(
            matches!(result, Err(Error::Limit)),
            "FRESH_NATIVE_GROWTH_REFUSES_BODY"
        );
        assert!(checks >= 2);
        assert!(
            received.join().unwrap().is_empty(),
            "NO_NATIVE_BODY_BYTES_WRITTEN"
        );
        assert!(!budget.exposure_capacity().unwrap());
        drop(cache);
        assert!(
            crate::cli::CacheLock::open(&config).is_ok(),
            "CACHE_LEASE_RELEASED_BEFORE_NEXT_SYNCHRONIZATION"
        );
    }
}
