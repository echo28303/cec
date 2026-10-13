//! Reviewed, immutable Sepolia policy. Evaluation is read-only; only the durable
//! engine can mint the opaque action capability. No public execution gate is open.
use crate::{Error, Hash, Result, adapter::*, hash, terms::*};
use serde::{Deserialize, Serialize};

pub const CHAIN_ID: u64 = 11_155_111;
pub const GENESIS: Hash = [
    0x25, 0xa5, 0xcc, 0x10, 0x6e, 0xea, 0x71, 0x38, 0xac, 0xab, 0x33, 0x23, 0x1d, 0x71, 0x60, 0xd6,
    0x9c, 0xb7, 0x77, 0xee, 0x0c, 0x2c, 0x55, 0x3f, 0xcd, 0xdf, 0x51, 0x38, 0x99, 0x3e, 0x6d, 0xd9,
];
pub const RUNTIME_HASH: Hash = [
    0xf8, 0x03, 0x1e, 0x00, 0x7d, 0xf6, 0x58, 0x0a, 0x0b, 0xae, 0x2a, 0x04, 0x62, 0x63, 0x49, 0xf5,
    0x2d, 0x41, 0xa1, 0xb2, 0xde, 0xd9, 0x5b, 0x42, 0x8c, 0xb4, 0xb6, 0xbf, 0xae, 0x1c, 0xd0, 0x7d,
];
pub const DOMAIN_HASH: Hash = [
    0xe3, 0xc3, 0x2e, 0xcc, 0x31, 0x2f, 0x05, 0x34, 0x13, 0x10, 0x6d, 0xf9, 0xe0, 0x70, 0xa7, 0x32,
    0xe0, 0xaa, 0x2c, 0xf8, 0x2d, 0xd2, 0x90, 0x76, 0x20, 0x51, 0x91, 0x32, 0xc2, 0xda, 0xf8, 0x20,
];
pub const CONTRACT_VERSION: u64 = 1;
pub const GAS: [u64; 4] = [300_000, 200_000, 150_000, 360_000];
pub const ACTION_FEE: [u128; 4] = [
    30_000_000_000_000_000,
    20_000_000_000_000_000,
    20_000_000_000_000_000,
    40_000_000_000_000_000,
];
pub const ROLE_FEE: [u128; 2] = [100_000_000_000_000_000, 150_000_000_000_000_000];
pub const EXTRA_RESERVE: u128 = 40_000_000_000_000_000;
pub const MAX_FEE_PER_GAS: u128 = 100_000_000_000;
pub const MAX_PRIORITY_FEE: u128 = 5_000_000_000;

/// A reviewed profile selected by the digest authenticated in signed terms.
/// Missing historical account metadata is V1, never a wider profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVersion {
    #[default]
    V1,
    V1_1,
}
impl PolicyVersion {
    pub fn from_digest(digest: Hash) -> Result<Self> {
        for version in [Self::V1, Self::V1_1] {
            if digest == policy_digest_for(version) {
                return Ok(version);
            }
        }
        Err(Error::Network)
    }
    pub fn from_agreement(agreement: &Agreement) -> Result<Self> {
        Self::from_digest(agreement.confirmation_policy)
    }
    pub fn digest(self) -> Hash {
        policy_digest_for(self)
    }
    pub const fn gas(self) -> [u64; 4] {
        match self {
            Self::V1 => GAS,
            Self::V1_1 => [400_000, GAS[1], GAS[2], GAS[3]],
        }
    }
    pub const fn action_fee(self) -> [u128; 4] {
        match self {
            Self::V1 => ACTION_FEE,
            Self::V1_1 => [
                40_000_000_000_000_000,
                ACTION_FEE[1],
                ACTION_FEE[2],
                ACTION_FEE[3],
            ],
        }
    }
    pub const fn max_files(self) -> u64 {
        match self {
            Self::V1 => 131072,
            Self::V1_1 => 524288,
        }
    }
    pub const fn routine_files(self) -> u64 {
        match self {
            Self::V1 => 122880,
            Self::V1_1 => 516096,
        }
    }
    pub const fn max_manifest_bytes(self) -> u64 {
        match self {
            Self::V1 => 32 * 1024 * 1024,
            Self::V1_1 => 128 * 1024 * 1024,
        }
    }
    pub const fn recovery_version(self) -> u32 {
        match self {
            Self::V1 => 3,
            Self::V1_1 => 4,
        }
    }
}

/// The field order is the policy wire contract, never a serde/map ordering.
/// Every reviewed safety constant and recovery rule is encoded explicitly.
/// Rules are versioned boolean requirements, with their order named here.
pub fn canonical_policy() -> Vec<u8> {
    canonical_policy_for(PolicyVersion::V1)
}
/// V1.1 changes only the domain/profile discriminator, funding gas/fee, archive
/// files/manifest/routine-file bounds, and the corresponding recovery envelope.
/// Header and audit ceilings (including their 131072 values) remain V1 limits.
pub fn canonical_policy_for(version: PolicyVersion) -> Vec<u8> {
    let mut b = match version {
        PolicyVersion::V1 => b"CEC-ETH-PUBLIC-POLICY-V1\0".to_vec(),
        PolicyVersion::V1_1 => b"CEC-ETH-PUBLIC-POLICY-V1.1\0".to_vec(),
    };
    for n in [
        match version {
            PolicyVersion::V1 => 1u64,
            PolicyVersion::V1_1 => 2u64,
        },
        CHAIN_ID, // capability/profile versions and chain
        1,
        4,
        1, // observation/catch-up concurrency, account writer
        256 * 1024,
        16 * 1024,
        16 * 1024 * 1024,
        64,
        4096,
        16384,
        128, // transport caps
        3,
        10,
        30,
        2,
        1,
        250, // timeouts/read attempts/backoff/jitter milliseconds
        5,
        10,
        20,
        30,
        60, // rate scheduler backoff
        256,
        2048,
        131072, // header page/job/retained bounds
        5,
        30,
        30,
        90,
        90,
        1800,
        1800,
        180,
        300,
        1200, // clocks, age, progress, inclusion
        1800,
        1800,
        300,
        300,
        1800,
        60,
        7200,
        600, // action budgets, observation, recovery
        43200,
        86400,
        86400,
        86400,
        172800, // E,C,lifetime,offline,horizon
        30,
        5,
        1800,
        60,
        1,
        2,
        5,
        10,
        30,
        60, // polling, urgency, heartbeat, restart/alarm
        8,
        32,
        3,
        1,
        60,
        60,
        1125,
        1000, // nonce/version/replacement/fresh/bump
        6,
        5, // checked nonsecret gas estimate multiplier
        5,
        50, // fee history samples and percentile
        16 * 1024 * 1024 * 1024,
        version.max_files(),
        2048,
        version.max_manifest_bytes(),
        16 * 1024 * 1024, // archive totals
        4 * 1024 * 1024 * 1024,
        64 * 1024,
        65536,
        61440, // observations
        2 * 1024 * 1024 * 1024,
        384,
        256,
        4 * 1024 * 1024, // snapshots
        8 * 1024 * 1024 * 1024,
        65536, // protected/native
        2 * 1024 * 1024 * 1024,
        1024 * 1024 * 1024,
        8192, // metadata/recovery reserve
        version.routine_files(),
        1920,
        131072,
        122880,
        8192, // routine files/chunks/audit/reserved audit
        50,
        60,
        75,
        2,
        4 * 1024 * 1024 * 1024, // watermarks/disk multiplier/workspace
        1,
        4096,
        128,
        1024 * 1024,
        1024 * 1024,
        1024 * 1024,
        512,
        8 * 1024 * 1024, // core bounds
        48 * 1024 * 1024,
        4 * 1024 * 1024, // native history inner bounds
        3 * 3600,
        256 * 1024,
        11520,
        7560, // qualification workload envelope
        2,
        u64::from(version.recovery_version()), // public journal / recovery versions
    ] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    b.extend_from_slice(&GENESIS);
    b.extend_from_slice(&RUNTIME_HASH);
    b.extend_from_slice(&DOMAIN_HASH);
    b.extend_from_slice(&CONTRACT_VERSION.to_be_bytes());
    for n in version.gas() {
        b.extend_from_slice(&n.to_be_bytes());
    }
    for n in version.action_fee().into_iter().chain(ROLE_FEE).chain([
        EXTRA_RESERVE,
        MAX_FEE_PER_GAS,
        MAX_PRIORITY_FEE,
        1_000_000_000,
    ]) {
        b.extend_from_slice(&n.to_be_bytes());
    }
    // Mandatory rules: no redirects/proxy/decompression/provider signer/failover;
    // hash-bound L/S/F + retained ancestry; public disclosure durable independently;
    // funding + first reveal strict admission; chain-scoped recovery; ACK not payment;
    // claim retirement public bytes; refund retirement exact credit; fund retirement
    // finalized expiry; exact intent only; original value + gas reserve; ascending
    // reorg backlog; immutable full replay/prefix; no pruning/limit override;
    // single dedicated software EOA, restore full history, protected unlock keyring;
    // supervisor never funds/reveals, alternate payout explicit owner authority;
    // all bytes AND counters atomic; lifetime horizon never expires credit.
    b.extend_from_slice(&[1; 32]);
    b
}
pub fn policy_digest() -> Hash {
    policy_digest_for(PolicyVersion::V1)
}
pub fn policy_digest_for(version: PolicyVersion) -> Hash {
    hash(&canonical_policy_for(version))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicPolicy {
    pub cec_genesis: Hash,
    pub cec_network: Hash,
    pub cec_configuration: Hash,
    pub native_profile: Hash,
    pub external: ExternalNetwork,
}
impl PublicPolicy {
    pub fn validate(&self) -> Result<()> {
        match self.external {
            ExternalNetwork::EthereumEth {
                chain_id: CHAIN_ID,
                genesis: GENESIS,
                contract,
                bytecode: RUNTIME_HASH,
                template: DOMAIN_HASH,
            } if contract != [0; 20] => Ok(()),
            _ => Err(Error::Network),
        }
    }
    pub fn accepts(&self, a: &Agreement) -> Result<()> {
        self.validate()?;
        a.validate()?;
        let version = PolicyVersion::from_agreement(a)?;
        if self.external != a.external
            || (
                self.cec_genesis,
                self.cec_network,
                self.cec_configuration,
                self.native_profile,
            ) != (
                a.cec_genesis,
                a.cec_network,
                a.cec_configuration,
                a.native_profile,
            )
        {
            return Err(Error::Network);
        }
        let t0 = a
            .external_expiry
            .checked_sub(43200)
            .ok_or(Error::Deadline)?;
        let profile = deadline_profile(t0)?;
        if a.deadlines != profile.deadlines
            || a.cec_expiry != profile.cec_expiry
            || a.cec_activation_cutoff != profile.activation
            || a.cec_minimum_remaining != profile.minimum_remaining
            || a.quote_expiry != profile.activation
            || [
                a.fees.external_funding_max,
                a.fees.external_claim_max,
                a.fees.external_refund_max,
                a.fees.external_withdrawal_max,
            ] != version.action_fee()
        {
            return Err(Error::Terms);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadlineProfile {
    pub external_expiry: u64,
    pub cec_expiry: u64,
    pub activation: u64,
    pub minimum_remaining: u64,
    pub deadlines: DeadlinePolicy,
}
pub fn deadline_profile(t0: u64) -> Result<DeadlineProfile> {
    let e = t0.checked_add(43200).ok_or(Error::Deadline)?;
    let c = t0.checked_add(86400).ok_or(Error::Deadline)?;
    let early = e.checked_sub(10).ok_or(Error::Deadline)?;
    let d = early
        .checked_sub(1800)
        .and_then(|x| x.checked_sub(600))
        .and_then(|x| x.checked_sub(1))
        .ok_or(Error::Deadline)?;
    let activation = d
        .checked_sub(300)
        .and_then(|x| x.checked_sub(1800))
        .ok_or(Error::Deadline)?;
    let deadlines = DeadlinePolicy {
        cec_refund_earliest: c.checked_sub(10).ok_or(Error::Deadline)?,
        external_refund_earliest: early,
        external_refund_latest: e.checked_add(90).ok_or(Error::Deadline)?,
        external_resolution_budget: 1800,
        secret_observation_budget: 60,
        cec_claim_budget: 300,
        cec_recovery_budget: 7200,
        external_claim_budget: 1800,
        safety_margin: 600,
        max_observation_age: 30,
        cec_clock_lag_max: 90,
        external_clock_lag_max: 90,
        clock_uncertainty: 5,
        latest_new_exposure: d,
    };
    deadlines.validate()?;
    Ok(DeadlineProfile {
        external_expiry: e,
        cec_expiry: c,
        activation,
        minimum_remaining: c.checked_sub(activation).ok_or(Error::Deadline)?,
        deadlines,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTime {
    pub seconds: u64,
    pub nanoseconds: u32,
}
impl NativeTime {
    pub fn validate(self) -> Result<()> {
        if self.nanoseconds >= 1_000_000_000 {
            Err(Error::Observation)
        } else {
            Ok(())
        }
    }
    pub fn ceil(self) -> Result<u64> {
        self.validate()?;
        self.seconds
            .checked_add(u64::from(self.nanoseconds != 0))
            .ok_or(Error::Deadline)
    }
    pub fn before(self, seconds: u64) -> bool {
        self.seconds < seconds
    }
    pub fn at_or_before(self, seconds: u64) -> bool {
        self.seconds < seconds || self.seconds == seconds && self.nanoseconds == 0
    }
    pub fn mature(self, seconds: u64) -> bool {
        self.seconds >= seconds
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryChain {
    Cec,
    Ethereum,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermitPurpose {
    Exposure,
    Recovery,
    NonceRetirement,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CecVerifiedEvidence {
    pub cursor: Cursor,
    pub time: NativeTime,
    pub state: LegState,
    pub observed_at: u64,
    pub branches: [Hash; 2],
    pub recipient_spendable: bool,
    pub evidence_ref: Hash,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthCurrentEvidence {
    pub latest: Cursor,
    pub safe: Cursor,
    pub finalized: Cursor,
    pub latest_state: LegState,
    pub finalized_state: LegState,
    pub observed_at: u64,
    pub finalized_progress_at: u64,
    pub extends_retained_finalized: bool,
    pub coherent: bool,
    pub exact_identity: bool,
    pub own_nonce: u64,
    pub account_ready: bool,
    pub gas_ready: bool,
    pub both_roles_initial_gas: bool,
    pub principal_ready: bool,
    pub canonical_payment: bool,
    pub unresolved_obligations: u64,
    pub evidence_refs: Vec<Hash>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanCoverage {
    pub complete: bool,
    pub from_height: u64,
    pub through_height: u64,
    pub retained_headers: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicHealth {
    pub clock_healthy: bool,
    pub clock_rollback: bool,
    pub endpoint_quarantined: bool,
    pub monitor_ready: bool,
    pub storage_ready: bool,
    pub exposure_capacity: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicErrorClass {
    Unavailable,
    Authentication,
    RateLimited,
    CapabilityUnsupported,
    Identity,
    FinalizedConflict,
    NonceConflict,
    Persistence,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainFailure {
    pub chain: RecoveryChain,
    pub class: PublicErrorClass,
}
/// Optional chain evidence means unavailable, never unfunded. No Debug: disclosure.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicObservation {
    pub agreement_digest: Hash,
    pub endpoint_id: String,
    pub started_at: NativeTime,
    pub ended_at: NativeTime,
    pub common_upper: u64,
    pub retained_safety_high_water: u64,
    pub eth: Option<EthCurrentEvidence>,
    pub cec_verified: Option<CecVerifiedEvidence>,
    pub public_disclosure: Option<PublicDisclosure>,
    pub scan_coverage: ScanCoverage,
    pub health: PublicHealth,
    #[serde(default)]
    pub chain_failures: Vec<ChainFailure>,
}
impl PublicObservation {
    pub fn safety_now(&self) -> Result<u64> {
        Ok(self
            .ended_at
            .ceil()?
            .checked_add(5)
            .ok_or(Error::Deadline)?
            .max(self.common_upper)
            .max(self.retained_safety_high_water))
    }
    pub fn validate(&self, a: &Agreement) -> Result<()> {
        if self.chain_failures.len() > 2 {
            return Err(Error::Limit);
        }
        self.started_at.validate()?;
        self.ended_at.validate()?;
        if self.agreement_digest != a.digest()?
            || self.started_at > self.ended_at
            || self
                .ended_at
                .ceil()?
                .checked_sub(self.started_at.seconds)
                .ok_or(Error::Observation)?
                > 30
            || self.endpoint_id.len() > 128
            || self.scan_coverage.retained_headers > 131072
        {
            return Err(Error::Observation);
        }
        if let Some(p) = &self.public_disclosure {
            validate_public_disclosure(a, p)?;
        }
        if let Some(c) = &self.cec_verified {
            c.time.validate()?;
            if c.cursor.native_time != c.time.seconds || c.evidence_ref == [0; 32] {
                return Err(Error::Observation);
            }
        }
        if let Some(e) = &self.eth {
            if e.evidence_refs.is_empty()
                || e.evidence_refs.len() > 512
                || e.evidence_refs.contains(&[0; 32])
                || e.finalized.height > e.safe.height
                || e.safe.height > e.latest.height
                || (e.finalized.height == e.safe.height
                    && e.finalized.block_hash != e.safe.block_hash)
                || (e.safe.height == e.latest.height && e.safe.block_hash != e.latest.block_hash)
            {
                return Err(Error::Observation);
            }
        }
        Ok(())
    }
}
pub fn validate_public_disclosure(a: &Agreement, p: &PublicDisclosure) -> Result<()> {
    if p.secret.hashlock() != a.hashlock
        || p.transaction.is_empty()
        || p.transaction.len() > 1024 * 1024
        || hash(&p.transaction) != p.evidence_digest
    {
        Err(Error::Observation)
    } else {
        Ok(())
    }
}

/// Read-only decision. It cannot authorize a signer or a network write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicAuthorization {
    pub chain: RecoveryChain,
    pub purpose: PermitPurpose,
    pub absolute_expiry: u64,
    pub safety_now: u64,
    pub nonce: Option<u64>,
    pub evidence_refs: Vec<Hash>,
}
fn add(n: u64, parts: &[u64]) -> Result<u64> {
    parts
        .iter()
        .try_fold(n, |x, y| x.checked_add(*y).ok_or(Error::Deadline))
}
fn recent(now: u64, observed: u64, limit: u64) -> Result<()> {
    if observed > now || now.checked_sub(observed).ok_or(Error::Stale)? > limit {
        Err(Error::Stale)
    } else {
        Ok(())
    }
}
fn eth_recovery<'a>(o: &'a PublicObservation) -> Result<&'a EthCurrentEvidence> {
    let e = o.eth.as_ref().ok_or(Error::Stale)?;
    let n = o.safety_now()?;
    if !e.coherent
        || !e.exact_identity
        || !e.extends_retained_finalized
        || o.health.endpoint_quarantined
    {
        return Err(Error::Observation);
    }
    recent(n, e.observed_at, 30)?;
    recent(n, e.latest.native_time, 90)?;
    if !e.account_ready {
        return Err(Error::NonceConflict);
    }
    if !e.gas_ready {
        return Err(Error::Fee);
    }
    Ok(e)
}
fn cec_recovery<'a>(o: &'a PublicObservation, a: &Agreement) -> Result<&'a CecVerifiedEvidence> {
    let c = o.cec_verified.as_ref().ok_or(Error::Stale)?;
    let n = o.safety_now()?;
    recent(n, c.observed_at, 30)?;
    recent(n, c.time.seconds, 90)?;
    if let LegState::Funded(f) = &c.state {
        if f.agreement_digest != a.digest()?
            || f.cec_branches != Some(c.branches)
            || !matches!(f.assurance, Assurance::CanonicalFinalized)
        {
            return Err(Error::Observation);
        }
    }
    Ok(c)
}
fn active(s: &LegState) -> bool {
    matches!(
        s,
        LegState::Funded(_)
            | LegState::RefundEligible
            | LegState::ClaimPending { .. }
            | LegState::RefundPending { .. }
    )
}
fn finalized_funding(s: &LegState) -> bool {
    matches!(s,LegState::Funded(f) if matches!(f.assurance,Assurance::CanonicalFinalized|Assurance::ProviderReportedFinalizedLocallyCrossChecked))
}
/// The exact checked predicates used by the live decision path. Keeping them
/// distinct permits boundary qualification even when another stricter veto wins.
fn checked_deadline_predicates(a: &Agreement, n: u64) -> Result<[bool; 7]> {
    Ok([
        add(n, &[300, 1800])? < a.deadlines.latest_new_exposure,
        add(n, &[300])? < a.cec_activation_cutoff,
        n < a.quote_expiry,
        add(n, &[1800])? < a.deadlines.latest_new_exposure,
        n < a.deadlines.latest_new_exposure,
        add(n, &[1800, 600])? < a.deadlines.external_refund_earliest,
        add(n, &[1800, 60, 300, 7200, 600])? < a.deadlines.cec_refund_earliest,
    ])
}

fn full_admission(o: &PublicObservation, a: &Agreement) -> Result<()> {
    let e = eth_recovery(o)?;
    cec_recovery(o, a)?;
    let n = o.safety_now()?;
    if !o.health.clock_healthy
        || o.health.clock_rollback
        || !o.health.monitor_ready
        || !o.health.storage_ready
        || !o.health.exposure_capacity
        || !o.scan_coverage.complete
        || !e.both_roles_initial_gas
        || !e.principal_ready
    {
        return Err(Error::State);
    }
    recent(n, e.finalized.native_time, 1800)?;
    recent(n, e.finalized_progress_at, 1800)?;
    if !checked_deadline_predicates(a, n)?[6] {
        return Err(Error::Deadline);
    }
    Ok(())
}
/// All decisions re-evaluate current clocks; no F timestamp grants maturity.
pub fn authorize(
    policy: &PublicPolicy,
    a: &Agreement,
    role: Role,
    action: Action,
    o: &PublicObservation,
    independent_public: bool,
) -> Result<PublicAuthorization> {
    policy.accepts(a)?;
    o.validate(a)?;
    if !o.health.storage_ready {
        return Err(Error::Persistence);
    }
    let n = o.safety_now()?;
    let mut expiry = add(n, &[30])?;
    let public = independent_public || o.public_disclosure.is_some();
    let chain = match action {
        Action::FundCec | Action::ClaimCec | Action::RefundCec => RecoveryChain::Cec,
        _ => RecoveryChain::Ethereum,
    };
    let exposure = matches!(action, Action::FundCec | Action::FundExternal)
        || action == Action::ClaimExternal && !public;
    if exposure {
        full_admission(o, a)?;
        if public && matches!(action, Action::FundCec | Action::FundExternal) {
            return Err(Error::State);
        }
        expiry = expiry.min(a.deadlines.latest_new_exposure);
    }
    let mut refs = Vec::new();
    let mut nonce = None;
    if chain == RecoveryChain::Cec {
        let c = cec_recovery(o, a)?;
        refs.push(c.evidence_ref);
        expiry = expiry
            .min(add(c.observed_at, &[31])?)
            .min(add(c.time.seconds, &[91])?);
    } else {
        let e = eth_recovery(o)?;
        refs.extend_from_slice(&e.evidence_refs);
        nonce = Some(e.own_nonce);
        expiry = expiry
            .min(add(e.observed_at, &[31])?)
            .min(add(e.latest.native_time, &[91])?);
    }
    match action {
        Action::FundCec => {
            let c = o.cec_verified.as_ref().ok_or(Error::Stale)?;
            let e = o.eth.as_ref().ok_or(Error::Stale)?;
            if role != Role::CecContributor
                || c.state != LegState::Unfunded
                || e.latest_state != LegState::Unfunded
                || e.finalized_state != LegState::Unfunded
            {
                return Err(Error::State);
            }
            let checks = checked_deadline_predicates(a, n)?;
            if !checks[0]
                || !checks[1]
                || !checks[2]
                || !c.time.at_or_before(a.cec_activation_cutoff)
                || !c.time.at_or_before(
                    a.cec_expiry
                        .checked_sub(a.cec_minimum_remaining)
                        .ok_or(Error::Deadline)?,
                )
            {
                return Err(Error::Deadline);
            }
            expiry = expiry
                .min(
                    a.cec_activation_cutoff
                        .checked_sub(300)
                        .ok_or(Error::Deadline)?,
                )
                .min(
                    a.deadlines
                        .latest_new_exposure
                        .checked_sub(2100)
                        .ok_or(Error::Deadline)?,
                )
                .min(a.quote_expiry);
        }
        Action::FundExternal => {
            let c = o.cec_verified.as_ref().ok_or(Error::Stale)?;
            let e = o.eth.as_ref().ok_or(Error::Stale)?;
            if role != Role::ExternalContributor
                || !finalized_funding(&c.state)
                || e.latest_state != LegState::Unfunded
                || e.finalized_state != LegState::Unfunded
            {
                return Err(Error::State);
            }
            if !checked_deadline_predicates(a, n)?[3] || e.latest.native_time >= a.external_expiry {
                return Err(Error::Deadline);
            }
            expiry = expiry.min(
                a.deadlines
                    .latest_new_exposure
                    .checked_sub(1800)
                    .ok_or(Error::Deadline)?,
            );
        }
        Action::ClaimExternal => {
            let e = o.eth.as_ref().ok_or(Error::Stale)?;
            if role != Role::CecContributor || !active(&e.latest_state) {
                return Err(Error::State);
            }
            if e.latest.native_time >= a.external_expiry {
                return Err(Error::Deadline);
            }
            if !public {
                let c = o.cec_verified.as_ref().ok_or(Error::Stale)?;
                if !finalized_funding(&e.finalized_state)
                    || !finalized_funding(&c.state)
                    || !c.time.before(a.cec_expiry)
                {
                    return Err(Error::State);
                }
                let checks = checked_deadline_predicates(a, n)?;
                if !checks[4] || !checks[5] {
                    return Err(Error::Deadline);
                }
            }
        }
        Action::ClaimCec => {
            let c = o.cec_verified.as_ref().ok_or(Error::Stale)?;
            if role != Role::ExternalContributor || !public || !finalized_funding(&c.state) {
                return Err(Error::State);
            }
            if !c.time.before(a.cec_expiry) {
                return Err(Error::Deadline);
            }
        }
        Action::RefundCec => {
            let c = o.cec_verified.as_ref().ok_or(Error::Stale)?;
            if role != Role::CecContributor || !active(&c.state) {
                return Err(Error::State);
            }
            if !c.time.mature(a.cec_expiry) {
                return Err(Error::Deadline);
            }
        }
        Action::RefundExternal => {
            let e = o.eth.as_ref().ok_or(Error::Stale)?;
            if role != Role::ExternalContributor || !active(&e.latest_state) {
                return Err(Error::State);
            }
            if e.latest.native_time < a.external_expiry {
                return Err(Error::Deadline);
            }
        }
        Action::WithdrawExternal { destination } => {
            let e = o.eth.as_ref().ok_or(Error::Stale)?;
            let LegState::WithdrawalCredit {
                beneficiary,
                amount,
                resolution,
                withdrawal,
                ..
            } = &e.latest_state
            else {
                return Err(Error::State);
            };
            let owner = match resolution {
                ExternalResolution::Claim => Role::CecContributor,
                ExternalResolution::Refund => Role::ExternalContributor,
            };
            let expected = match owner {
                Role::CecContributor => &a.external_claim_destination,
                Role::ExternalContributor => &a.external_refund_destination,
            };
            if role != owner
                || expected.as_slice() != beneficiary
                || *amount != a.external_gross
                || destination == [0; 20]
                || matches!(withdrawal, WithdrawalState::Pending { .. })
            {
                return Err(Error::State);
            }
            // Alternate destination authority is bound by the engine's explicit action intent.
        }
    }
    if n >= expiry {
        return Err(Error::Stale);
    }
    Ok(PublicAuthorization {
        chain,
        purpose: if exposure {
            PermitPurpose::Exposure
        } else {
            PermitPurpose::Recovery
        },
        absolute_expiry: expiry,
        safety_now: n,
        nonce,
        evidence_refs: refs,
    })
}

/// Opaque public-origin loan retained through the genuine native final body
/// guard. Ordinary legacy permits never obtain this authority.
#[derive(Clone)]
pub struct NativePublicStoragePermit {
    agreement: Agreement,
    budget: crate::public_store::SharedRoleBudget,
    projection: (crate::public_store::Usage, u64, u64),
    purpose: PermitPurpose,
    safety_now: u64,
    absolute_expiry: u64,
    issued: std::time::Instant,
    #[cfg(any(test, feature = "local-fault-tests"))]
    test_clock: Option<u64>,
}
impl NativePublicStoragePermit {
    pub fn agreement_terms(&self) -> &Agreement {
        &self.agreement
    }
    pub fn budget(&self) -> crate::public_store::SharedRoleBudget {
        self.budget.clone()
    }
    pub fn write_class(&self) -> crate::public_store::WriteClass {
        if self.purpose == PermitPurpose::Exposure {
            crate::public_store::WriteClass::Routine
        } else {
            crate::public_store::WriteClass::EssentialRecovery
        }
    }
    pub fn check(&self) -> Result<()> {
        self.check_common_time(None)
    }
    /// Check the original loan at a credible current common time. A caller
    /// cannot lower its existing wall or real elapsed-time bound, renew its
    /// expiry, or reset the original exposure forecast baseline and horizon.
    pub fn check_at(&self, now: u64) -> Result<()> {
        self.check_common_time(Some(now))
    }
    fn check_common_time(&self, common_now: Option<u64>) -> Result<()> {
        check_storage_policy_binding(&self.agreement, &self.budget)?;
        let elapsed = self.issued.elapsed();
        let ceil = elapsed
            .as_secs()
            .checked_add(u64::from(elapsed.subsec_nanos() != 0))
            .ok_or(Error::Deadline)?;
        let latest = self.safety_now.checked_add(ceil).ok_or(Error::Deadline)?;
        #[cfg(not(any(test, feature = "local-fault-tests")))]
        let wall = crate::engine::safety_time()?
            .checked_add(5)
            .ok_or(Error::Deadline)?;
        #[cfg(any(test, feature = "local-fault-tests"))]
        let wall = self.test_clock.unwrap_or(
            crate::engine::safety_time()?
                .checked_add(5)
                .ok_or(Error::Deadline)?,
        );
        let now = latest.max(wall).max(common_now.unwrap_or(0));
        if now >= self.absolute_expiry {
            return Err(Error::Deadline);
        }
        if self.purpose == PermitPurpose::Exposure {
            refresh_exposure_projection(&self.budget, self.projection, now)?;
        }
        Ok(())
    }
}
fn check_storage_policy_binding(
    agreement: &Agreement,
    budget: &crate::public_store::SharedRoleBudget,
) -> Result<(Hash, Hash)> {
    let version = PolicyVersion::from_agreement(agreement)?;
    let digest = agreement.digest()?;
    let (chain, _, budget_agreement, budget_policy) = budget.identity()?;
    if !matches!(
        agreement.external,
        ExternalNetwork::EthereumEth {
            chain_id: CHAIN_ID,
            ..
        }
    ) || chain != CHAIN_ID
        || budget_agreement != digest
        || budget_policy != version.digest()
    {
        return Err(Error::Intent);
    }
    Ok((digest, budget_policy))
}
fn refresh_exposure_projection(
    budget: &crate::public_store::SharedRoleBudget,
    projection: (crate::public_store::Usage, u64, u64),
    now: u64,
) -> Result<()> {
    let (baseline, started, horizon_end) = projection;
    let elapsed = now.checked_sub(started).ok_or(Error::Rollback)?;
    if elapsed != 0 {
        budget.update_measured_projection(baseline, elapsed, horizon_end.saturating_sub(now))?;
    }
    if !budget.exposure_capacity()? {
        return Err(Error::Limit);
    }
    Ok(())
}

/// An engine-produced capability bound to one persisted operation, never serde.
pub struct PublicPermit<'a> {
    pub(crate) authorization: PublicAuthorization,
    pub(crate) policy: Hash,
    pub(crate) agreement: Hash,
    pub(crate) action: Action,
    pub(crate) destination: [u8; 20],
    pub(crate) intent: Hash,
    pub(crate) journal_sequence: u64,
    pub(crate) agreement_terms: &'a Agreement,
    pub(crate) budget: crate::public_store::SharedRoleBudget,
    pub(crate) projection: (crate::public_store::Usage, u64, u64),
    pub(crate) secret: Option<&'a crate::Secret>,
    pub(crate) value: u128,
    pub(crate) issued: std::time::Instant,
    #[cfg(any(test, feature = "local-fault-tests"))]
    pub(crate) test_clock: Option<u64>,
}
impl PublicPermit<'_> {
    /// A checked, owned loan for the native worker's final body guard.
    pub fn native_storage_permit(&self) -> Result<NativePublicStoragePermit> {
        if self.authorization.chain != RecoveryChain::Cec {
            return Err(Error::State);
        }
        self.check()?;
        Ok(self.native_storage_loan())
    }
    fn native_storage_loan(&self) -> NativePublicStoragePermit {
        NativePublicStoragePermit {
            agreement: self.agreement_terms.clone(),
            budget: self.budget.clone(),
            projection: self.projection,
            purpose: self.authorization.purpose,
            safety_now: self.authorization.safety_now,
            absolute_expiry: self.authorization.absolute_expiry,
            issued: self.issued,
            #[cfg(any(test, feature = "local-fault-tests"))]
            test_clock: self.test_clock,
        }
    }
    pub(crate) fn check_native_binding(
        &self,
        a: &Agreement,
        action: Action,
        intent: Hash,
    ) -> Result<()> {
        if self.authorization.chain != RecoveryChain::Cec
            || self.agreement != a.digest()?
            || self.action != action
            || self.intent != intent
        {
            return Err(Error::Intent);
        }
        self.check()
    }
    pub(crate) fn native_funding_guard(&self) -> Result<FundingPermit> {
        if self.action != Action::FundCec
            || self.authorization.chain != RecoveryChain::Cec
            || self.authorization.purpose != PermitPurpose::Exposure
        {
            return Err(Error::State);
        }
        self.check()?;
        Ok(FundingPermit {
            agreement: self.agreement,
            intent: self.intent,
            action: self.action,
            cutoff: self.authorization.absolute_expiry,
            fresh_until: self.authorization.absolute_expiry,
            common_anchor: self.authorization.safety_now,
            issued: self.issued,
            clock_uncertainty: 5,
            public_native_storage: Some(self.native_storage_loan()),
        })
    }
    pub(crate) fn native_exposure_guard(&self) -> Result<Option<ExposurePermit<'_>>> {
        if !self.action.carries_secret() {
            return Ok(None);
        }
        if self.action != Action::ClaimCec || self.authorization.chain != RecoveryChain::Cec {
            return Err(Error::State);
        }
        self.check()?;
        Ok(Some(ExposurePermit {
            secret: self.secret.ok_or(Error::State)?,
            agreement: self.agreement,
            journal_sequence: self.journal_sequence,
            intent: self.intent,
            cutoff: Some(self.authorization.absolute_expiry),
            fresh_until: Some(self.authorization.absolute_expiry),
            common_anchor: self.authorization.safety_now,
            issued: self.issued,
            clock_uncertainty: 5,
            public_native_storage: Some(self.native_storage_loan()),
        }))
    }
    pub fn agreement_terms(&self) -> &Agreement {
        self.agreement_terms
    }
    pub fn budget(&self) -> crate::public_store::SharedRoleBudget {
        self.budget.clone()
    }
    pub fn write_class(&self) -> crate::public_store::WriteClass {
        if self.authorization.purpose == PermitPurpose::Exposure {
            crate::public_store::WriteClass::Routine
        } else {
            crate::public_store::WriteClass::EssentialRecovery
        }
    }
    pub fn policy_digest(&self) -> Hash {
        self.policy
    }
    pub fn agreement_digest(&self) -> Hash {
        self.agreement
    }
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn destination(&self) -> [u8; 20] {
        self.destination
    }
    pub fn intent(&self) -> Hash {
        self.intent
    }
    pub fn journal_sequence(&self) -> u64 {
        self.journal_sequence
    }
    pub fn authorization(&self) -> &PublicAuthorization {
        &self.authorization
    }
    pub fn value(&self) -> u128 {
        self.value
    }
    pub fn nonce(&self) -> Option<u64> {
        self.authorization.nonce
    }
    pub fn valid_until(&self) -> u64 {
        self.authorization.absolute_expiry
    }
    pub fn check_time(&self) -> Result<()> {
        self.check()
    }
    pub fn secret(&self) -> Option<&[u8; 32]> {
        self.secret.map(crate::Secret::as_bytes)
    }
    pub fn check_at(&self, now: u64, action: Action, agreement: Hash, intent: Hash) -> Result<()> {
        let (terms_digest, policy) =
            check_storage_policy_binding(self.agreement_terms, &self.budget)?;
        if action != self.action
            || agreement != self.agreement
            || intent != self.intent
            || self.agreement != terms_digest
            || self.policy != policy
            || self.journal_sequence == 0
        {
            return Err(Error::Intent);
        }
        if now >= self.authorization.absolute_expiry {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    pub fn check(&self) -> Result<()> {
        let elapsed = self.issued.elapsed();
        let ceil = elapsed
            .as_secs()
            .checked_add(u64::from(elapsed.subsec_nanos() != 0))
            .ok_or(Error::Deadline)?;
        let latest = self
            .authorization
            .safety_now
            .checked_add(ceil)
            .ok_or(Error::Deadline)?;
        #[cfg(not(any(test, feature = "local-fault-tests")))]
        let wall = crate::engine::safety_time()?
            .checked_add(5)
            .ok_or(Error::Deadline)?;
        #[cfg(any(test, feature = "local-fault-tests"))]
        let wall = self.test_clock.unwrap_or(
            crate::engine::safety_time()?
                .checked_add(5)
                .ok_or(Error::Deadline)?,
        );
        let now = latest.max(wall);
        self.check_at(now, self.action, self.agreement, self.intent)?;
        if self.authorization.purpose == PermitPurpose::Exposure {
            // Native preparation/body guards may just have grown the genuine
            // census after minting. Recompute from the original accepted basis,
            // never a refreshed baseline or a newly extended horizon.
            refresh_exposure_projection(&self.budget, self.projection, now)?;
        }
        Ok(())
    }
}

/// The only expiry/state exception, for a retained exact nonce/action. It never
/// licenses a changed asset intent, a cancel transfer, or private disclosure.
pub fn authorize_nonce_retirement(
    policy: &PublicPolicy,
    a: &Agreement,
    role: Role,
    action: Action,
    o: &PublicObservation,
    independent_public: bool,
    retained_nonce: u64,
) -> Result<PublicAuthorization> {
    policy.accepts(a)?;
    o.validate(a)?;
    if !o.health.storage_ready {
        return Err(Error::Persistence);
    }
    let e = eth_recovery(o)?;
    if e.own_nonce != retained_nonce {
        return Err(Error::NonceConflict);
    }
    match action {
        Action::ClaimExternal | Action::RefundExternal => {
            let LegState::WithdrawalCredit {
                beneficiary,
                amount,
                resolution,
                ..
            } = &e.latest_state
            else {
                return Err(Error::State);
            };
            let (owner, expected, kind) = if action == Action::ClaimExternal {
                (
                    Role::CecContributor,
                    &a.external_claim_destination,
                    ExternalResolution::Claim,
                )
            } else {
                (
                    Role::ExternalContributor,
                    &a.external_refund_destination,
                    ExternalResolution::Refund,
                )
            };
            if role != owner
                || *resolution != kind
                || *amount != a.external_gross
                || expected.as_slice() != beneficiary
            {
                return Err(Error::State);
            }
            if action == Action::ClaimExternal
                && !independent_public
                && o.public_disclosure.is_none()
            {
                return Err(Error::State);
            }
        }
        Action::FundExternal => {
            if role != Role::ExternalContributor {
                return Err(Error::State);
            }
            if e.finalized.native_time < a.external_expiry {
                return Err(Error::Deadline);
            }
            // Original value remains in the retained plan. Upfront principal
            // affordability is necessary even for a provably reverting call.
            if !e.principal_ready {
                return Err(Error::Fee);
            }
        }
        _ => return Err(Error::State),
    }
    let n = o.safety_now()?;
    let expiry = add(e.observed_at, &[31])?.min(add(e.latest.native_time, &[91])?);
    if n >= expiry {
        return Err(Error::Stale);
    }
    Ok(PublicAuthorization {
        chain: RecoveryChain::Ethereum,
        purpose: PermitPurpose::NonceRetirement,
        absolute_expiry: expiry,
        safety_now: n,
        nonce: Some(retained_nonce),
        evidence_refs: e.evidence_refs.clone(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn fixture(n: u64) -> (PublicPolicy, Agreement, PublicObservation) {
        let p = deadline_profile(0).unwrap();
        let policy = PublicPolicy {
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_profile: [4; 32],
            external: ExternalNetwork::EthereumEth {
                chain_id: CHAIN_ID,
                genesis: GENESIS,
                contract: [5; 20],
                bytecode: RUNTIME_HASH,
                template: DOMAIN_HASH,
            },
        };
        let a = Agreement {
            schema: 2,
            protocol: 1,
            cec_genesis: policy.cec_genesis,
            cec_network: policy.cec_network,
            cec_configuration: policy.cec_configuration,
            native_suite: 1,
            native_profile: policy.native_profile,
            external: policy.external.clone(),
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 1000,
            external_min_receive: 1000,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: ACTION_FEE[0],
                external_claim_max: ACTION_FEE[1],
                external_refund_max: ACTION_FEE[2],
                external_withdrawal_max: ACTION_FEE[3],
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![7; 43],
            cec_refund_destination: vec![8; 43],
            external_claim_destination: vec![9; 20],
            external_refund_destination: vec![10; 20],
            hashlock: crate::Secret::from_bytes([11; 32]).hashlock(),
            cec_expiry: p.cec_expiry,
            cec_activation_cutoff: p.activation,
            cec_minimum_remaining: p.minimum_remaining,
            cec_fee_policy: [12; 32],
            external_expiry: p.external_expiry,
            quote_expiry: p.activation,
            confirmation_policy: policy_digest(),
            deadlines: p.deadlines,
            nonce: [13; 32],
            cec_identity: ed25519_dalek::SigningKey::from_bytes(&[14; 32])
                .verifying_key()
                .to_bytes(),
            external_identity: ed25519_dalek::SigningKey::from_bytes(&[15; 32])
                .verifying_key()
                .to_bytes(),
            adapter_version: 1,
        };
        // Local wall is n-u; the conservative N is exactly the injected n.
        let cursor = Cursor {
            height: 100,
            block_hash: [20; 32],
            parent_hash: [19; 32],
            native_time: n,
            undo_digest: [21; 32],
        };
        let o = PublicObservation {
            agreement_digest: a.digest().unwrap(),
            endpoint_id: "fixture-geth".into(),
            started_at: NativeTime {
                seconds: n - 5,
                nanoseconds: 0,
            },
            ended_at: NativeTime {
                seconds: n - 5,
                nanoseconds: 0,
            },
            common_upper: n,
            retained_safety_high_water: n,
            eth: Some(EthCurrentEvidence {
                latest: cursor.clone(),
                safe: cursor.clone(),
                finalized: cursor.clone(),
                latest_state: LegState::Unfunded,
                finalized_state: LegState::Unfunded,
                observed_at: n - 5,
                finalized_progress_at: n - 5,
                extends_retained_finalized: true,
                coherent: true,
                exact_identity: true,
                own_nonce: 0,
                account_ready: true,
                gas_ready: true,
                both_roles_initial_gas: true,
                principal_ready: true,
                canonical_payment: false,
                unresolved_obligations: 0,
                evidence_refs: vec![[22; 32]],
            }),
            cec_verified: Some(CecVerifiedEvidence {
                cursor,
                state: LegState::Unfunded,
                time: NativeTime {
                    seconds: n,
                    nanoseconds: 0,
                },
                observed_at: n - 5,
                branches: [hash(b"claim"), hash(b"refund")],
                recipient_spendable: false,
                evidence_ref: [23; 32],
            }),
            public_disclosure: None,
            scan_coverage: ScanCoverage {
                complete: true,
                from_height: 0,
                through_height: 100,
                retained_headers: 100,
            },
            health: PublicHealth {
                clock_healthy: true,
                clock_rollback: false,
                endpoint_quarantined: false,
                monitor_ready: true,
                storage_ready: true,
                exposure_capacity: true,
            },
            chain_failures: vec![],
        };
        (policy, a, o)
    }
    pub(crate) fn funded(a: &Agreement, cec: bool, branches: [Hash; 2]) -> LegState {
        LegState::Funded(FundedLeg {
            agreement_digest: a.digest().unwrap(),
            locator: vec![1],
            assurance: if cec {
                Assurance::CanonicalFinalized
            } else {
                Assurance::ProviderReportedFinalizedLocallyCrossChecked
            },
            block_hash: [20; 32],
            cec_branches: if cec { Some(branches) } else { None },
        })
    }
    pub(crate) fn credit(a: &Agreement, claim: bool) -> LegState {
        LegState::WithdrawalCredit {
            locator: vec![1],
            assurance: Assurance::Unconfirmed,
            beneficiary: if claim {
                a.external_claim_destination.as_slice().try_into().unwrap()
            } else {
                a.external_refund_destination.as_slice().try_into().unwrap()
            },
            amount: a.external_gross,
            resolution: if claim {
                ExternalResolution::Claim
            } else {
                ExternalResolution::Refund
            },
            withdrawal: WithdrawalState::Unpaid,
        }
    }
    #[test]
    fn public_policy_deadline_examples_and_overflow() {
        let p = deadline_profile(0).unwrap();
        assert_eq!(
            (
                p.external_expiry,
                p.cec_expiry,
                p.activation,
                p.minimum_remaining,
                p.deadlines.latest_new_exposure
            ),
            (43200, 86400, 38689, 47711, 40789)
        );
        assert_eq!(deadline_profile(u64::MAX), Err(Error::Deadline));
        for (n, ok) in [(38388, true), (38389, false), (38390, false)] {
            let (p, a, o) = fixture(n);
            assert_eq!(
                authorize(&p, &a, Role::CecContributor, Action::FundCec, &o, false).is_ok(),
                ok,
                "{n}"
            );
        }
        for (n, ok) in [(38988, true), (38989, false), (38990, false)] {
            let (p, a, mut o) = fixture(n);
            let c = o.cec_verified.as_mut().unwrap();
            c.state = funded(&a, true, c.branches);
            assert_eq!(
                authorize(
                    &p,
                    &a,
                    Role::ExternalContributor,
                    Action::FundExternal,
                    &o,
                    false
                )
                .is_ok(),
                ok,
                "{n}"
            );
        }
        for (n, ok) in [(40788, true), (40789, false), (40790, false)] {
            let (p, a, mut o) = fixture(n);
            let c = o.cec_verified.as_mut().unwrap();
            c.state = funded(&a, true, c.branches);
            let e = o.eth.as_mut().unwrap();
            e.latest_state = funded(&a, false, c.branches);
            e.finalized_state = e.latest_state.clone();
            assert_eq!(
                authorize(
                    &p,
                    &a,
                    Role::CecContributor,
                    Action::ClaimExternal,
                    &o,
                    false
                )
                .is_ok(),
                ok,
                "{n}"
            );
        }
    }
    #[test]
    fn public_policy_native_nanos_and_maturity_boundaries() {
        for (seconds, nanos) in [(86399, 999999999), (86400, 0), (86400, 1), (86401, 0)] {
            let (p, a, mut o) = fixture(seconds);
            o.eth = None;
            let c = o.cec_verified.as_mut().unwrap();
            c.time = NativeTime {
                seconds,
                nanoseconds: nanos,
            };
            c.state = funded(&a, true, c.branches);
            assert_eq!(
                authorize(&p, &a, Role::CecContributor, Action::RefundCec, &o, false).is_ok(),
                seconds >= 86400
            );
            assert_eq!(
                authorize(
                    &p,
                    &a,
                    Role::ExternalContributor,
                    Action::ClaimCec,
                    &o,
                    true
                )
                .is_ok(),
                seconds < 86400
            );
        }
        for seconds in [43199, 43200, 43201] {
            let (p, a, mut o) = fixture(seconds);
            o.cec_verified = None;
            let e = o.eth.as_mut().unwrap();
            e.latest_state = funded(&a, false, [[1; 32]; 2]);
            assert_eq!(
                authorize(
                    &p,
                    &a,
                    Role::ExternalContributor,
                    Action::RefundExternal,
                    &o,
                    false
                )
                .is_ok(),
                seconds >= 43200
            );
            assert_eq!(
                authorize(
                    &p,
                    &a,
                    Role::CecContributor,
                    Action::ClaimExternal,
                    &o,
                    true
                )
                .is_ok(),
                seconds < 43200
            );
        }
        assert!(
            NativeTime {
                seconds: 38689,
                nanoseconds: 0
            }
            .at_or_before(38689)
        );
        assert!(
            !NativeTime {
                seconds: 38689,
                nanoseconds: 1
            }
            .at_or_before(38689)
        );
        assert_eq!(
            NativeTime {
                seconds: 0,
                nanoseconds: 1_000_000_000
            }
            .validate(),
            Err(Error::Observation)
        );
        assert_eq!(
            NativeTime {
                seconds: u64::MAX,
                nanoseconds: 1
            }
            .ceil(),
            Err(Error::Deadline)
        );
    }
    #[test]
    fn public_policy_chain_scoped_recovery_and_no_private_shortcut() {
        let (p, a, mut o) = fixture(43000);
        let c = o.cec_verified.as_mut().unwrap();
        c.state = funded(&a, true, c.branches);
        let e = o.eth.as_mut().unwrap();
        e.latest_state = funded(&a, false, c.branches);
        e.finalized_state = e.latest_state.clone();
        e.finalized.native_time = 40000;
        e.finalized_progress_at = 40000;
        assert_eq!(
            authorize(
                &p,
                &a,
                Role::CecContributor,
                Action::ClaimExternal,
                &o,
                false
            ),
            Err(Error::Stale)
        );
        assert!(
            authorize(
                &p,
                &a,
                Role::CecContributor,
                Action::ClaimExternal,
                &o,
                true
            )
            .is_ok()
        );
        o.cec_verified = None;
        assert!(
            authorize(
                &p,
                &a,
                Role::CecContributor,
                Action::ClaimExternal,
                &o,
                true
            )
            .is_ok()
        );
        let (p, a, mut o) = fixture(86400);
        o.eth = None;
        o.health.endpoint_quarantined = true;
        let c = o.cec_verified.as_mut().unwrap();
        c.state = funded(&a, true, c.branches);
        assert!(authorize(&p, &a, Role::CecContributor, Action::RefundCec, &o, false).is_ok());
        let (p, a, mut o) = fixture(43200);
        o.cec_verified = None;
        let e = o.eth.as_mut().unwrap();
        e.latest_state = credit(&a, true);
        e.finalized.native_time = 40000;
        e.finalized_progress_at = 40000;
        assert!(
            authorize(
                &p,
                &a,
                Role::CecContributor,
                Action::WithdrawExternal {
                    destination: [9; 20]
                },
                &o,
                false
            )
            .is_ok()
        );
        assert_eq!(
            authorize_nonce_retirement(
                &p,
                &a,
                Role::CecContributor,
                Action::ClaimExternal,
                &o,
                false,
                0
            ),
            Err(Error::State)
        );
        assert!(
            authorize_nonce_retirement(
                &p,
                &a,
                Role::CecContributor,
                Action::ClaimExternal,
                &o,
                true,
                0
            )
            .is_ok()
        );
    }
    #[test]
    fn public_policy_funding_retirement_finalized_expiry_and_original_value() {
        for f in [43199, 43200, 43201] {
            let (p, a, mut o) = fixture(43210);
            let e = o.eth.as_mut().unwrap();
            e.finalized.native_time = f;
            e.latest_state = LegState::Unfunded;
            assert_eq!(
                authorize_nonce_retirement(
                    &p,
                    &a,
                    Role::ExternalContributor,
                    Action::FundExternal,
                    &o,
                    false,
                    0
                )
                .is_ok(),
                f >= 43200
            );
        }
        let (p, a, mut o) = fixture(43210);
        o.eth.as_mut().unwrap().principal_ready = false;
        assert_eq!(
            authorize_nonce_retirement(
                &p,
                &a,
                Role::ExternalContributor,
                Action::FundExternal,
                &o,
                false,
                0
            ),
            Err(Error::Fee)
        );
    }
    #[test]
    fn public_policy_binding_refuses_any_override_and_equal_heads_valid() {
        let (p, a, o) = fixture(1000);
        assert!(p.accepts(&a).is_ok());
        assert!(o.validate(&a).is_ok());
        let mut changed = a.clone();
        changed.fees.external_funding_max += 1;
        assert_eq!(p.accepts(&changed), Err(Error::Terms));
        let mut changed = a.clone();
        changed.confirmation_policy = [0; 32];
        assert_eq!(p.accepts(&changed), Err(Error::Network));
        let mut changed = a.clone();
        changed.deadlines.cec_recovery_budget += 1;
        assert_eq!(p.accepts(&changed), Err(Error::Terms));
        let mut changed = p.clone();
        if let ExternalNetwork::EthereumEth { chain_id, .. } = &mut changed.external {
            *chain_id = 1;
        }
        assert_eq!(changed.validate(), Err(Error::Network));
    }
    #[test]
    fn public_policy_clock_age_lag_and_progress_all_boundaries() {
        for (age, ok) in [(29, true), (30, true), (31, false)] {
            let (p, a, mut o) = fixture(1000);
            o.eth.as_mut().unwrap().observed_at = 1000 - age;
            o.cec_verified.as_mut().unwrap().observed_at = 1000 - age;
            assert_eq!(
                authorize(&p, &a, Role::CecContributor, Action::FundCec, &o, false).is_ok(),
                ok
            );
        }
        for (lag, ok) in [(89, true), (90, true), (91, false)] {
            let (p, a, mut o) = fixture(1000);
            o.eth.as_mut().unwrap().latest.native_time = 1000 - lag;
            assert_eq!(
                authorize(&p, &a, Role::CecContributor, Action::FundCec, &o, false).is_ok(),
                ok
            );
            let (p, a, mut o) = fixture(1000);
            o.cec_verified.as_mut().unwrap().time.seconds = 1000 - lag;
            o.cec_verified.as_mut().unwrap().cursor.native_time = 1000 - lag;
            assert_eq!(
                authorize(&p, &a, Role::CecContributor, Action::FundCec, &o, false).is_ok(),
                ok
            );
        }
        for (age, ok) in [(1799, true), (1800, true), (1801, false)] {
            let (p, a, mut o) = fixture(3000);
            let e = o.eth.as_mut().unwrap();
            e.finalized.native_time = 3000 - age;
            e.finalized_progress_at = 3000 - age;
            assert_eq!(
                authorize(&p, &a, Role::CecContributor, Action::FundCec, &o, false).is_ok(),
                ok
            );
        }
        for condition in 0..3 {
            let (p, a, mut o) = fixture(1000);
            match condition {
                0 => o.health.clock_healthy = false,
                1 => o.health.clock_rollback = true,
                _ => o.scan_coverage.complete = false,
            };
            assert!(authorize(&p, &a, Role::CecContributor, Action::FundCec, &o, false).is_err());
        }
    }
    #[test]
    fn public_policy_every_live_inequality_minus_equal_plus_and_static_separation() {
        let (_, a, _) = fixture(1000);
        let boundaries = [
            a.deadlines.latest_new_exposure - 2100,
            a.cec_activation_cutoff - 300,
            a.quote_expiry,
            a.deadlines.latest_new_exposure - 1800,
            a.deadlines.latest_new_exposure,
            a.deadlines.external_refund_earliest - 2400,
            a.deadlines.cec_refund_earliest - 9960,
        ];
        for (index, boundary) in boundaries.into_iter().enumerate() {
            for (n, expected) in [
                (boundary - 1, true),
                (boundary, false),
                (boundary + 1, false),
            ] {
                assert_eq!(
                    checked_deadline_predicates(&a, n).unwrap()[index],
                    expected,
                    "predicate {index} at {n}"
                );
            }
        }
        let rhs = add(
            a.deadlines.external_refund_latest,
            &[1800, 60, 300, 7200, 600],
        )
        .unwrap();
        for (left, expected) in [(rhs - 1, false), (rhs, false), (rhs + 1, true)] {
            let mut p = a.deadlines.clone();
            p.cec_refund_earliest = left;
            assert_eq!(p.validate().is_ok(), expected);
        }
        let strict = a.deadlines.external_refund_earliest - 1800 - 600;
        for (cutoff, expected) in [(strict - 1, true), (strict, false), (strict + 1, false)] {
            let mut p = a.deadlines.clone();
            p.latest_new_exposure = cutoff;
            assert_eq!(p.validate().is_ok(), expected);
        }
        assert_eq!(
            checked_deadline_predicates(&a, u64::MAX),
            Err(Error::Deadline)
        );
    }
    #[test]
    fn public_policy_exact_version_bytes_and_digest_vectors() {
        let v1 = concat!(
            "4345432d4554482d5055424c49432d504f4c4943592d56310000000000000000010000000000aa36a70000000000000001000000000000000400000000000000",
            "01000000000004000000000000000040000000000001000000000000000000004000000000000010000000000000004000000000000000008000000000000000",
            "03000000000000000a000000000000001e0000000000000002000000000000000100000000000000fa0000000000000005000000000000000a00000000000000",
            "14000000000000001e000000000000003c0000000000000100000000000000080000000000000200000000000000000005000000000000001e00000000000000",
            "1e000000000000005a000000000000005a0000000000000708000000000000070800000000000000b4000000000000012c00000000000004b000000000000007",
            "080000000000000708000000000000012c000000000000012c0000000000000708000000000000003c0000000000001c200000000000000258000000000000a8",
            "c0000000000001518000000000000151800000000000015180000000000002a300000000000000001e0000000000000005000000000000070800000000000000",
            "3c000000000000000100000000000000020000000000000005000000000000000a000000000000001e000000000000003c000000000000000800000000000000",
            "2000000000000000030000000000000001000000000000003c000000000000003c000000000000046500000000000003e8000000000000000600000000000000",
            "05000000000000000500000000000000320000000400000000000000000002000000000000000008000000000002000000000000000100000000000001000000",
            "0000000000000100000000000000010000000000000000f000000000008000000000000000000001800000000000000100000000000040000000000002000000",
            "000000000000010000000000008000000000000000400000000000000000002000000000000001e00000000000000007800000000000020000000000000001e0",
            "0000000000000020000000000000000032000000000000003c000000000000004b00000000000000020000000100000000000000000000000100000000000010",
            "00000000000000008000000000001000000000000000100000000000000010000000000000000002000000000000800000000000000300000000000000004000",
            "000000000000002a3000000000000400000000000000002d000000000000001d880000000000000002000000000000000325a5cc106eea7138acab33231d7160",
            "d69cb777ee0c2c553fcddf5138993e6dd9f8031e007df6580a0bae2a04626349f52d41a1b2ded95b428cb4b6bfae1cd07de3c32ecc312f053413106df9e070a7",
            "32e0aa2cf82dd2907620519132c2daf820000000000000000100000000000493e00000000000030d4000000000000249f00000000000057e4000000000000000",
            "00006a94d74f430000000000000000000000470de4df820000000000000000000000470de4df8200000000000000000000008e1bc9bf04000000000000000000",
            "00016345785d8a000000000000000000000214e8348c4f00000000000000000000008e1bc9bf0400000000000000000000000000174876e80000000000000000",
            "00000000012a05f2000000000000000000000000003b9aca000101010101010101010101010101010101010101010101010101010101010101",
        );
        let v11 = concat!(
            "4345432d4554482d5055424c49432d504f4c4943592d56312e310000000000000000020000000000aa36a7000000000000000100000000000000040000000000",
            "00000100000000000400000000000000004000000000000100000000000000000000400000000000001000000000000000400000000000000000800000000000",
            "000003000000000000000a000000000000001e0000000000000002000000000000000100000000000000fa0000000000000005000000000000000a0000000000",
            "000014000000000000001e000000000000003c0000000000000100000000000000080000000000000200000000000000000005000000000000001e0000000000",
            "00001e000000000000005a000000000000005a0000000000000708000000000000070800000000000000b4000000000000012c00000000000004b00000000000",
            "0007080000000000000708000000000000012c000000000000012c0000000000000708000000000000003c0000000000001c2000000000000002580000000000",
            "00a8c0000000000001518000000000000151800000000000015180000000000002a300000000000000001e000000000000000500000000000007080000000000",
            "00003c000000000000000100000000000000020000000000000005000000000000000a000000000000001e000000000000003c00000000000000080000000000",
            "00002000000000000000030000000000000001000000000000003c000000000000003c000000000000046500000000000003e800000000000000060000000000",
            "00000500000000000000050000000000000032000000040000000000000000000800000000000000000800000000000800000000000000010000000000000100",
            "00000000000000000100000000000000010000000000000000f00000000000800000000000000000000180000000000000010000000000004000000000000200",
            "0000000000000000010000000000008000000000000000400000000000000000002000000000000007e000000000000000078000000000000200000000000000",
            "01e00000000000000020000000000000000032000000000000003c000000000000004b0000000000000002000000010000000000000000000000010000000000",
            "00100000000000000000800000000000100000000000000010000000000000001000000000000000000200000000000080000000000000030000000000000000",
            "4000000000000000002a3000000000000400000000000000002d000000000000001d880000000000000002000000000000000425a5cc106eea7138acab33231d",
            "7160d69cb777ee0c2c553fcddf5138993e6dd9f8031e007df6580a0bae2a04626349f52d41a1b2ded95b428cb4b6bfae1cd07de3c32ecc312f053413106df9e0",
            "70a732e0aa2cf82dd2907620519132c2daf82000000000000000010000000000061a800000000000030d4000000000000249f00000000000057e400000000000",
            "000000008e1bc9bf040000000000000000000000470de4df820000000000000000000000470de4df8200000000000000000000008e1bc9bf0400000000000000",
            "000000016345785d8a000000000000000000000214e8348c4f00000000000000000000008e1bc9bf0400000000000000000000000000174876e8000000000000",
            "000000000000012a05f2000000000000000000000000003b9aca000101010101010101010101010101010101010101010101010101010101010101",
        );
        assert_eq!(hex::encode(canonical_policy_for(PolicyVersion::V1)), v1);
        assert_eq!(canonical_policy_for(PolicyVersion::V1), canonical_policy());
        assert_eq!(hex::encode(canonical_policy_for(PolicyVersion::V1_1)), v11);
        assert_eq!(canonical_policy_for(PolicyVersion::V1_1).len(), 1275);
        assert_eq!(
            hex::encode(policy_digest_for(PolicyVersion::V1_1)),
            "4cd7a31e3acffb60cd8668858e18d8880d9fd84e720b9d3530b5f5865a2394a2"
        );
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            assert_eq!(PolicyVersion::from_digest(version.digest()), Ok(version));
        }
        assert_eq!(PolicyVersion::from_digest([0; 32]), Err(Error::Network));
        // These are the complete reviewed differences after each domain prefix.
        let old = canonical_policy_for(PolicyVersion::V1);
        let new = canonical_policy_for(PolicyVersion::V1_1);
        let mut expected = old[b"CEC-ETH-PUBLIC-POLICY-V1\0".len()..].to_vec();
        for (field, value) in [
            (0, 2u64),
            (72, 524288),
            (74, 134217728),
            (89, 516096),
            (114, 4),
        ] {
            expected[field * 8..field * 8 + 8].copy_from_slice(&value.to_be_bytes());
        }
        expected[1024..1032].copy_from_slice(&400000u64.to_be_bytes());
        expected[1056..1072].copy_from_slice(&40000000000000000u128.to_be_bytes());
        assert_eq!(new[b"CEC-ETH-PUBLIC-POLICY-V1.1\0".len()..], expected);
    }
    #[test]
    fn public_policy_signed_version_substitution_cannot_widen_old_terms() {
        let (policy, agreement, _) = fixture(1000);
        let cec = ed25519_dalek::SigningKey::from_bytes(&[14; 32]);
        let external = ed25519_dalek::SigningKey::from_bytes(&[15; 32]);
        let old = SignedAgreement::sign(agreement, &cec, &external).unwrap();
        let old_digest = old.verify().unwrap();
        assert_eq!(old.terms.digest().unwrap(), old_digest);
        assert_eq!(
            PolicyVersion::from_agreement(&old.terms),
            Ok(PolicyVersion::V1)
        );
        assert!(policy.accepts(&old.terms).is_ok());
        let mut substituted = old.clone();
        substituted.terms.confirmation_policy = PolicyVersion::V1_1.digest();
        assert_eq!(substituted.verify(), Err(Error::Signature));
        assert_eq!(policy.accepts(&substituted.terms), Err(Error::Terms));
        substituted.terms.fees.external_funding_max = PolicyVersion::V1_1.action_fee()[0];
        assert_eq!(substituted.verify(), Err(Error::Signature));
        let new = SignedAgreement::sign(substituted.terms, &cec, &external).unwrap();
        assert!(new.verify().is_ok());
        assert_ne!(new.verify().unwrap(), old_digest);
        assert_eq!(
            PolicyVersion::from_agreement(&new.terms),
            Ok(PolicyVersion::V1_1)
        );
        assert!(policy.accepts(&new.terms).is_ok());
        let mut mismatched = new.terms.clone();
        mismatched.confirmation_policy = PolicyVersion::V1.digest();
        assert_eq!(policy.accepts(&mismatched), Err(Error::Terms));
        mismatched.confirmation_policy = [99; 32];
        assert_eq!(policy.accepts(&mismatched), Err(Error::Network));
        assert_eq!(old.verify().unwrap(), old_digest);
    }
    #[test]
    fn public_policy_opaque_permit_and_native_loan_bind_exact_terms_and_budget_version() {
        use crate::public_store::{RoleLease, SharedRoleBudget, Usage};
        use rand_core::RngCore;
        use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt};
        use std::{fs, path::Path, time::Instant};
        let parent =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/eth-public-policy-v11");
        fs::create_dir_all(&parent).unwrap();
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (policy, mut a, _) = fixture(1000);
            a.confirmation_policy = version.digest();
            a.fees.external_funding_max = version.action_fee()[0];
            policy.accepts(&a).unwrap();
            let root = parent.join(format!(
                "permit-binding-{}-{}",
                std::process::id(),
                rand_core::OsRng.next_u64()
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let budget = SharedRoleBudget::create(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                version.digest(),
                Usage::default(),
                RoleLease::acquire(
                    CHAIN_ID,
                    hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
                )
                .unwrap(),
                a.digest().unwrap(),
            )
            .unwrap();
            let mut permit = PublicPermit {
                authorization: PublicAuthorization {
                    chain: RecoveryChain::Cec,
                    purpose: PermitPurpose::Recovery,
                    absolute_expiry: 1100,
                    safety_now: 1000,
                    nonce: None,
                    evidence_refs: vec![[22; 32]],
                },
                policy: version.digest(),
                agreement: a.digest().unwrap(),
                action: Action::RefundCec,
                destination: [5; 20],
                intent: [33; 32],
                journal_sequence: 1,
                agreement_terms: &a,
                budget,
                projection: (Usage::default(), 1000, 1100),
                secret: None,
                value: 0,
                issued: Instant::now(),
                test_clock: Some(1000),
            };
            assert!(
                permit
                    .check_at(1000, permit.action, permit.agreement, permit.intent)
                    .is_ok()
            );
            let loan = permit.native_storage_permit().unwrap();
            assert!(loan.check().is_ok());
            assert!(loan.clone().check().is_ok());
            permit.policy = match version {
                PolicyVersion::V1 => PolicyVersion::V1_1.digest(),
                PolicyVersion::V1_1 => PolicyVersion::V1.digest(),
            };
            assert_eq!(permit.check(), Err(Error::Intent));
            let mut changed_loan = loan.clone();
            changed_loan.agreement.confirmation_policy = permit.policy;
            changed_loan.agreement.fees.external_funding_max =
                PolicyVersion::from_digest(permit.policy)
                    .unwrap()
                    .action_fee()[0];
            assert_eq!(changed_loan.check(), Err(Error::Intent));
            permit.policy = version.digest();
            permit.agreement = [99; 32];
            assert_eq!(permit.check(), Err(Error::Intent));
            assert!(loan.check().is_ok());
        }
    }
    #[test]
    fn native_storage_common_time_preserves_original_expiry_binding_and_projection() {
        use crate::public_store::{
            NativeCensusDomain, NativeCensusRoot, PublicJournal, RoleLease, SharedRoleBudget,
            Usage, WriteClass,
        };
        use rand_core::RngCore;
        use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt};
        use std::{
            fs,
            path::Path,
            time::{Duration, Instant},
        };
        let parent =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/eth-public-policy-v11");
        fs::create_dir_all(&parent).unwrap();
        for version in [PolicyVersion::V1, PolicyVersion::V1_1] {
            let (policy, mut agreement, _) = fixture(1000);
            agreement.confirmation_policy = version.digest();
            agreement.fees.external_funding_max = version.action_fee()[0];
            policy.accepts(&agreement).unwrap();
            let root = parent.join(format!(
                "native-common-time-{}-{}",
                std::process::id(),
                rand_core::OsRng.next_u64()
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let budget = SharedRoleBudget::create(
                &root,
                &root.join("budget"),
                &root.join("budget-keyring"),
                version.digest(),
                Usage::default(),
                RoleLease::acquire(
                    CHAIN_ID,
                    hash(root.as_os_str().as_bytes())[..20].try_into().unwrap(),
                )
                .unwrap(),
                agreement.digest().unwrap(),
            )
            .unwrap();
            let mut loan = NativePublicStoragePermit {
                agreement,
                budget: budget.clone(),
                projection: (Usage::default(), 1000, 1100),
                purpose: PermitPurpose::Recovery,
                safety_now: 1000,
                absolute_expiry: 1100,
                issued: Instant::now(),
                test_clock: Some(1000),
            };
            let unchanged = (
                budget.head().unwrap(),
                budget.usage().unwrap(),
                budget.forecast().unwrap(),
            );
            assert!(loan.check().is_ok());
            assert!(loan.check_at(1099).is_ok());
            assert_eq!(loan.check_at(1100), Err(Error::Deadline));
            assert_eq!(loan.check_at(1101), Err(Error::Deadline));
            assert!(loan.check_at(0).is_ok());
            assert_eq!(loan.absolute_expiry, 1100);
            let mut elapsed = loan.clone();
            elapsed.issued = Instant::now() - Duration::from_secs(100);
            assert_eq!(elapsed.check_at(0), Err(Error::Deadline));
            assert_eq!(elapsed.check(), Err(Error::Deadline));
            let mut wall = loan.clone();
            wall.test_clock = Some(1100);
            assert_eq!(wall.check_at(0), Err(Error::Deadline));
            assert_eq!(wall.check(), Err(Error::Deadline));
            let mut substituted = loan.clone();
            let other = if version == PolicyVersion::V1 {
                PolicyVersion::V1_1
            } else {
                PolicyVersion::V1
            };
            substituted.agreement.confirmation_policy = other.digest();
            substituted.agreement.fees.external_funding_max = other.action_fee()[0];
            assert_eq!(substituted.check_at(1099), Err(Error::Intent));
            assert_eq!(substituted.check(), Err(Error::Intent));
            assert_eq!(
                (
                    budget.head().unwrap(),
                    budget.usage().unwrap(),
                    budget.forecast().unwrap()
                ),
                unchanged,
            );

            // A real retained observation is projected from the ORIGINAL
            // baseline/start/horizon at the supplied current common time.
            let native = root.join("component-native");
            fs::DirBuilder::new().mode(0o700).create(&native).unwrap();
            crate::store::write_new(&native.join("profile-fixture"), &[7; 64]).unwrap();
            budget
                .observe_live_native_census(
                    Usage {
                        native_bytes: 64,
                        files: 1,
                        ..Usage::default()
                    },
                    [0x49; 32],
                    &[NativeCensusRoot {
                        member: "component-native".into(),
                        domain: NativeCensusDomain::Native,
                    }],
                    WriteClass::Routine,
                )
                .unwrap();
            let mut journal = PublicJournal::create(
                &root.join("journal"),
                &root.join("journal-keyring"),
                version.digest(),
                &0u64.to_be_bytes(),
                "ACCEPTED",
                Usage::default(),
                budget.clone(),
            )
            .unwrap();
            let baseline = budget.usage().unwrap();
            loan.purpose = PermitPurpose::Exposure;
            loan.projection = (baseline, 1000, 1100);
            journal
                .append_observation(
                    journal.sequence(),
                    journal.state_digest(),
                    &1u64.to_be_bytes(),
                    hash(&1u64.to_be_bytes()),
                    "OBSERVED",
                    WriteClass::Routine,
                )
                .unwrap();
            assert!(loan.check_at(1031).is_ok());
            // One observation + ceil(1 * original remaining69 / elapsed31).
            assert_eq!(budget.forecast().unwrap().observation_records, 4);
            assert_eq!(loan.projection, (baseline, 1000, 1100));
            assert_eq!(loan.absolute_expiry, 1100);
            assert_eq!(loan.write_class(), WriteClass::Routine);
            let before_expiry = (
                budget.head().unwrap(),
                budget.usage().unwrap(),
                budget.forecast().unwrap(),
            );
            assert_eq!(loan.check_at(1100), Err(Error::Deadline));
            assert_eq!(loan.check_at(1101), Err(Error::Deadline));
            assert_eq!(
                (
                    budget.head().unwrap(),
                    budget.usage().unwrap(),
                    budget.forecast().unwrap()
                ),
                before_expiry,
                "expired common time must not mutate the original projection",
            );
        }
    }
    #[test]
    fn public_policy_digest_golden_vector() {
        assert_eq!(
            hex::encode(policy_digest()),
            "26ebfbd8c40a96345d2cf5da6a8b1085204845a63bb7257b9e9819581b2b7955"
        );
        assert_eq!(canonical_policy().len(), 1273);
    }
}
