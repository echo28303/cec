//! Bounded owner advice over already authenticated shared-evaluator observations.
//! The runtime wrapper compares configured-node checkpoint bytes with selected
//! verified history before constructing advisory samples. It creates no new
//! finality or spending capability. Quote/Confirm own exact fee approval.
use cec_nam::{
    Id,
    fee_selection::compare_rates,
    fees::{ResourcePolicy, ResourceUsage},
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

pub const MAX_WINDOW: usize = 8;
pub const MAX_RATE_SAMPLES: usize = 128;
pub const MAX_SOURCES: usize = 8;
pub const MAX_AGE_SECONDS: u64 = 3600;

/// An authenticated complete checkpoint, not a node's declared fee statistics.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BlockSample {
    pub context: Id,
    pub policy: Id,
    pub block: Id,
    pub height: u64,
    pub time: u64,
    pub usage: ResourceUsage,
    /// Exact completed group fees and chargeable work, excluding common work.
    pub rates: Vec<(u128, u128)>,
}
#[derive(Clone)]
pub(crate) struct SourceHistory {
    /// Identity from the configured route, never a response-supplied identifier.
    pub source: Id,
    /// Empty means this configured source was unavailable, not an empty chain.
    pub blocks: Vec<BlockSample>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetAmount {
    pub asset_hex: String,
    /// Canonical atomic decimal; these amounts do not include an unapproved fee.
    pub amount: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualReason {
    NoAuthenticatedHistory,
    NoCommonRecentCheckpoint,
    NoIncludedRates,
    UpperBoundExceedsCapacity,
    RateExceedsFeeDomain,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Advice {
    Manual {
        reason: ManualReason,
    },
    Recent {
        /// Advice only. It is never substituted into a Quote or accepted intent.
        suggested_fee: String,
        included_fee: String,
        included_work: String,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeEstimate {
    pub context_id_hex: String,
    pub policy_id_hex: String,
    pub amounts: Vec<AssetAmount>,
    /// Real Unix observation time for advice; never the PNDR service clock.
    pub estimated_at: u64,
    pub fresh_until: u64,
    pub observed_height: u64,
    pub candidate_public_bytes_upper_bound: u64,
    pub candidate_work_upper_bound: String,
    /// Same order as ResourceUsage, including complete enclosing evidence.
    pub resource_upper_bound: [u64; 7],
    pub byte_capacity: u64,
    pub work_capacity: String,
    pub configured_nodes: u8,
    pub available_nodes: u8,
    pub corroborating_nodes: u8,
    pub distinct_blocks: u8,
    pub included_rate_samples: u16,
    pub maximum_byte_utilization_bps: u16,
    pub maximum_work_utilization_bps: u16,
    pub zero_offer_allowed: bool,
    pub manual_fee_min: String,
    pub manual_fee_max: String,
    pub advice: Advice,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EstimateError {
    Bounds,
    Context,
    Stale,
    Conflict,
    Arithmetic,
}

// Callers pass only fixed tags or payload-free API/estimator error enums.
fn advice_history(
    s06: bool,
    stage: &'static str,
    error: impl std::fmt::Debug,
) -> crate::WalletError {
    if s06 {
        eprintln!("S06_FEE_ADVICE stage={stage} error={error:?}");
    }
    crate::WalletError::History
}

/// The ten-second window owns checkpoint probes, not the subsequent protected
/// selection check. That check keeps its existing provider bounds and original
/// caller deadline; neither allowance is restarted here.
fn finish_checkpoint_probes<T>(
    s06: bool,
    probe_deadline: std::time::Instant,
    parent: Option<std::time::Instant>,
    recheck: impl FnOnce() -> crate::Result<T>,
    mut now: impl FnMut() -> std::time::Instant,
) -> crate::Result<T> {
    if now() >= probe_deadline {
        return Err(advice_history(s06, "probe_deadline", "Deadline"));
    }
    let checked = recheck().map_err(|error| {
        let _ = advice_history(s06, "protected_recheck", "History");
        error
    })?;
    if parent.is_some_and(|end| now() >= end) {
        return Err(advice_history(s06, "parent_deadline", "Deadline"));
    }
    Ok(checked)
}

#[cfg(any(feature = "pndr-local-network-candidate", test))]
#[derive(Debug, PartialEq, Eq)]
enum CommitFileMatch {
    Exact,
    CanonicalFlagOnly,
}

/// Comet's tip `seen` commit becomes a historical `canonical` commit. The
/// routing flag carries no signing authority (engine-guard decodeSyncCommit).
/// Accept only true -> false at that exact outer token; the authenticated SHA
/// still covers every other byte, including the full header and signatures.
#[cfg(any(feature = "pndr-local-network-candidate", test))]
fn match_commit_file(raw: &[u8], expected: Id) -> Option<CommitFileMatch> {
    use serde_json::value::RawValue;
    use sha2::{Digest, Sha256};
    if raw.is_empty() || raw.len() > cec_api::checkpoints::MAX_COMMIT {
        return None;
    }
    if <Id>::from(Sha256::digest(raw)) == expected {
        return Some(CommitFileMatch::Exact);
    }
    if raw.len() == cec_api::checkpoints::MAX_COMMIT {
        return None; // Replacing true with false adds one byte.
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Rpc<'a> {
        jsonrpc: &'a str,
        #[serde(borrow)]
        id: &'a RawValue,
        #[serde(borrow)]
        result: CommitResult<'a>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CommitResult<'a> {
        #[serde(borrow, rename = "signed_header")]
        _signed_header: SignedHeader<'a>,
        #[serde(borrow)]
        canonical: &'a RawValue,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignedHeader<'a> {
        #[serde(borrow, rename = "header")]
        _header: &'a RawValue,
        #[serde(borrow, rename = "commit")]
        _commit: &'a RawValue,
    }
    let rpc: Rpc<'_> = serde_json::from_slice(raw).ok()?;
    if rpc.jsonrpc != "2.0" || rpc.id.get().len() > 66 || rpc.result.canonical.get() != "true" {
        return None;
    }
    match serde_json::from_str::<serde_json::Value>(rpc.id.get()).ok()? {
        serde_json::Value::String(value) if value.len() <= 64 => (),
        serde_json::Value::Number(value) if value.as_i64().is_some() => (),
        _ => return None,
    }
    let start = (rpc.result.canonical.get().as_ptr() as usize).checked_sub(raw.as_ptr() as usize)?;
    let end = start.checked_add(4)?;
    if raw.get(start..end)? != b"true" {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(raw.get(..start)?);
    hash.update(b"false");
    hash.update(raw.get(end..)?);
    (<Id>::from(hash.finalize()) == expected).then_some(CommitFileMatch::CanonicalFlagOnly)
}

fn decimal(value: &str) -> Option<u128> {
    (!value.is_empty()
        && (value == "0" || !value.starts_with('0'))
        && value.bytes().all(|b| b.is_ascii_digit()))
    .then(|| value.parse().ok())
    .flatten()
}
fn id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl FeeEstimate {
    pub fn valid(&self) -> bool {
        id(&self.context_id_hex)
            && id(&self.policy_id_hex)
            && self.amounts.len() <= cec_nam::note::OUTPUTS
            && self
                .amounts
                .iter()
                .all(|a| id(&a.asset_hex) && decimal(&a.amount).is_some_and(|n| n > 0))
            && self
                .amounts
                .windows(2)
                .all(|w| w[0].asset_hex < w[1].asset_hex)
            && self.estimated_at > 0
            && self.fresh_until >= self.estimated_at
            && self.candidate_public_bytes_upper_bound > 0
            && self.candidate_public_bytes_upper_bound == self.resource_upper_bound[0]
            && decimal(&self.candidate_work_upper_bound).is_some_and(|n| n > 0)
            && self.byte_capacity > 0
            && decimal(&self.work_capacity).is_some_and(|n| n > 0)
            && self.configured_nodes as usize <= MAX_SOURCES
            && self.available_nodes <= self.configured_nodes
            && self.corroborating_nodes <= self.available_nodes
            && self.distinct_blocks as usize <= MAX_WINDOW
            && self.included_rate_samples as usize <= MAX_RATE_SAMPLES
            && self.maximum_byte_utilization_bps <= 10_000
            && self.maximum_work_utilization_bps <= 10_000
            && self.zero_offer_allowed
            && self.manual_fee_min == "0"
            && self.manual_fee_max == u64::MAX.to_string()
            && match &self.advice {
                Advice::Manual { .. } => true,
                Advice::Recent {
                    suggested_fee,
                    included_fee,
                    included_work,
                } => {
                    self.distinct_blocks > 0
                        && self.included_rate_samples > 0
                        && self.corroborating_nodes > 0
                        && decimal(suggested_fee).is_some_and(|n| n <= u64::MAX as u128)
                        && decimal(included_fee).is_some()
                        && decimal(included_work).is_some_and(|n| n > 0)
                }
            }
    }
}

/// Floor(10000*n/d), without an overflowing n*10000 product.
fn utilization(n: u128, d: u128) -> Result<u16, EstimateError> {
    if d == 0 || n > d {
        return Err(EstimateError::Bounds);
    }
    let (mut low, mut high) = (0u16, 10_000u16);
    while low < high {
        let middle = low + (high - low + 1) / 2;
        if compare_rates(n, d, middle as u128, 10_000).map_err(|_| EstimateError::Arithmetic)?
            != Ordering::Less
        {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    Ok(low)
}
/// Smallest u64 offer attaining a sampled rate; exact even if products overflow.
fn fee_at_rate(work: u128, rate: (u128, u128)) -> Result<Option<u64>, EstimateError> {
    if work == 0 || rate.1 == 0 {
        return Err(EstimateError::Bounds);
    }
    if compare_rates(u64::MAX as u128, work, rate.0, rate.1)
        .map_err(|_| EstimateError::Arithmetic)?
        == Ordering::Less
    {
        return Ok(None);
    }
    let (mut low, mut high) = (0u64, u64::MAX);
    while low < high {
        let middle = low + (high - low) / 2;
        if compare_rates(middle as u128, work, rate.0, rate.1)
            .map_err(|_| EstimateError::Arithmetic)?
            == Ordering::Less
        {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Ok(Some(low))
}

/// Every nonempty source is independently checked by the caller. Only the
/// bounded common recent checkpoint set is sampled; repeated peer copies never
/// increase an included rate's statistical weight. Unavailable sources confer
/// no corroboration. No candidate, approval, lock or outbox is changed here.
pub(crate) fn estimate(
    context: Id,
    policy: &ResourcePolicy,
    upper_bound: ResourceUsage,
    amounts: Vec<AssetAmount>,
    now: u64,
    max_age_seconds: u64,
    configured: &[Id],
    sources: &[SourceHistory],
) -> Result<FeeEstimate, EstimateError> {
    let policy_id = policy.id().map_err(|_| EstimateError::Bounds)?;
    let work = policy
        .work(upper_bound)
        .map_err(|_| EstimateError::Arithmetic)?;
    let configured_set = configured.iter().copied().collect::<BTreeSet<_>>();
    if context == [0; 32]
        || now == 0
        || max_age_seconds == 0
        || max_age_seconds > MAX_AGE_SECONDS
        || work == 0
        || configured.len() > MAX_SOURCES
        || configured_set.len() != configured.len()
        || configured_set.contains(&[0; 32])
        || sources.len() > MAX_SOURCES
    {
        return Err(EstimateError::Bounds);
    }
    let mut seen_sources = BTreeSet::new();
    let mut by_height = BTreeMap::<u64, (BlockSample, BTreeSet<Id>)>::new();
    let mut available = 0u8;
    for source in sources {
        if !configured_set.contains(&source.source)
            || !seen_sources.insert(source.source)
            || source.blocks.len() > MAX_WINDOW
        {
            return Err(EstimateError::Bounds);
        }
        if !source.blocks.is_empty() {
            available += 1;
        }
        for block in &source.blocks {
            if block.context != context || block.policy != policy_id {
                return Err(EstimateError::Context);
            }
            if block.time > now || now - block.time > max_age_seconds {
                return Err(EstimateError::Stale);
            }
            if block.height == 0
                || block.time == 0
                || block.block == [0; 32]
                || block.rates.len() > MAX_RATE_SAMPLES
                || policy.check_capacity(block.usage).is_err()
                || block.rates.iter().any(|r| r.1 == 0)
            {
                return Err(EstimateError::Bounds);
            }
            let sum_work = block
                .rates
                .iter()
                .try_fold(0u128, |n, r| n.checked_add(r.1))
                .ok_or(EstimateError::Arithmetic)?;
            if sum_work
                > policy
                    .work(block.usage)
                    .map_err(|_| EstimateError::Arithmetic)?
            {
                return Err(EstimateError::Bounds);
            }
            match by_height.get_mut(&block.height) {
                Some((old, peers)) if old == block => {
                    peers.insert(source.source);
                }
                Some(_) => return Err(EstimateError::Conflict),
                None => {
                    by_height.insert(
                        block.height,
                        (block.clone(), BTreeSet::from([source.source])),
                    );
                }
            }
        }
    }
    let mut result = FeeEstimate {
        context_id_hex: hex::encode(context),
        policy_id_hex: hex::encode(policy_id),
        amounts,
        estimated_at: now,
        fresh_until: now,
        observed_height: 0,
        candidate_public_bytes_upper_bound: upper_bound.public_bytes,
        candidate_work_upper_bound: work.to_string(),
        resource_upper_bound: upper_bound.terms(),
        byte_capacity: policy.max_public_bytes,
        work_capacity: policy.max_work.to_string(),
        configured_nodes: configured.len() as u8,
        available_nodes: available,
        corroborating_nodes: 0,
        distinct_blocks: 0,
        included_rate_samples: 0,
        maximum_byte_utilization_bps: 0,
        maximum_work_utilization_bps: 0,
        zero_offer_allowed: true,
        manual_fee_min: "0".into(),
        manual_fee_max: u64::MAX.to_string(),
        advice: Advice::Manual {
            reason: ManualReason::NoAuthenticatedHistory,
        },
    };
    if available == 0 {
        return result
            .valid()
            .then_some(result)
            .ok_or(EstimateError::Bounds);
    }
    let blocks = by_height
        .values()
        .rev()
        .filter(|(_, peers)| peers.len() == available as usize)
        .take(MAX_WINDOW)
        .collect::<Vec<_>>();
    if blocks.is_empty() {
        result.advice = Advice::Manual {
            reason: ManualReason::NoCommonRecentCheckpoint,
        };
        return result
            .valid()
            .then_some(result)
            .ok_or(EstimateError::Bounds);
    }
    let mut rates = Vec::new();
    result.fresh_until = u64::MAX;
    for (block, peers) in blocks {
        result.observed_height = result.observed_height.max(block.height);
        result.fresh_until = result.fresh_until.min(
            block
                .time
                .checked_add(max_age_seconds)
                .ok_or(EstimateError::Arithmetic)?,
        );
        result.corroborating_nodes = peers.len() as u8;
        result.distinct_blocks += 1;
        result.maximum_byte_utilization_bps = result.maximum_byte_utilization_bps.max(utilization(
            block.usage.public_bytes as u128,
            policy.max_public_bytes as u128,
        )?);
        result.maximum_work_utilization_bps = result.maximum_work_utilization_bps.max(utilization(
            policy
                .work(block.usage)
                .map_err(|_| EstimateError::Arithmetic)?,
            policy.max_work,
        )?);
        for rate in &block.rates {
            if rates.len() == MAX_RATE_SAMPLES {
                break;
            }
            rates.push(*rate);
        }
    }
    result.included_rate_samples = rates.len() as u16;
    result.advice = if policy.check_capacity(upper_bound).is_err() {
        Advice::Manual {
            reason: ManualReason::UpperBoundExceedsCapacity,
        }
    } else if rates.is_empty() {
        Advice::Manual {
            reason: ManualReason::NoIncludedRates,
        }
    } else {
        rates.sort_by(|a, b| {
            compare_rates(a.0, a.1, b.0, b.1).expect("validated positive rate denominators")
        });
        let index = if result
            .maximum_byte_utilization_bps
            .max(result.maximum_work_utilization_bps)
            >= 9000
        {
            (rates.len() / 2).max((rates.len() * 3).div_ceil(4) - 1)
        } else {
            rates.len() / 2
        };
        let rate = rates[index];
        match fee_at_rate(work, rate)? {
            Some(fee) => Advice::Recent {
                suggested_fee: fee.to_string(),
                included_fee: rate.0.to_string(),
                included_work: rate.1.to_string(),
            },
            None => Advice::Manual {
                reason: ManualReason::RateExceedsFeeDomain,
            },
        }
    };
    result
        .valid()
        .then_some(result)
        .ok_or(EstimateError::Bounds)
}

/// Read-only current owner estimate. The local permit appoints every probe
/// endpoint. Exact signed checkpoint-file equality corroborates the selected
/// authenticated prefix; the peers never supply resource or price assertions.
/// A bounded probe horizon stays inside the caller's absolute invocation parent.
pub(crate) fn estimate_current(
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    legs: &[crate::pndr_api::PaymentLeg],
    max_age_seconds: u64,
    allow_local: bool,
    parent: Option<std::time::Instant>,
) -> crate::Result<FeeEstimate> {
    let descriptor = view.network_descriptor().clone();
    let upper_bound = cec_ledger::fee_market::conservative_transfer_resources(&descriptor)
        .map_err(|_| crate::WalletError::Limit)?;
    let totals = crate::pndr_api::debit_totals(legs, 0).ok_or(crate::WalletError::Request)?;
    let amounts = totals
        .into_iter()
        .map(|(asset_hex, amount)| AssetAmount {
            asset_hex,
            amount: amount.to_string(),
        })
        .collect();
    estimate_current_for_usage(
        view,
        genesis,
        upper_bound,
        amounts,
        max_age_seconds,
        allow_local,
        parent,
    )
}

/// The same authenticated observations and bounded probes for a resource bound
/// derived by the current operation mapper. A caller must never accept proof
/// counts or resource claims from a sender. This function changes no approval.
pub(crate) fn estimate_current_for_usage(
    view: &mut cec_abci::incremental::VerifiedIncremental,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    upper_bound: ResourceUsage,
    amounts: Vec<AssetAmount>,
    max_age_seconds: u64,
    allow_local: bool,
    parent: Option<std::time::Instant>,
) -> crate::Result<FeeEstimate> {
    use crate::WalletError;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    let descriptor = view.network_descriptor().clone();
    if descriptor.nam_context() != genesis.ledger().descriptor().nam_context()
        || view.genesis_hash() != genesis.ledger().genesis_hash()
    {
        return Err(WalletError::Network);
    }
    let context = descriptor.nam_context().identity();
    let s06 = descriptor.dpos_s06_local();
    let policy = descriptor.resource_policy();
    let observations = view
        .fee_observations(MAX_WINDOW as u8)
        .map_err(|_| advice_history(s06, "fee_history", "History"))?;
    let blocks = observations
        .iter()
        .map(|sample| {
            if sample.time.validate().is_err()
                || sample.work
                    != policy
                        .work(sample.usage)
                        .map_err(|_| advice_history(s06, "fee_history", "InvalidSample"))?
                || sample.byte_capacity != policy.max_public_bytes
                || sample.work_capacity != policy.max_work
            {
                return Err(advice_history(s06, "fee_history", "InvalidSample"));
            }
            Ok(BlockSample {
                context: sample.context,
                policy: sample.policy,
                block: sample.block,
                height: sample.height,
                time: u64::try_from(sample.time.seconds)
                    .map_err(|_| advice_history(s06, "fee_history", "InvalidSample"))?,
                usage: sample.usage,
                rates: sample.rates.iter().map(|r| (r[0], r[1])).collect(),
            })
        })
        .collect::<crate::Result<Vec<_>>>()?;
    let mut configured = Vec::new();
    let mut sources = Vec::new();
    let start = Instant::now();
    let probe_end = start
        .checked_add(Duration::from_secs(10))
        .ok_or(WalletError::Limit)?;
    let deadline = parent.map_or(probe_end, |end| end.min(probe_end));
    if deadline <= start {
        return Err(advice_history(s06, "probe_deadline", "Deadline"));
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if let Some(permit) = genesis.ledger().descriptor().local_pndr_authorization() {
        let nodes = permit.manifest()["nodes"]
            .as_array()
            .ok_or(WalletError::Network)?;
        if nodes.is_empty() || nodes.len() > MAX_SOURCES {
            return Err(WalletError::Limit);
        }
        let mut endpoints = std::collections::BTreeSet::new();
        for node in nodes {
            let address = node["api_address"]
                .as_str()
                .ok_or(WalletError::Network)?
                .parse::<std::net::SocketAddr>()
                .map_err(|_| WalletError::Network)?;
            if !address.ip().is_loopback() || !endpoints.insert(address) {
                return Err(WalletError::Network);
            }
            let source = cec_nam::digest(
                b"NAM/fee-estimate-source",
                &[&context, address.to_string().as_bytes()],
            );
            configured.push(source);
            let matched = if allow_local {
                if let Some(latest) = observations.last() {
                    corroborate_checkpoint(address, latest, deadline, s06)?
                } else {
                    false
                }
            } else {
                false
            };
            sources.push(SourceHistory {
                source,
                blocks: if matched { blocks.clone() } else { Vec::new() },
            });
        }
    }
    let _ = (allow_local, deadline);
    // Finish the probe horizon before rechecking the same protected selection.
    finish_checkpoint_probes(
        s06,
        deadline,
        parent,
        || view.fee_observations(1).map_err(|_| WalletError::History),
        Instant::now,
    )?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| advice_history(s06, "estimate", "Clock"))?
        .as_secs();
    estimate(
        context,
        &policy,
        upper_bound,
        amounts,
        now,
        max_age_seconds,
        &configured,
        &sources,
    )
    .map_err(|error| advice_history(s06, "estimate", error))
}

/// Same policy/work presentation when an admitted market observation transport
/// is unavailable (for example the guarded component DPoS owner). `now` is Unix
/// advisory time, not a service-authority clock. Missing history stays explicit;
/// this does not synthesize utilization or a fee recommendation.
pub(crate) fn manual_current_for_usage(
    context: Id,
    policy: &ResourcePolicy,
    upper_bound: ResourceUsage,
    amounts: Vec<AssetAmount>,
    now: u64,
    max_age_seconds: u64,
) -> crate::Result<FeeEstimate> {
    estimate(
        context,
        policy,
        upper_bound,
        amounts,
        now,
        max_age_seconds,
        &[],
        &[],
    )
    .map_err(|_| crate::WalletError::History)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn corroborate_checkpoint(
    address: std::net::SocketAddr,
    expected: &cec_abci::incremental::FeeObservation,
    deadline: std::time::Instant,
    s06: bool,
) -> crate::Result<bool> {
    use sha2::{Digest, Sha256};
    use std::time::{Duration, Instant};
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| advice_history(s06, "probe_deadline", "Deadline"))?;
    if remaining.is_zero() {
        return Err(advice_history(s06, "probe_deadline", "Deadline"));
    }
    // One request per exact configured endpoint. No DNS, redirects, fallback,
    // retry, new quote or renewed deadline is involved in an unavailable read.
    let response = match cec_api::http::post_checkpoints_blocking(
        address,
        &cec_api::Request::GetCheckpoint {
            height: expected.height,
        },
        4 * 1024 * 1024,
        remaining.min(Duration::from_secs(2)),
    ) {
        Ok(response) => response,
        Err(
            cec_api::Code::Unavailable
            | cec_api::Code::Busy
            | cec_api::Code::NotReady
            | cec_api::Code::NotFound,
        ) => return Ok(false),
        Err(error) => {
            return Err(advice_history(
                s06,
                "checkpoint",
                ("CheckpointTransport", error),
            ));
        }
    };
    if Instant::now() >= deadline {
        return Err(advice_history(s06, "probe_deadline", "Deadline"));
    }
    let page = match response.result {
        Ok(page) => page,
        Err(
            cec_api::Code::Unavailable
            | cec_api::Code::Busy
            | cec_api::Code::NotReady
            | cec_api::Code::NotFound,
        ) => return Ok(false),
        Err(error) => {
            return Err(advice_history(
                s06,
                "checkpoint",
                ("CheckpointResponse", error),
            ));
        }
    };
    if page.checkpoints.len() != 1 {
        return Err(advice_history(s06, "checkpoint", "CheckpointCount"));
    }
    let checkpoint = &page.checkpoints[0];
    let mismatch = if checkpoint.height != expected.height {
        Some("CheckpointHeight")
    } else if checkpoint.replay.engine_block_hash != expected.block {
        Some("CheckpointBlock")
    } else if <Id>::from(Sha256::digest(&checkpoint.block)) != expected.block_file_sha256 {
        Some("CheckpointBlockFile")
    } else {
        match match_commit_file(&checkpoint.commit, expected.commit_file_sha256) {
            Some(CommitFileMatch::Exact) => None,
            Some(CommitFileMatch::CanonicalFlagOnly) if s06 => {
                eprintln!("S06_FEE_ADVICE stage=checkpoint metadata=CanonicalFlagOnly");
                None
            }
            Some(CommitFileMatch::CanonicalFlagOnly) | None => Some("CheckpointCommitFile"),
        }
    };
    if let Some(error) = mismatch {
        return Err(advice_history(s06, "checkpoint", error));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commit_file_fallback_changes_only_strict_outer_true_token() {
        use sha2::{Digest, Sha256};
        // COMPONENT DATA: the expected SHA stands for a previously verified
        // native file; these rows test byte binding, not native signatures.
        let frozen = r#"{"jsonrpc":"2.0","id":1,"result":{"signed_header":{"header":{"height":"743"},"commit":{"signatures":["signed"]}},"canonical":false}}"#;
        let live = frozen.replace("\"canonical\":false", "\"canonical\":true");
        let sha = |raw: &str| <Id>::from(Sha256::digest(raw.as_bytes()));
        assert_eq!(
            match_commit_file(frozen.as_bytes(), sha(frozen)),
            Some(CommitFileMatch::Exact)
        );
        assert_eq!(
            match_commit_file(live.as_bytes(), sha(frozen)),
            Some(CommitFileMatch::CanonicalFlagOnly)
        );
        assert_eq!(match_commit_file(frozen.as_bytes(), sha(&live)), None);
        for changed in [
            live.replace("743", "744"),
            live.replace("signed\"", "tampered\""),
            live.replace("\"id\":1", "\"id\":2"),
            live.replace("\"canonical\":true", "\"canonical\": true"),
        ] {
            assert_eq!(match_commit_file(changed.as_bytes(), sha(frozen)), None);
        }
        // Even a SHA of the corresponding false form cannot authorize an
        // invalid/ambiguous RPC envelope or result through the fallback.
        for malformed in [
            live.replace("\"id\":1", "\"id\":1,\"id\":1"),
            live.replace("\"result\":", "\"unknown\":0,\"result\":"),
            live.replace(
                "\"canonical\":true",
                "\"canonical\":true,\"canonical\":true",
            ),
            live.replace("\"canonical\":true", "\"unknown\":0,\"canonical\":true"),
            live.replace(",\"canonical\":true", ""),
            live.replace("\"canonical\":true", "\"canonical\":\"true\""),
            live.replace("\"jsonrpc\":\"2.0\"", "\"jsonrpc\":\"1.0\""),
            live.replace("\"id\":1", "\"id\":null"),
            live.replace("\"header\":", "\"header\":{},\"header\":"),
            live.replace("\"header\":", "\"unknown\":0,\"header\":"),
            format!("{live}garbage"),
        ] {
            let hypothetical_false = malformed.replace("\"canonical\":true", "\"canonical\":false");
            // Missing canonical has no alternate token; use a distinct SHA
            // so this always exercises parsing after the exact-SHA fast path.
            let expected = if hypothetical_false == malformed {
                sha(frozen)
            } else {
                sha(&hypothetical_false)
            };
            assert_eq!(match_commit_file(malformed.as_bytes(), expected), None);
        }
        assert_eq!(match_commit_file(&[], sha(frozen)), None);
        assert_eq!(
            match_commit_file(
                &vec![b' '; cec_api::checkpoints::MAX_COMMIT + 1],
                sha(frozen)
            ),
            None
        );
    }
    #[test]
    fn probe_horizon_excludes_valid_protection_but_keeps_original_parent() {
        use crate::WalletError;
        use std::{
            cell::Cell,
            time::{Duration, Instant},
        };
        let start = Instant::now();
        let probe = start + Duration::from_secs(10);
        let parent = start + Duration::from_secs(60);
        let before_probe = probe - Duration::from_millis(1);
        let mut times = [before_probe, parent - Duration::from_millis(1)].into_iter();
        // A successful protected recheck finishes beyond the probe window but
        // within the same parent. No timer or provider allowance is renewed.
        assert_eq!(
            finish_checkpoint_probes(
                false,
                probe,
                Some(parent),
                || Ok(7),
                || times.next().unwrap()
            )
            .unwrap(),
            7
        );
        let mut times = [before_probe, parent].into_iter();
        assert!(matches!(
            finish_checkpoint_probes(
                false,
                probe,
                Some(parent),
                || Ok(()),
                || times.next().unwrap()
            ),
            Err(WalletError::History)
        ));
        // An expired probe refuses before protection can turn it into success.
        let rechecked = Cell::new(false);
        assert!(matches!(
            finish_checkpoint_probes(
                false,
                probe,
                Some(parent),
                || {
                    rechecked.set(true);
                    Ok(())
                },
                || probe
            ),
            Err(WalletError::History)
        ));
        assert!(!rechecked.get());
        // A failed protection check cannot be replaced by otherwise valid
        // timing, either; retain the exact pre-existing error contract.
        assert!(matches!(
            finish_checkpoint_probes::<()>(
                false,
                probe,
                Some(parent),
                || Err(WalletError::Network),
                || before_probe
            ),
            Err(WalletError::Network)
        ));
    }
    fn policy() -> ResourcePolicy {
        ResourcePolicy {
            weights: ResourceUsage::from_terms([1; 7]),
            max_public_bytes: 1000,
            max_work: 1000,
        }
    }
    fn bound() -> ResourceUsage {
        ResourceUsage {
            public_bytes: 100,
            ..Default::default()
        }
    }
    fn block(height: u64, used: u64, rates: Vec<(u128, u128)>) -> BlockSample {
        BlockSample {
            context: [1; 32],
            policy: policy().id().unwrap(),
            block: [height as u8; 32],
            height,
            time: 100 + height,
            usage: ResourceUsage {
                public_bytes: used,
                ..Default::default()
            },
            rates,
        }
    }
    fn run(sources: Vec<SourceHistory>) -> Result<FeeEstimate, EstimateError> {
        estimate(
            [1; 32],
            &policy(),
            bound(),
            vec![],
            110,
            20,
            &[[2; 32], [3; 32]],
            &sources,
        )
    }
    #[test]
    fn authenticated_copy_deduplication_and_explicit_manual_choice() {
        let history = vec![block(1, 500, vec![(2, 100), (4, 100)])];
        let one = run(vec![SourceHistory {
            source: [2; 32],
            blocks: history.clone(),
        }])
        .unwrap();
        let two = run(vec![
            SourceHistory {
                source: [2; 32],
                blocks: history.clone(),
            },
            SourceHistory {
                source: [3; 32],
                blocks: history,
            },
        ])
        .unwrap();
        assert_eq!(one.included_rate_samples, 2);
        assert_eq!(two.included_rate_samples, 2);
        assert_eq!(one.advice, two.advice);
        assert_eq!(two.corroborating_nodes, 2);
        assert_eq!(two.distinct_blocks, 1);
        let missing = run(vec![]).unwrap();
        assert!(matches!(
            missing.advice,
            Advice::Manual {
                reason: ManualReason::NoAuthenticatedHistory
            }
        ));
        assert_eq!(missing.manual_fee_min, "0");
        let empty = run(vec![SourceHistory {
            source: [2; 32],
            blocks: vec![block(1, 20, vec![])],
        }])
        .unwrap();
        assert!(matches!(
            empty.advice,
            Advice::Manual {
                reason: ManualReason::NoIncludedRates
            }
        ));
    }
    #[test]
    fn stale_foreign_unconfigured_and_conflicting_samples_refuse() {
        let mut sample = block(1, 500, vec![(2, 100)]);
        sample.context = [9; 32];
        assert_eq!(
            run(vec![SourceHistory {
                source: [2; 32],
                blocks: vec![sample.clone()]
            }]),
            Err(EstimateError::Context)
        );
        sample = block(1, 500, vec![(2, 100)]);
        sample.policy = [9; 32];
        assert_eq!(
            run(vec![SourceHistory {
                source: [2; 32],
                blocks: vec![sample.clone()]
            }]),
            Err(EstimateError::Context)
        );
        sample = block(1, 500, vec![(2, 100)]);
        sample.time = 89;
        assert_eq!(
            run(vec![SourceHistory {
                source: [2; 32],
                blocks: vec![sample]
            }]),
            Err(EstimateError::Stale)
        );
        assert_eq!(
            run(vec![SourceHistory {
                source: [8; 32],
                blocks: vec![]
            }]),
            Err(EstimateError::Bounds)
        );
        let left = block(1, 500, vec![(2, 100)]);
        let mut right = left.clone();
        right.block = [8; 32];
        assert_eq!(
            run(vec![
                SourceHistory {
                    source: [2; 32],
                    blocks: vec![left]
                },
                SourceHistory {
                    source: [3; 32],
                    blocks: vec![right]
                }
            ]),
            Err(EstimateError::Conflict)
        );
    }
    #[test]
    fn congestion_and_zero_offer_remain_advice_only() {
        let rates = vec![(0, 100), (1, 100), (2, 100), (3, 100), (4, 100)];
        let light = run(vec![SourceHistory {
            source: [2; 32],
            blocks: vec![block(1, 500, rates.clone())],
        }])
        .unwrap();
        let busy = run(vec![SourceHistory {
            source: [2; 32],
            blocks: vec![block(1, 950, rates)],
        }])
        .unwrap();
        assert!(matches!(light.advice,Advice::Recent{ref suggested_fee,..} if suggested_fee=="2"));
        assert!(matches!(busy.advice,Advice::Recent{ref suggested_fee,..} if suggested_fee=="3"));
        assert!(light.zero_offer_allowed && busy.zero_offer_allowed);
        assert_eq!(busy.maximum_work_utilization_bps, 9500);
        let free = run(vec![SourceHistory {
            source: [2; 32],
            blocks: vec![block(1, 200, vec![(0, 100)])],
        }])
        .unwrap();
        assert!(matches!(free.advice,Advice::Recent{ref suggested_fee,..} if suggested_fee=="0"));
    }
    #[test]
    fn bounded_arithmetic_does_not_multiply_u128_rates() {
        assert_eq!(fee_at_rate(u128::MAX, (u128::MAX, u128::MAX)), Ok(None));
        assert_eq!(fee_at_rate(1, (u128::MAX, u128::MAX)), Ok(Some(1)));
        assert_eq!(fee_at_rate(u128::MAX, (0, u128::MAX)), Ok(Some(0)));
        assert_eq!(utilization(u128::MAX / 2, u128::MAX), Ok(4999));
        assert_eq!(utilization(u128::MAX, u128::MAX), Ok(10_000));
        assert_eq!(fee_at_rate(1, (1, 0)), Err(EstimateError::Bounds));
    }
    #[test]
    fn shared_manual_advice_preserves_two_proof_claim_bound() {
        let policy = ResourcePolicy {
            weights: ResourceUsage::from_terms([1, 1, 41, 1, 1, 1, 1]),
            max_public_bytes: 1000,
            max_work: 1000,
        };
        let one = ResourceUsage {
            public_bytes: 100,
            monetary_proofs: 1,
            ..Default::default()
        };
        let two = ResourceUsage {
            monetary_proofs: 2,
            ..one
        };
        let single = manual_current_for_usage([1; 32], &policy, one, vec![], 110, 20).unwrap();
        let funded = manual_current_for_usage([1; 32], &policy, two, vec![], 110, 20).unwrap();
        assert_eq!(single.candidate_work_upper_bound, "141");
        assert_eq!(funded.candidate_work_upper_bound, "182");
        assert_eq!(funded.resource_upper_bound[2], 2);
        assert_eq!(single.policy_id_hex, funded.policy_id_hex);
        assert!(matches!(
            funded.advice,
            Advice::Manual {
                reason: ManualReason::NoAuthenticatedHistory
            }
        ));
        assert_eq!(funded.distinct_blocks, 0);
        assert_eq!(funded.configured_nodes, 0);
        assert_eq!(funded.fresh_until, 110);
        assert!(funded.zero_offer_allowed);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn configured_checkpoint_probe_requires_exact_authenticated_files() {
        use cec_api::checkpoints::{Checkpoint, Operation, Page, Replay};
        use sha2::{Digest, Sha256};
        use std::{
            io::{Read, Write},
            net::TcpListener,
            time::{Duration, Instant},
        };
        // Component data: equality with an already authenticated local row is
        // the claim here, not signature authentication of these fixture bytes.
        let original_block = b"already-verified-component-block".to_vec();
        let original_commit = br#"{"jsonrpc":"2.0","id":1,"result":{"signed_header":{"header":{"height":"1"},"commit":{"signatures":["signed"]}},"canonical":false}}"#.to_vec();
        let expected = cec_abci::incremental::FeeObservation {
            context: [1; 32],
            policy: policy().id().unwrap(),
            block: [4; 32],
            block_file_sha256: Sha256::digest(&original_block).into(),
            commit_file_sha256: Sha256::digest(&original_commit).into(),
            height: 1,
            time: cec_core::block_context::ConsensusTime {
                seconds: 101,
                nanos: 0,
            },
            usage: bound(),
            work: 100,
            byte_capacity: 1000,
            work_capacity: 1000,
            rates: vec![],
        };
        for (altered_block, canonical_flag, altered_signature, s06) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, true),
            (false, true, true, true),
            (false, true, false, false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let block = if altered_block {
                b"altered-component-block".to_vec()
            } else {
                original_block.clone()
            };
            let mut commit = String::from_utf8(original_commit.clone()).unwrap();
            if canonical_flag {
                commit = commit.replace("\"canonical\":false", "\"canonical\":true");
            }
            if altered_signature {
                commit = commit.replace("signed\"", "tampered\"");
            }
            let checkpoint = Checkpoint {
                height: 1,
                block: block.into(),
                commit: commit.into_bytes().into(),
                replay: Replay {
                    state_hash: [1; 32],
                    root: [2; 32],
                    tree_size: 0,
                    engine_block_hash: [4; 32],
                },
            };
            let body = cec_api::checkpoints::encode(
                Operation::Get { height: 1 },
                Ok(Page::get(checkpoint)),
            )
            .unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                loop {
                    let mut chunk = [0; 1024];
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&chunk[..n]);
                    assert!(request.len() < 4096);
                    if let Some(position) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = std::str::from_utf8(&request[..position]).unwrap();
                        let length = header
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|n| n.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        if request.len() >= position + 4 + length {
                            break;
                        }
                    }
                }
                assert!(
                    std::str::from_utf8(&request)
                        .unwrap()
                        .contains("get_checkpoint")
                );
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",cec_api::checkpoints::MEDIA_TYPE,body.len()).unwrap();
                stream.write_all(&body).unwrap();
            });
            let result = corroborate_checkpoint(
                address,
                &expected,
                Instant::now() + Duration::from_secs(3),
                s06,
            );
            server.join().unwrap();
            if altered_block || altered_signature || (canonical_flag && !s06) {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), true);
            }
        }
        assert!(
            corroborate_checkpoint(
                "127.0.0.1:1".parse().unwrap(),
                &expected,
                Instant::now(),
                false
            )
            .is_err()
        );
    }
}
