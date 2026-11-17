use super::*;
use monetary_state::{EconomicDebit, EconomicDebitKind};
use scheduler::{
    BlockRecord, ExitResult, ObservedEvidence, PoolAccrual, Request, RequestMode, Scheduled,
};
const FRONTIER_MAGIC: &[u8; 8] = b"CECSTK\x1f\x00";
const RETAINED_MAGIC: &[u8; 8] = b"CECSTK\x1e\x00";
const LIFETIME_MAGIC: &[u8; 8] = b"CECSTK\x1d\x00";
const ADMISSION_MAGIC: &[u8; 8] = b"CECSTK\x1c\x00";
const CONTINUITY_MAGIC: &[u8; 8] = b"CECSTK\x1b\x00";
const LIVE_REGISTRY_MAGIC: &[u8; 8] = b"CECSTK\x1a\x00";
const MAGIC: &[u8; 8] = b"CECSTK\x12\x00";
const NATIVE_LIFECYCLE_MAGIC: &[u8; 8] = b"CECSTK\x18\x00";
const ROTATION_REMOVAL_MAGIC: &[u8; 8] = b"CECSTK\x16\x00";
const EMERGENCY_REMOVAL_MAGIC: &[u8; 8] = b"CECSTK\x15\x00";
const ROTATION_MAGIC: &[u8; 8] = b"CECSTK\x14\x00";
const S08_MAGIC: &[u8; 8] = b"CECSTK\x13\x00";
const S07_MAGIC: &[u8; 8] = b"CECSTK\x11\x00";
// Main reserves 0x16 for rotation/removal; the operational extension has a
// distinct tag and a newer body layout than the frozen S08 topic format (0x10).
const EXTENSION_MAGIC: &[u8; 8] = b"CECSTK\x17\x00";
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
const _: () = assert!(MAX_STATE_BYTES == cec_core::pndr_dpos_b10_p6_binding::MAX_STATE_BYTES);

/// A private receipt, not another representation of ledger state. A clone can
/// reuse it only while its exact canonical bytes and omitted context still
/// match. External decoding always performs its independent full-history audit.
#[derive(Clone, Default)]
pub(super) struct CheckedRewardHistory(Option<RewardHistorySeal>);

#[derive(Clone)]
struct RewardHistorySeal {
    bytes_hash: Id,
    binding: Id,
    extension: Option<Id>,
    phase: Option<BlockEffects>,
}

// Whether a State has an audit receipt cannot affect state/record equivalence.
impl PartialEq for CheckedRewardHistory {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}
impl Eq for CheckedRewardHistory {}

/// Conservative complete-lifetime envelope for the supported one-history domain.
/// Let C be appended claims, D accepted deposits and R all exit/move requests. Each
/// request consumes a distinct earlier claim and appends its typed lock, so
/// 2R + D <= C; durable replay also checks source/history occupancy.
/// With both authenticated lineage references, metadata is at most 249 bytes.
/// A target request is at most 1108 bytes, fixed/Reserve at most 863, and a move
/// at most 730 (its source metadata is the pending claim, not a second copy).
/// Credits are at most 319 bytes. Thus records cost at most
/// 1108R + 319(C-R) <= 714C; 720 is a conservative rounded shared-slot bound.
/// Reserve captures cost 277 bytes and share C + captures <= MAX_CLAIMS. No
/// additional independent entry/move budget or larger state/count cap exists.
/// An entry record is below the shared 720-byte slot bound. Dated native payout
/// rows share claim occupancy and use ten bytes (u16 height offset/u64 atoms).
pub(super) fn capacity_bytes(
    pool_count: usize,
    entitlements: usize,
    members: usize,
    epoch_blocks: u64,
) -> Result<usize> {
    capacity_bytes_with_max(pool_count, entitlements, members, epoch_blocks, MAX_BLOCKS)
}
pub(super) fn capacity_bytes_with_max(
    pool_count: usize,
    entitlements: usize,
    members: usize,
    epoch_blocks: u64,
    max_blocks: usize,
) -> Result<usize> {
    if pool_count == 0
        || pool_count > MAX_CLAIMS
        || entitlements > MAX_CLAIMS
        || members == 0
        || members > 32
        || members > pool_count
        || epoch_blocks == 0
    {
        return Err(Reject::Bounds);
    }
    let terms = [
        1024usize, // All scalar fields, framing and count prefixes.
        pool_count.checked_mul(308).ok_or(Reject::Bounds)?,
        MAX_CLAIMS
            .checked_mul(3 * 32 + 720 + 130 + 32 + 10)
            .ok_or(Reject::Bounds)?,
        max_blocks
            .checked_mul(136 + 92 * members)
            .ok_or(Reject::Bounds)?,
        4 + 72 * members,                   // Current authority.
        2 * (8 + 8 + 4 + 72 * members + 4), // Pending snapshot framing/authority.
        history_slots_with_max(epoch_blocks, max_blocks) * (8 + 4 + 72 * members),
    ];
    let total = terms
        .into_iter()
        .try_fold(0usize, |sum, n| sum.checked_add(n).ok_or(Reject::Bounds))?;
    if total > MAX_STATE_BYTES {
        return Err(Reject::Bounds);
    }
    Ok(total)
}
// Initial authority plus all lifetime epoch targets, with one conservative slot.
fn history_slots_with_max(epoch_blocks: u64, max_blocks: usize) -> usize {
    (max_blocks as u64 / epoch_blocks + 2) as usize
}
pub(super) fn config_bytes(c: Config) -> Vec<u8> {
    let mut b = Vec::new();
    for n in [
        c.initial_height,
        c.protocol_minimum,
        c.trust_seconds,
        c.evidence_seconds,
        c.unbonding_seconds,
    ] {
        b.extend(n.to_le_bytes());
    }
    b.extend(c.local_profile);
    b
}
fn encode_admission_permissions(
    b: &mut Vec<u8>,
    rows: &BTreeMap<Id, u64>,
    limit: usize,
) -> Result<()> {
    if rows.len() > limit {
        return Err(Reject::Bounds);
    }
    count(b, rows.len())?;
    for (candidate, height) in rows {
        b.extend(candidate);
        u64b(b, *height);
    }
    Ok(())
}
fn read_admission_permissions(r: &mut Reader<'_>, limit: usize) -> Result<BTreeMap<Id, u64>> {
    let n = r.count(limit)?;
    let mut rows = BTreeMap::new();
    let mut previous = None;
    for _ in 0..n {
        let candidate = r.id()?;
        let height = r.u64()?;
        if previous.is_some_and(|id| id >= candidate) {
            return Err(Reject::Encoding);
        }
        previous = Some(candidate);
        rows.insert(candidate, height);
    }
    Ok(rows)
}
fn u64b(b: &mut Vec<u8>, v: u64) {
    b.extend(v.to_le_bytes());
}
fn count(b: &mut Vec<u8>, n: usize) -> Result<()> {
    b.extend(u32::try_from(n).map_err(|_| Reject::Bounds)?.to_le_bytes());
    Ok(())
}
fn bytes(b: &mut Vec<u8>, v: &[u8]) -> Result<()> {
    count(b, v.len())?;
    b.extend(v);
    Ok(())
}
// B02 owns a distinct current-format body. Full immutable roots and current
// accepted facts are encoded; receipts independently reconstruct their meaning.
fn live_candidate(b: &mut Vec<u8>, row: &LiveCandidate, continuity: bool) -> Result<()> {
    let origin = &row.origin;
    for id in [origin.pool, origin.operator, origin.consensus] {
        b.extend(id);
    }
    b.extend(origin.financial_owner.bytes());
    for value in [
        origin.initial_commission,
        origin.commission,
        origin.maximum_commission,
        origin.sequence,
    ] {
        b.extend(value.to_le_bytes());
    }
    u64b(b, origin.self_bond_minimum);
    bytes(b, origin.metadata.as_bytes())?;
    b.extend([u8::from(origin.paused), u8::from(origin.retired)]);
    bytes(b, row.metadata.as_bytes())?;
    b.push(u8::from(row.paused));
    for value in [row.minimum, row.sequence, row.registered_height] {
        u64b(b, value);
    }
    b.extend(row.accepted_commission.to_le_bytes());
    b.extend(row.accepted_maximum_commission.to_le_bytes());
    u64b(b, row.commission_effective_height);
    if continuity {
        b.extend(row.consensus);
        u64b(b, row.consensus_effective_height);
        b.push(u8::from(row.financial_key.is_some()));
        if let Some(key) = row.financial_key {
            b.extend(key);
        }
        b.push(u8::from(row.retired));
    }
    Ok(())
}
fn power(b: &mut Vec<u8>, p: Power) {
    b.extend(p.pool);
    b.extend(p.consensus);
    u64b(b, p.power);
}
fn powers(b: &mut Vec<u8>, values: &[Power]) -> Result<()> {
    registry::validate(values)?;
    count(b, values.len())?;
    for p in values {
        power(b, *p);
    }
    Ok(())
}
fn result(b: &mut Vec<u8>, r: &ExitResult) -> Result<()> {
    match r.dimension {
        ExitDimension::Shares => b.push(0),
        ExitDimension::Reserve { result } => {
            b.push(1);
            b.extend(result);
        }
    }
    b.extend(r.request);
    b.extend(r.statement);
    u64b(b, r.effective_height);
    u64b(b, r.effective_seconds);
    b.extend(r.effective_nanos.to_le_bytes());
    b.extend(r.block);
    b.extend(r.quote_backing.encode());
    b.extend(r.quote_supply.encode());
    b.extend(r.requested_units.encode());
    bytes(b, &r.metadata.encode()?)?;
    u64b(b, r.liability_deadline);
    Ok(())
}
fn move_quote(b: &mut Vec<u8>, q: &MoveQuote) {
    for u in q.units() {
        b.extend(u.encode());
    }
}
fn optional_move_quote(b: &mut Vec<u8>, q: Option<&MoveQuote>) {
    b.push(u8::from(q.is_some()));
    if let Some(q) = q {
        move_quote(b, q);
    }
}
fn move_result(b: &mut Vec<u8>, r: &MoveResult) {
    // Source occurs once as Request.pending; no speculative quote or E clock row.
    b.extend(r.key);
    b.extend(r.request);
    b.extend(r.statement);
    b.extend(r.destination);
    u64b(b, r.settled_height);
    u64b(b, r.effective_height);
    b.extend(r.vector);
    optional_move_quote(b, r.quote.as_ref());
    b.push(r.refusal.map_or(0, |reason| reason as u8));
}
fn encode_economic_debit(bytes: &mut Vec<u8>, debit: &EconomicDebit) {
    bytes.extend(debit.height.to_le_bytes());
    bytes.extend(debit.operation_index.to_le_bytes());
    bytes.extend(debit.statement);
    bytes.extend(debit.nullifier);
    bytes.push(u8::from(debit.second_nullifier.is_some()));
    if let Some(nullifier) = debit.second_nullifier {
        bytes.extend(nullifier);
    }
    bytes.extend(debit.pool);
    bytes.push(match debit.role {
        Role::SelfBond => 1,
        Role::Delegation => 2,
    });
    match debit.kind {
        EconomicDebitKind::ReserveBranches { count } => {
            bytes.push(4);
            bytes.extend(count.to_le_bytes());
        }
        EconomicDebitKind::Redeem { domain } => {
            bytes.push(1);
            bytes.extend(domain);
        }
        EconomicDebitKind::RefundEntry { source } => {
            bytes.push(2);
            bytes.extend(source);
        }
        EconomicDebitKind::Merge => bytes.push(3),
    }
    bytes.extend(debit.input_units.encode());
    bytes.extend(debit.payout_atoms.to_le_bytes());
    bytes.extend(debit.carry.encode());
}

impl State {
    pub(super) fn live_registry_capacity_bytes(&self) -> Result<usize> {
        let mut encoded = Vec::new();
        count(&mut encoded, self.live.len())?;
        for (id, row) in &self.live {
            encoded.extend(id);
            live_candidate(&mut encoded, row, self.config.authority_continuity())?;
        }
        if self.config.retained_frontier() {
            bytes(
                &mut encoded,
                &self
                    .retained_controls
                    .as_ref()
                    .ok_or(Reject::State)?
                    .encode(),
            )?;
        } else {
            count(&mut encoded, self.controls.len())?;
            for (id, receipt) in &self.controls {
                encoded.extend(id);
                bytes(&mut encoded, &receipt.candidate)?;
                u64b(&mut encoded, receipt.accepted_height);
                encoded.extend(receipt.accepted_operation.to_le_bytes());
            }
        }

        encoded
            .len()
            .checked_add(MAX_CLAIMS * 4)
            .ok_or(Reject::Bounds)
    }
    /// Canonical complete-lifetime encoded bound for the authenticated domain.
    /// A durable writer can reserve native progress independently of local
    /// financial handover availability without duplicating this codec's sizes.
    pub fn maximum_encoded_bytes(&self) -> Result<usize> {
        if self.config.retained_history() {
            // Existing compact-checkpoint envelope, independent of historical
            // height. Actual descriptors, resident rows and selected original
            // descendants receive their own checked working allocation.
            self.retained_monetary_quote(self.monetary.as_ref().ok_or(Reject::State)?)?;
            return Ok(MAX_STATE_BYTES);
        }
        let base = capacity_bytes_with_max(
            if self.config.live_registry() {
                self.pools.len().max(32)
            } else {
                self.pools.len()
            },
            self.genesis.partition().entitlements().len(),
            if self.config.live_registry() {
                32
            } else if self.config.reserve_withdrawal() {
                cec_core::pndr_s28_capacity::DposP3Local::MEMBERS
            } else {
                self.pools.len().min(32)
            },
            self.config.epoch_blocks(),
            self.lifetime_native_height() as usize,
        )?;
        let extra = if self.config.pr01_h() {
            monetary_capacity::s07_evidence_capacity_bytes(self.pools.len())?
                .checked_add(
                    self.monetary_reserved_bytes(self.monetary.as_ref().ok_or(Reject::State)?)?,
                )
                .and_then(|n| n.checked_add(4 + MAX_CLAIMS * 167))
                .ok_or(Reject::Bounds)?
        } else {
            0
        };
        let operational = self
            .operational_extension
            .as_ref()
            .map_or(0, |e| e.canonical_bytes().len() + 36);
        base.checked_add(if self.config.rotation_removal() {
            extra
                .checked_add(1536 + (8 + 4 + 72 * self.pools.len()) + MAX_CLAIMS * 4)
                .ok_or(Reject::Bounds)?
        } else if self.config.emergency_removal() {
            // Full receipt, one additional off-epoch authority row, and bounded
            // entry/move order fields, under the unchanged 16 MiB ceiling.
            extra
                .checked_add(512 + (8 + 4 + 72 * self.pools.len()) + MAX_CLAIMS * 4)
                .ok_or(Reject::Bounds)?
        } else if self.config.rotation_history() {
            extra.checked_add(1024).ok_or(Reject::Bounds)?
        } else if self.config.retirement() {
            extra
                .checked_add(512 + MAX_CLAIMS * 4)
                .ok_or(Reject::Bounds)?
        } else {
            extra
        })
        .and_then(|n| n.checked_add(operational))
        .and_then(|n| {
            n.checked_add(if self.config.bounded_lifetime() {
                1 + crate::lifetime::BODY_BYTES + 32
            } else {
                0
            })
        })
        .and_then(|n| {
            n.checked_add(if self.config.admission_deadlines() {
                4 + self.config.admission_marker_limit() * (32 + 8)
            } else {
                0
            })
        })
        .and_then(|n| {
            n.checked_add(if self.config.live_registry() {
                self.live_registry_capacity_bytes().ok()?
            } else {
                0
            })
        })
        .filter(|n| *n <= MAX_STATE_BYTES)
        .ok_or(Reject::Bounds)
    }
    pub fn decode_operational_data(nam_raw: &[u8], encoded: &[u8]) -> Result<Option<Self>> {
        if encoded.starts_with(b"CECSTK\x10\x00") {
            return Err(Reject::Encoding);
        }
        if !encoded.starts_with(EXTENSION_MAGIC) {
            return Ok(None);
        }
        let mut reader = Reader { b: encoded, pos: 8 };
        let expected_identity = reader.id()?;
        let permit_raw = reader.blob(cec_core::pndr_swaps_s08_extension::MAX_PERMIT_BYTES)?;
        let permit =
            cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(permit_raw)
                .map_err(|_| Reject::Authorization)?;
        if permit.identity() != expected_identity {
            return Err(Reject::Authorization);
        }
        let trust = Trust {
            artifact: cec_nam::genesis::artifact_identity(nam_raw),
            proof: permit.original_context().nam.proof,
            policy: permit.original_context().nam.policy,
        };
        let genesis = Genesis::authenticate(nam_raw, &trust).map_err(|_| Reject::Context)?;
        let config = Config {
            initial_height: 1,
            protocol_minimum: 1_000_000,
            trust_seconds: 86400,
            evidence_seconds: 103680,
            unbonding_seconds: 120960,
            local_profile: cec_core::pndr_s28_capacity::SwapsS08Local::identity(),
        };
        Ok(Some(Self::decode(&genesis, &trust, config, encoded)?))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.config.retained_history() {
            return self.encode_with_hash().map(|(bytes, _)| bytes);
        }
        self.validate()?;
        self.validate_durable()?;
        self.encode_fields()
    }
    /// Only the byte writer is shared; callers own the appropriate audit.
    fn encode_fields(&self) -> Result<Vec<u8>> {
        let active = self
            .operational_extension
            .as_ref()
            .map(|e| e.for_state_height(self.height))
            .filter(|e| self.height > e.anchor().height);
        let mut b = if self.config.retained_frontier() {
            FRONTIER_MAGIC
        } else if self.config.retained_history() {
            RETAINED_MAGIC
        } else if self.config.bounded_lifetime() {
            LIFETIME_MAGIC
        } else if self.config.admission_deadlines() {
            ADMISSION_MAGIC
        } else if self.config.authority_continuity() {
            CONTINUITY_MAGIC
        } else if self.config.live_registry() {
            LIVE_REGISTRY_MAGIC
        } else if active.is_some() {
            EXTENSION_MAGIC
        } else if self.config.native_lifecycle() {
            NATIVE_LIFECYCLE_MAGIC
        } else if self.config.rotation_removal() {
            ROTATION_REMOVAL_MAGIC
        } else if self.config.emergency_removal() {
            EMERGENCY_REMOVAL_MAGIC
        } else if self.config.rotation_history() {
            ROTATION_MAGIC
        } else if self.config.retirement() {
            S08_MAGIC
        } else if self.config.pr01_h() {
            S07_MAGIC
        } else {
            MAGIC
        }
        .to_vec();
        if let Some(extension) = active {
            b.extend(extension.identity());
            bytes(&mut b, extension.canonical_bytes())?;
        }
        b.extend(self.genesis.artifact_identity());
        b.extend(self.genesis.partition().state_digest());
        b.extend(config_bytes(self.config));
        if self.config.retained_history() {
            bytes(
                &mut b,
                &self
                    .retained_blocks
                    .as_ref()
                    .ok_or(Reject::State)?
                    .encoded_root(),
            )?;
            bytes(
                &mut b,
                &self
                    .retained_authority
                    .as_ref()
                    .ok_or(Reject::State)?
                    .encoded_root(),
            )?;
            u64b(&mut b, self.retained_selected_end);
            u64b(&mut b, self.retained_selected_generation);
            b.extend(self.retained_funded_subsidy.to_le_bytes());
            b.extend(self.retained_funded_fees.to_le_bytes());
            b.push(u8::from(self.retained_selected_segment.is_some()));
            if let Some(selected) = &self.retained_selected_segment {
                b.extend(selected.transition.body().map_err(|_| Reject::Encoding)?);
                b.extend(selected.selecting_block);
            }
        }
        if self.config.bounded_lifetime() {
            match &self.lifetime_selection {
                None => b.push(0),
                Some(selected) => {
                    b.push(1);
                    b.extend(selected.transition.body().map_err(|_| Reject::Encoding)?);
                    b.extend(selected.selecting_block);
                }
            }
        }
        if self.config.admission_deadlines() {
            encode_admission_permissions(
                &mut b,
                &self.admission_permissions,
                self.config.admission_marker_limit(),
            )?;
        }
        if self.config.live_registry() {
            count(&mut b, self.live.len())?;
            for (id, row) in &self.live {
                b.extend(id);
                live_candidate(&mut b, row, self.config.authority_continuity())?;
            }
            if self.config.retained_frontier() {
                bytes(
                    &mut b,
                    &self
                        .retained_controls
                        .as_ref()
                        .ok_or(Reject::State)?
                        .encode(),
                )?;
            } else {
                count(&mut b, self.controls.len())?;
                for (id, receipt) in &self.controls {
                    b.extend(id);
                    bytes(&mut b, &receipt.candidate)?;
                    u64b(&mut b, receipt.accepted_height);
                    b.extend(receipt.accepted_operation.to_le_bytes());
                }
            }
        }
        count(&mut b, self.pools.len())?;
        for (pool_id, p) in &self.pools {
            b.extend(pool_id);
            b.extend(p.cohort);
            b.extend(p.consensus);
            u64b(&mut b, p.minimum);
            for u in [p.initial_assets, p.pool.backing, p.pool.supply, p.held] {
                b.extend(u.encode());
            }
            b.extend(p.operator.encode());
            b.extend(p.delegation.encode());
            b.extend(p.paid_native.to_le_bytes());
            count(&mut b, p.paid_by_height.len())?;
            for (height, paid) in &p.paid_by_height {
                let offset = height
                    .checked_sub(self.config.initial_height)
                    .ok_or(Reject::State)?;
                if self.config.retained_history() {
                    u64b(&mut b, offset);
                } else {
                    b.extend(
                        u16::try_from(offset)
                            .map_err(|_| Reject::Bounds)?
                            .to_le_bytes(),
                    );
                }
                if paid % u128::from(cec_nam::dpos::Q) != 0 {
                    return Err(Reject::State);
                }
                u64b(
                    &mut b,
                    u64::try_from(paid / u128::from(cec_nam::dpos::Q))
                        .map_err(|_| Reject::Bounds)?,
                );
            }
            b.extend(p.funded_rewards.to_le_bytes());
            b.extend(p.funded_deposits.to_le_bytes());
            b.extend(p.unbonded.encode());
            for count in p.completion_carries {
                b.extend(
                    u16::try_from(count)
                        .map_err(|_| Reject::Bounds)?
                        .to_le_bytes(),
                );
            }
            for u in [
                p.commission.minted,
                p.commission.claimed_units,
                p.commission.claimed_reserve,
            ] {
                b.extend(u.encode());
            }
            b.extend(p.commission.reserve.encode());
            b.extend(p.commission.rate_carry.to_le_bytes());
            u64b(&mut b, p.commission.reserve_predecessor);
            count(&mut b, p.commission.reserve_results.len())?;
            for (source, r) in &p.commission.reserve_results {
                b.extend(source);
                b.extend(r.identity);
                b.extend(r.statement);
                b.extend(r.pool);
                u64b(&mut b, r.predecessor);
                u64b(&mut b, r.applied_height);
                u64b(&mut b, r.applied_seconds);
                b.extend(r.applied_nanos.to_le_bytes());
                b.extend(r.block);
                b.extend(r.origin);
                u64b(&mut b, r.origin_height);
                b.extend(r.amount.encode());
                b.push(u8::from(r.realized_height.is_some()));
                if let Some(h) = r.realized_height {
                    u64b(&mut b, h);
                }
            }
            count(&mut b, p.commission.credits.len())?;
            for (id, c) in &p.commission.credits {
                b.extend(id);
                b.push(match c.kind {
                    CommissionKind::Shares => 1,
                    CommissionKind::Reserve => 2,
                });
                u64b(&mut b, c.from_height);
                u64b(&mut b, c.through_height);
                u64b(&mut b, c.applied_height);
                b.push(u8::from(c.after_reward));
                u64b(&mut b, c.reserve_predecessor);
                bytes(&mut b, &c.metadata.encode()?)?;
            }
        }
        count(&mut b, self.commitments.len())?;
        for c in &self.commitments {
            b.extend(c.bytes());
        }
        for set in [&self.spent, &self.consumed] {
            count(&mut b, set.len())?;
            for id in set {
                b.extend(id);
            }
        }
        if self.config.retained_frontier() {
            bytes(
                &mut b,
                &self.retained_claims.as_ref().ok_or(Reject::State)?.encode(),
            )?;
        }
        if self.config.retained_frontier() {
            bytes(
                &mut b,
                &self
                    .retained_operations
                    .as_ref()
                    .ok_or(Reject::State)?
                    .encode(),
            )?;
        }
        if self.config.retained_frontier() {
            bytes(
                &mut b,
                &self
                    .retained_evidence
                    .as_ref()
                    .ok_or(Reject::State)?
                    .encode(),
            )?;
        }
        b.extend(self.reserved_slots.to_le_bytes());
        b.extend(self.completion_steps.to_le_bytes());
        b.extend(self.completion_active.to_le_bytes());
        b.extend(self.completion_unrequested.to_le_bytes());
        count(&mut b, self.requests.len())?;
        for (id, r) in &self.requests {
            b.extend(encode_request_record(*id, r, self.config)?);
        }
        count(&mut b, self.entries.len())?;
        for (source, r) in &self.entries {
            b.extend(encode_entry_record(*source, r, self.config)?);
        }
        u64b(&mut b, self.height);
        u64b(&mut b, self.seconds);
        b.extend(self.nanos.to_le_bytes());
        count(&mut b, self.blocks.len())?;
        for (h, r) in &self.blocks {
            u64b(&mut b, *h);
            u64b(&mut b, r.seconds);
            b.extend(r.nanos.to_le_bytes());
            b.extend(r.block);
            b.extend(r.evidence_hash);
            u64b(&mut b, r.reward_atoms);
            u64b(&mut b, r.fee_atoms);
            b.extend(r.authority);
            count(&mut b, r.allocations.len())?;
            for (id, a) in &r.allocations {
                b.extend(id);
                u64b(&mut b, a.allocation_atoms);
                for u in [
                    a.quote_backing,
                    a.quote_supply,
                    a.reserve_before,
                    a.commission,
                    a.minted,
                    a.cost,
                ] {
                    b.extend(u.encode());
                }
                b.extend(a.rate_carry.to_le_bytes());
            }
        }
        powers(&mut b, &self.current)?;
        count(&mut b, self.schedules.len())?;
        for (h, s) in &self.schedules {
            u64b(&mut b, *h);
            u64b(&mut b, s.emitted_height);
            powers(&mut b, &s.powers)?;
            count(&mut b, s.requests.len())?;
            for id in &s.requests {
                b.extend(id);
            }
        }
        count(&mut b, self.history.len())?;
        for (h, p) in &self.history {
            u64b(&mut b, *h);
            powers(&mut b, p)?;
        }
        count(&mut b, self.evidence.len())?;
        for e in &self.evidence {
            b.extend(e.identity);
            b.push(u8::from(e.validator.is_some()));
            if let Some(v) = e.validator {
                b.extend(v);
            }
            for n in [
                e.offense_height,
                e.offense_seconds,
                e.finalized_height,
                e.finalized_seconds,
            ] {
                u64b(&mut b, n);
            }
            b.extend(e.offense_nanos.to_le_bytes());
            b.extend(e.finalized_nanos.to_le_bytes());
            b.extend(e.kind.to_le_bytes());
            let assessed = self.evidence_assessment(e)?;
            u64b(&mut b, assessed.deadline_seconds);
            b.extend(assessed.deadline_nanos.to_le_bytes());
            b.push(u8::from(assessed.timely));
        }
        if self.config.pr01_h() {
            b.push(u8::from(self.halted_no_eligible));
            count(&mut b, self.evidence_verdicts.len())?;
            for row in &self.evidence_verdicts {
                u64b(&mut b, row.finalized_height);
                encode_verdict(&mut b, &row.verdict)?;
            }
            count(&mut b, self.serious_events.len())?;
            for event in self.serious_events.values() {
                encode_serious_event(&mut b, event);
            }
            let remaining = MAX_STATE_BYTES
                .checked_sub(b.len())
                .and_then(|n| n.checked_sub(4))
                .ok_or(Reject::Bounds)?;
            let monetary = self.monetary.as_ref().ok_or(Reject::State)?;
            bytes(&mut b, &monetary.encode(remaining)?)?;
            count(&mut b, self.monetary_debits.len())?;
            for debit in &self.monetary_debits {
                encode_economic_debit(&mut b, debit);
            }
        }
        if self.config.retirement() {
            b.push(u8::from(self.retirement.is_some()));
            if let Some(r) = &self.retirement {
                b.extend(r.request.encode().map_err(|_| Reject::Encoding)?);
                u64b(&mut b, r.accepted_height);
                b.extend(r.accepted_operation.to_le_bytes());
                for h in [r.emitted_height, r.effective_height] {
                    b.push(u8::from(h.is_some()));
                    if let Some(h) = h {
                        u64b(&mut b, h);
                    }
                }
            }
        }
        if self.config.rotation_history() {
            b.push(u8::from(self.rotation.is_some()));
            if let Some(r) = &self.rotation {
                b.extend(r.request.encode().map_err(|_| Reject::Encoding)?);
                u64b(&mut b, r.accepted_height);
                b.extend(r.accepted_operation.to_le_bytes());
                for h in [r.emitted_height, r.effective_height] {
                    b.push(u8::from(h.is_some()));
                    if let Some(h) = h {
                        u64b(&mut b, h);
                    }
                }
            }
        }
        if self.config.emergency_removal() {
            b.push(u8::from(self.emergency_removal.is_some()));
            if let Some(r) = &self.emergency_removal {
                b.extend(r.request.encode().map_err(|_| Reject::Encoding)?);
                u64b(&mut b, r.accepted_height);
                b.extend(r.accepted_operation.to_le_bytes());
                for h in [r.emitted_height, r.effective_height] {
                    b.push(u8::from(h.is_some()));
                    if let Some(h) = h {
                        u64b(&mut b, h);
                    }
                }
            }
        }
        if self.config.rotation_removal() {
            b.push(u8::from(self.removal_after_rotation.is_some()));
            if let Some(r) = &self.removal_after_rotation {
                b.extend(r.request.encode().map_err(|_| Reject::Encoding)?);
                u64b(&mut b, r.accepted_height);
                b.extend(r.accepted_operation.to_le_bytes());
                for h in [r.emitted_height, r.effective_height] {
                    b.push(u8::from(h.is_some()));
                    if let Some(h) = h {
                        u64b(&mut b, h);
                    }
                }
            }
        }
        if b.len() > MAX_STATE_BYTES {
            return Err(Reject::Bounds);
        }
        Ok(b)
    }
    pub fn state_hash(&self) -> Result<Id> {
        let bytes = self.encode()?;
        Ok(digest(b"CEC/DPoS/durable-state/v1", &[&bytes]))
    }
    pub(crate) fn encode_with_hash(&self) -> Result<(Vec<u8>, Id)> {
        // The wire format omits the active phase and provisional effects. Keep
        // the original persistence refusal without traversing retained history.
        if self.in_progress.is_some()
            || !self.transient_reserve_captures.is_empty()
            || !self.transient_move_flows.is_empty()
            || !self.transient_entry_units.is_empty()
        {
            return Err(Reject::State);
        }
        self.validate()?;
        let bytes = self.encode_fields()?;
        let hash = digest(b"CEC/DPoS/durable-state/v1", &[&bytes]);
        if !self.checked_reward_history_matches(hash) {
            self.validate_durable()?;
        }
        Ok((bytes, hash))
    }

    fn reward_history_only(&self) -> bool {
        if self.config.retained_history() {
            return self.transient_reserve_captures.is_empty()
                && self.transient_move_flows.is_empty()
                && self.transient_entry_units.is_empty()
                && self.retained_blocks.is_some()
                && self
                    .monetary
                    .as_ref()
                    .is_some_and(|book| book.retained_enabled());
        }
        self.config.local_profile == cec_core::pndr_s28_capacity::SwapsS08Local::identity()
            && self.admission_permissions.is_empty()
            && self.commitments.is_empty()
            && self.spent.is_empty()
            && self.consumed.is_empty()
            && self.requests.is_empty()
            && self.entries.is_empty()
            && self.evidence.is_empty()
            && self.evidence_verdicts.is_empty()
            && self.serious_events.is_empty()
            && !self.halted_no_eligible
            && self.monetary.is_none()
            && self.monetary_debits.is_empty()
            && self.transient_reserve_captures.is_empty()
            && self.transient_move_flows.is_empty()
            && self.transient_entry_units.is_empty()
            && self.completion_steps == 0
            && self.completion_active == 0
            && self.completion_unrequested == 0
            && self.pools.values().all(|p| {
                p.commission.credits.is_empty()
                    && p.commission.reserve_results.is_empty()
                    && p.commission.claimed_units == Units::ZERO
                    && p.commission.claimed_reserve == Units::ZERO
                    && p.commission.reserve_predecessor == 0
                    && p.paid_native == 0
                    && p.paid_by_height.is_empty()
                    && p.funded_deposits == 0
                    && p.held == Units::ZERO
                    && p.unbonded == Units::ZERO
                    && p.completion_carries == [0; 2]
            })
    }

    pub(super) fn checked_reward_history_matches(&self, hash: Id) -> bool {
        self.reward_history_only()
            && self.checked_reward_history.0.as_ref().is_some_and(|seal| {
                seal.bytes_hash == hash
                    && seal.binding == self.binding
                    // An armed permit is omitted from bytes at its anchor.
                    && seal.extension == self.operational_extension.as_ref().map(|e| e.identity())
                    // The codec omits all pending effects, including exits.
                    && seal.phase == self.in_progress
            })
    }

    fn retain_checked_reward_history(&mut self, hash: Id) {
        self.checked_reward_history =
            CheckedRewardHistory(self.reward_history_only().then(|| RewardHistorySeal {
                bytes_hash: hash,
                binding: self.binding,
                extension: self.operational_extension.as_ref().map(|e| e.identity()),
                phase: self.in_progress.clone(),
            }));
    }

    pub(super) fn check_initial_reward_history(&mut self) -> Result<()> {
        if self.reward_history_only() {
            self.validate_durable()?;
            let bytes = self.encode_fields()?;
            self.retain_checked_reward_history(digest(b"CEC/DPoS/durable-state/v1", &[&bytes]));
        }
        Ok(())
    }

    /// Called only after checked native begin/finish and their next.validate().
    /// The already-audited prefix plus those unchanged transitions establishes
    /// the appended row. An owner operation or changed pending effect breaks the
    /// receipt, leaving the ordinary complete audit in encode_with_hash intact.
    pub(super) fn inherit_checked_reward_history(&mut self, previous: &Self) -> Result<()> {
        self.checked_reward_history = CheckedRewardHistory::default();
        if !self.reward_history_only()
            || !previous.reward_history_only()
            || self.binding != previous.binding
            || self.config != previous.config
            || self.genesis.artifact_identity() != previous.genesis.artifact_identity()
            || self.genesis.partition().state_digest()
                != previous.genesis.partition().state_digest()
            || self.operational_extension != previous.operational_extension
        {
            return Ok(());
        }
        let consecutive_phase = match (&previous.in_progress, &self.in_progress) {
            (None, Some(_)) => previous.height.checked_add(1) == Some(self.height),
            (Some(_), None) => previous.height == self.height,
            (Some(_), Some(_)) | (None, None) if self.config.retained_history() => {
                previous.height == self.height
            }
            _ => false,
        };
        if !consecutive_phase {
            return Ok(());
        }
        let previous_bytes = previous.encode_fields()?;
        let previous_hash = digest(b"CEC/DPoS/durable-state/v1", &[&previous_bytes]);
        if !previous.checked_reward_history_matches(previous_hash) {
            if previous.in_progress.is_some() {
                // A partial block cannot establish a fresh durable prefix.
                return Ok(());
            }
            previous.validate()?;
            previous.validate_durable()?;
        }
        let bytes = self.encode_fields()?;
        self.retain_checked_reward_history(digest(b"CEC/DPoS/durable-state/v1", &[&bytes]));
        Ok(())
    }

    /// Rebuild immutable construction from independently authenticated genesis; no fallback/reset.
    pub fn decode(genesis: &Genesis, trust: &Trust, config: Config, b: &[u8]) -> Result<Self> {
        if config.retained_history() {
            return Err(Reject::Authorization);
        }
        Self::decode_with_retained_storage(genesis, trust, config, b, None)
    }
    pub fn decode_retained(
        genesis: &Genesis,
        trust: &Trust,
        config: Config,
        b: &[u8],
        directory: &std::path::Path,
        context: crate::page_store::Context,
    ) -> Result<Self> {
        if !config.retained_history() || context != Self::retained_page_context(genesis, config) {
            return Err(Reject::Context);
        }
        Self::decode_with_retained_storage(genesis, trust, config, b, Some((directory, context)))
    }
    fn decode_with_retained_storage(
        genesis: &Genesis,
        trust: &Trust,
        config: Config,
        b: &[u8],
        storage: Option<(&std::path::Path, crate::page_store::Context)>,
    ) -> Result<Self> {
        if b.len() > MAX_STATE_BYTES {
            return Err(Reject::Bounds);
        }
        let mut r = Reader { b, pos: 0 };
        let magic = r.take(8)?;
        if config.live_registry()
            && magic
                != if config.retained_frontier() {
                    FRONTIER_MAGIC
                } else if config.retained_history() {
                    RETAINED_MAGIC
                } else if config.bounded_lifetime() {
                    LIFETIME_MAGIC
                } else if config.admission_deadlines() {
                    ADMISSION_MAGIC
                } else if config.authority_continuity() {
                    CONTINUITY_MAGIC
                } else {
                    LIVE_REGISTRY_MAGIC
                }
        {
            return Err(Reject::Encoding);
        }
        let extension = if magic == EXTENSION_MAGIC {
            let expected_identity = r.id()?;
            let raw = r.blob(cec_core::pndr_swaps_s08_extension::MAX_PERMIT_BYTES)?;
            let permit =
                cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(raw)
                    .map_err(|_| Reject::Authorization)?;
            if permit.identity() != expected_identity {
                return Err(Reject::Authorization);
            }
            Some(permit)
        } else {
            None
        };
        if extension.is_none()
            && magic
                != if config.retained_frontier() {
                    FRONTIER_MAGIC
                } else if config.retained_history() {
                    RETAINED_MAGIC
                } else if config.bounded_lifetime() {
                    LIFETIME_MAGIC
                } else if config.admission_deadlines() {
                    ADMISSION_MAGIC
                } else if config.authority_continuity() {
                    CONTINUITY_MAGIC
                } else if config.live_registry() {
                    LIVE_REGISTRY_MAGIC
                } else if config.native_lifecycle() {
                    NATIVE_LIFECYCLE_MAGIC
                } else if config.rotation_removal() {
                    ROTATION_REMOVAL_MAGIC
                } else if config.emergency_removal() {
                    EMERGENCY_REMOVAL_MAGIC
                } else if config.rotation_history() {
                    ROTATION_MAGIC
                } else if config.retirement() {
                    S08_MAGIC
                } else if config.pr01_h() {
                    S07_MAGIC
                } else {
                    MAGIC
                }
        {
            return Err(Reject::Encoding);
        }
        let mut s = if let Some((directory, context)) = storage {
            Self::initialize_retained(genesis, trust, config, directory, context)?
        } else {
            Self::initialize(genesis, trust, config)?
        };
        if let Some(extension) = extension {
            s.check_operational_extension_context(&extension)?;
            s.operational_extension = Some(extension);
        }
        if r.id()? != genesis.artifact_identity()
            || r.id()? != genesis.partition().state_digest()
            || r.take(72)? != config_bytes(config)
        {
            return Err(Reject::Context);
        }
        if config.retained_history() {
            let (directory, context) = storage.ok_or(Reject::Authorization)?;
            let selected = r.blob(8192)?;
            s.retained_blocks = Some(retained_blocks::RetainedBlockHistory::open(
                directory,
                Self::retained_store_identity(genesis, config),
                context,
                config.initial_height,
                Some(selected),
            )?);
            let authority_root = r.blob(8192)?;
            s.retained_authority = Some(retained_authority::RetainedAuthorityHistory::open(
                &directory.join("authority"),
                Self::retained_store_identity(genesis, config),
                context,
                config.initial_height,
                Some(authority_root),
            )?);
            s.retained_selected_end = r.u64()?;
            s.retained_selected_generation = r.u64()?;
            s.retained_funded_subsidy = r.u128()?;
            s.retained_funded_fees = r.u128()?;
            s.retained_selected_segment = if r.boolean()? {
                Some(crate::retained_lifetime::SelectedSegment {
                    transition: crate::retained_lifetime::Transition::decode_body(
                        r.take(crate::retained_lifetime::BODY_BYTES)?,
                    )
                    .map_err(|_| Reject::Encoding)?,
                    selecting_block: r.id()?,
                })
            } else {
                None
            };
        }
        if config.bounded_lifetime() {
            s.lifetime_selection = match r.take(1)?[0] {
                0 => None,
                1 => Some(crate::lifetime::SelectedContinuation {
                    transition: crate::lifetime::Transition::decode_body(
                        r.take(crate::lifetime::BODY_BYTES)?,
                    )
                    .map_err(|_| Reject::Encoding)?,
                    selecting_block: r.id()?,
                }),
                _ => return Err(Reject::Encoding),
            };
        }
        if config.admission_deadlines() {
            s.admission_permissions =
                read_admission_permissions(&mut r, config.admission_marker_limit())?;
        }
        if config.live_registry() {
            s.live.clear();
            let count = r.count(MAX_LIVE_POOLS)?;
            for _ in 0..count {
                let id = r.id()?;
                let row = r.live_candidate(config.authority_continuity())?;
                if id != row.origin.pool || s.live.insert(id, row).is_some() {
                    return Err(Reject::Encoding);
                }
            }
            if config.retained_frontier() {
                s.retained_controls = Some(
                    s.retained_controls
                        .as_ref()
                        .ok_or(Reject::State)?
                        .select(r.blob(8192)?)?,
                );
            } else {
                let count = r.count(MAX_CONTROLS)?;
                for _ in 0..count {
                    let id = r.id()?;
                    let receipt = ControlReceipt {
                        candidate: r.blob(cec_nam::operation::MAX_CANDIDATE)?.to_vec(),
                        accepted_height: r.u64()?,
                        accepted_operation: r.u32()?,
                    };
                    if s.controls.insert(id, receipt).is_some() {
                        return Err(Reject::Encoding);
                    }
                }
            }
            // No missing row is reseeded: the persisted registry is checked
            // against authenticated receipts once its final height is decoded.
            for (id, row) in &s.live {
                if !s.pools.contains_key(id) {
                    s.pools.insert(*id, s.new_live_account(&row.origin)?);
                }
                s.pools.get_mut(id).ok_or(Reject::State)?.minimum = row.minimum;
            }
        }
        let n = r.count(MAX_CLAIMS)?;
        if n != s.pools.len() {
            return Err(Reject::Context);
        }
        let mut seen_pools = BTreeSet::new();
        let mut credit_count = 0usize;
        for _ in 0..n {
            let id = r.id()?;
            if !seen_pools.insert(id) {
                return Err(Reject::Encoding);
            }
            let p = s.pools.get_mut(&id).ok_or(Reject::Context)?;
            if r.id()? != p.cohort
                || r.id()? != p.consensus
                || r.u64()? != p.minimum
                || r.units()? != p.initial_assets
            {
                return Err(Reject::Context);
            }
            p.pool = Pool::new(r.units()?, r.units()?)?;
            p.held = r.units()?;
            p.operator = r.shares()?;
            p.delegation = r.shares()?;
            p.paid_native = r.u128()?;
            let rows = r.count(MAX_CLAIMS)?;
            if config.retained_frontier() && rows != 0 {
                return Err(Reject::Encoding);
            }
            for _ in 0..rows {
                let offset = if config.retained_history() {
                    r.u64()?
                } else {
                    u64::from(u16::from_le_bytes(r.take(2)?.try_into().unwrap()))
                };
                let height = s
                    .config
                    .initial_height
                    .checked_add(offset)
                    .ok_or(Reject::Bounds)?;
                let amount = u128::from(r.u64()?) * u128::from(cec_nam::dpos::Q);
                if p.paid_by_height.insert(height, amount).is_some() {
                    return Err(Reject::Encoding);
                }
            }
            p.funded_rewards = r.u128()?;
            p.funded_deposits = r.u128()?;
            p.unbonded = r.units()?;
            for count in &mut p.completion_carries {
                *count = u32::from(u16::from_le_bytes(r.take(2)?.try_into().unwrap()));
            }
            p.commission.minted = r.shares()?;
            p.commission.claimed_units = r.shares()?;
            p.commission.claimed_reserve = r.shares()?;
            p.commission.reserve = r.units()?;
            p.commission.rate_carry = r.u32()?;
            p.commission.reserve_predecessor = r.u64()?;
            let results = r.count(MAX_CLAIMS)?;
            credit_count = credit_count.checked_add(results).ok_or(Reject::Bounds)?;
            if credit_count > MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            for _ in 0..results {
                let source = r.id()?;
                let result = ReserveResult {
                    source,
                    identity: r.id()?,
                    statement: r.id()?,
                    pool: r.id()?,
                    predecessor: r.u64()?,
                    applied_height: r.u64()?,
                    applied_seconds: r.u64()?,
                    applied_nanos: r.u32()?,
                    block: r.id()?,
                    origin: r.id()?,
                    origin_height: r.u64()?,
                    amount: r.units()?,
                    realized_height: if r.boolean()? { Some(r.u64()?) } else { None },
                };
                if p.commission
                    .reserve_results
                    .insert(source, result)
                    .is_some()
                {
                    return Err(Reject::Encoding);
                }
            }
            let m = r.count(MAX_CLAIMS)?;
            if config.retained_frontier() && m != 0 {
                return Err(Reject::Encoding);
            }
            credit_count = credit_count.checked_add(m).ok_or(Reject::Bounds)?;
            if credit_count > MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            for _ in 0..m {
                let identity = r.id()?;
                let kind = match r.take(1)?[0] {
                    1 => CommissionKind::Shares,
                    2 => CommissionKind::Reserve,
                    _ => return Err(Reject::Encoding),
                };
                let credit = CommissionCredit {
                    identity,
                    kind,
                    from_height: r.u64()?,
                    through_height: r.u64()?,
                    applied_height: r.u64()?,
                    after_reward: r.boolean()?,
                    reserve_predecessor: r.u64()?,
                    metadata: r.metadata()?,
                };
                if p.commission.credits.insert(identity, credit).is_some() {
                    return Err(Reject::Encoding);
                }
            }
        }
        let n = r.count(MAX_CLAIMS)?;
        s.commitments = Vec::with_capacity(n);
        for _ in 0..n {
            s.commitments
                .push(FieldBytes::new(r.id()?).map_err(|_| Reject::Encoding)?);
        }
        for set in [&mut s.spent, &mut s.consumed] {
            let n = r.count(MAX_CLAIMS)?;
            for _ in 0..n {
                if !set.insert(r.id()?) {
                    return Err(Reject::Encoding);
                }
            }
        }
        if config.retained_frontier() {
            if !s.commitments.is_empty() || !s.spent.is_empty() || !s.consumed.is_empty() {
                return Err(Reject::Encoding);
            }
            s.retained_claims = Some(
                s.retained_claims
                    .as_ref()
                    .ok_or(Reject::State)?
                    .select(r.blob(8192)?)?,
            );
        }
        if config.retained_frontier() {
            s.retained_operations = Some(
                s.retained_operations
                    .as_ref()
                    .ok_or(Reject::State)?
                    .select(r.blob(8192)?)?,
            );
        }
        if config.retained_frontier() {
            s.retained_evidence = Some(
                s.retained_evidence
                    .as_ref()
                    .ok_or(Reject::State)?
                    .select(r.blob(8192)?)?,
            );
        }
        s.reserved_slots = r.u32()?;
        s.completion_steps = r.u32()?;
        s.completion_active = r.u32()?;
        s.completion_unrequested = r.u32()?;
        let n = r.count(MAX_CLAIMS)?;
        for _ in 0..n {
            let (id, row) = read_request_record(&mut r, config)?;
            if s.requests.insert(id, row).is_some() {
                return Err(Reject::Encoding);
            }
        }
        let n = r.count(MAX_CLAIMS)?;
        for _ in 0..n {
            let (source, row) = read_entry_record(&mut r, config)?;
            if s.entries.insert(source, row).is_some() {
                return Err(Reject::Encoding);
            }
        }
        s.height = r.u64()?;
        s.seconds = r.u64()?;
        s.nanos = r.u32()?;
        let n = r.count(if config.retained_history() {
            2
        } else {
            s.max_native_height() as usize
        })?;
        for _ in 0..n {
            let h = r.u64()?;
            let seconds = r.u64()?;
            let nanos = r.u32()?;
            let block = r.id()?;
            let evidence_hash = r.id()?;
            let reward_atoms = r.u64()?;
            let fee_atoms = r.u64()?;
            let authority = r.id()?;
            let m = r.count(32)?;
            let mut allocations = BTreeMap::new();
            for _ in 0..m {
                let id = r.id()?;
                let a = PoolAccrual {
                    allocation_atoms: r.u64()?,
                    quote_backing: r.units()?,
                    quote_supply: r.units()?,
                    reserve_before: r.units()?,
                    commission: r.units()?,
                    minted: r.units()?,
                    cost: r.units()?,
                    rate_carry: r.u32()?,
                };
                if allocations.insert(id, a).is_some() {
                    return Err(Reject::Encoding);
                }
            }
            let v = BlockRecord {
                seconds,
                nanos,
                block,
                evidence_hash,
                reward_atoms,
                fee_atoms,
                authority,
                allocations,
            };
            if s.blocks.insert(h, v).is_some() {
                return Err(Reject::Encoding);
            }
        }
        s.current = r.powers()?;
        let n = r.count(2)?;
        for _ in 0..n {
            let h = r.u64()?;
            let emitted_height = r.u64()?;
            let powers = r.powers()?;
            let m = r.count(MAX_CLAIMS)?;
            let mut requests = Vec::with_capacity(m);
            for _ in 0..m {
                requests.push(r.id()?);
            }
            if s.schedules
                .insert(
                    h,
                    Scheduled {
                        emitted_height,
                        powers,
                        requests,
                    },
                )
                .is_some()
            {
                return Err(Reject::Encoding);
            }
        }
        s.history.clear();
        let n = r.count(s.authority_history_slots())?;
        for _ in 0..n {
            let h = r.u64()?;
            let p = r.powers()?;
            if s.history.insert(h, p).is_some() {
                return Err(Reject::Encoding);
            }
        }
        let n = r.count(MAX_CLAIMS)?;
        for _ in 0..n {
            let identity = r.id()?;
            let validator = if r.boolean()? { Some(r.id()?) } else { None };
            let observed = ObservedEvidence {
                identity,
                validator,
                offense_height: r.u64()?,
                offense_seconds: r.u64()?,
                finalized_height: r.u64()?,
                finalized_seconds: r.u64()?,
                offense_nanos: r.u32()?,
                finalized_nanos: r.u32()?,
                kind: r.u32()?,
            };
            let deadline = r.u64()?;
            let deadline_nanos = r.u32()?;
            let timely = r.boolean()?;
            let actual = s.evidence_assessment(&observed)?;
            if actual.deadline_seconds != deadline
                || actual.deadline_nanos != deadline_nanos
                || actual.timely != timely
            {
                return Err(Reject::State);
            }
            s.evidence.push(observed);
        }
        if config.pr01_h() {
            s.halted_no_eligible = r.boolean()?;
            let n = r.count(MAX_CLAIMS)?;
            for _ in 0..n {
                s.evidence_verdicts.push(FinalizedEvidenceVerdict {
                    finalized_height: r.u64()?,
                    verdict: r.verdict()?,
                });
            }
            let n = r.count(s.pools.len())?;
            for _ in 0..n {
                let event = r.serious_event()?;
                if s.serious_events.insert(event.validator, event).is_some() {
                    return Err(Reject::Encoding);
                }
            }
            let length = r.count(MAX_STATE_BYTES)?;
            let raw_monetary = r.take(length)?;
            s.monetary = Some(if config.retained_history() {
                monetary::MonetaryBook::decode_retained(
                    raw_monetary,
                    s.monetary_limits()?,
                    &s.retained_directory()
                        .ok_or(Reject::Context)?
                        .join("monetary"),
                    Self::retained_store_identity(genesis, config),
                    Self::retained_page_context(genesis, config),
                    s.binding,
                )?
            } else {
                monetary::MonetaryBook::decode(raw_monetary, s.monetary_limits()?, MAX_STATE_BYTES)?
            });
            let count = r.count(
                MAX_CLAIMS.min(usize::try_from(s.claim_count()).map_err(|_| Reject::Bounds)?),
            )?;
            if config.retained_frontier() && count != 0 {
                return Err(Reject::Encoding);
            }
            let mut previous = None;
            for _ in 0..count {
                let debit = r.economic_debit()?;
                let order = (debit.height, debit.operation_index);
                if previous.is_some_and(|old| old >= order) {
                    return Err(Reject::Encoding);
                }
                previous = Some(order);
                s.monetary_debits.push(debit);
            }
        }
        if config.retirement() && r.boolean()? {
            s.retirement = Some(RetirementReceipt {
                request: cec_nam::dpos::admin::Retire::decode(
                    r.take(cec_nam::dpos::admin::REQUEST_BYTES)?,
                )
                .map_err(|_| Reject::Encoding)?,
                accepted_height: r.u64()?,
                accepted_operation: r.u32()?,
                emitted_height: if r.boolean()? { Some(r.u64()?) } else { None },
                effective_height: if r.boolean()? { Some(r.u64()?) } else { None },
            });
        }
        if config.rotation_history() && r.boolean()? {
            s.rotation = Some(RotationReceipt {
                request: cec_nam::dpos::admin::Rotate::decode(
                    r.take(cec_nam::dpos::admin::ROTATION_BYTES)?,
                )
                .map_err(|_| Reject::Encoding)?,
                accepted_height: r.u64()?,
                accepted_operation: r.u32()?,
                emitted_height: if r.boolean()? { Some(r.u64()?) } else { None },
                effective_height: if r.boolean()? { Some(r.u64()?) } else { None },
            });
        }
        if config.emergency_removal() && r.boolean()? {
            s.emergency_removal = Some(EmergencyRemovalReceipt {
                request: cec_nam::dpos::admin::EmergencyRemove::decode(
                    r.take(cec_nam::dpos::admin::EMERGENCY_REMOVAL_BYTES)?,
                )
                .map_err(|_| Reject::Encoding)?,
                accepted_height: r.u64()?,
                accepted_operation: r.u32()?,
                emitted_height: if r.boolean()? { Some(r.u64()?) } else { None },
                effective_height: if r.boolean()? { Some(r.u64()?) } else { None },
            });
        }
        if config.rotation_removal() && r.boolean()? {
            s.removal_after_rotation = Some(RemovalAfterRotationReceipt {
                request: cec_nam::dpos::admin::RemoveAfterRotation::decode(
                    r.take(cec_nam::dpos::admin::REMOVAL_AFTER_ROTATION_BYTES)?,
                )
                .map_err(|_| Reject::Encoding)?,
                accepted_height: r.u64()?,
                accepted_operation: r.u32()?,
                emitted_height: if r.boolean()? { Some(r.u64()?) } else { None },
                effective_height: if r.boolean()? { Some(r.u64()?) } else { None },
            });
        }
        if r.pos != b.len() {
            return Err(Reject::Encoding);
        }
        if s.operational_extension
            .as_ref()
            .is_some_and(|e| s.height <= e.anchor().height)
        {
            return Err(Reject::Authorization);
        }
        // Decoded roots are DATA. Neither an absent nor a copied in-memory
        // receipt can replace the owning external decode/genesis audit.
        s.validate()?;
        s.validate_durable()?;
        let bytes = s.encode_fields()?;
        if bytes != b {
            return Err(Reject::Encoding);
        }
        s.retain_checked_reward_history(digest(b"CEC/DPoS/durable-state/v1", &[&bytes]));
        Ok(s)
    }
    fn replay_commission_phase(
        &self,
        id: Id,
        p: &mut PoolAccount,
        height: u64,
        after_reward: bool,
    ) -> Result<()> {
        // Realizing a prior result only changes its ownership representation.
        if !after_reward {
            for result in self.reserve_phase_records(id, height, true)? {
                let retained = p
                    .commission
                    .reserve_results
                    .get_mut(&result.source)
                    .ok_or(Reject::State)?;
                if retained.realized_height.is_some() || retained.amount == Units::ZERO {
                    return Err(Reject::State);
                }
                retained.realized_height = Some(height);
                p.commission.claimed_reserve =
                    p.commission.claimed_reserve.checked_add(retained.amount)?;
                if self.config.retained_frontier() {
                    p.commission.reserve_results.remove(&result.source);
                }
            }
        }
        let phase_credits = self.phase_credits(id, height, after_reward)?;
        for credit in phase_credits.iter().filter(|c| {
            c.kind == CommissionKind::Shares
                && c.applied_height == height
                && c.after_reward == after_reward
        }) {
            replay_credit(
                p,
                credit,
                self.minted_through(id, credit.through_height)?,
                !self.config.retained_frontier(),
            )?;
        }
        // All live Reserve consumers retain one monotonically ordered generation.
        // This reconstructs even capture/direct sequences within the same block.
        let mut events = phase_credits
            .iter()
            .filter(|c| {
                c.kind == CommissionKind::Reserve
                    && c.applied_height == height
                    && c.after_reward == after_reward
            })
            .map(|c| (c.reserve_predecessor, Some(c), None))
            .collect::<Vec<_>>();
        let captures = self.reserve_phase_records(id, height, false)?;
        if !after_reward {
            events.extend(captures.iter().map(|r| (r.predecessor, None, Some(r))));
        }
        events.sort_by_key(|(generation, _, _)| *generation);
        for (generation, credit, result) in events {
            if generation != p.commission.reserve_predecessor {
                return Err(Reject::State);
            }
            if let Some(c) = credit {
                replay_credit(
                    p,
                    c,
                    self.minted_through(id, c.through_height)?,
                    !self.config.retained_frontier(),
                )?;
            }
            if let Some(r) = result {
                if r.amount != p.commission.reserve
                    || p.commission
                        .reserve_results
                        .values()
                        .any(|prior| prior.amount != Units::ZERO && prior.realized_height.is_none())
                {
                    return Err(Reject::State);
                }
                p.commission.reserve = Units::ZERO;
                p.held = p.held.checked_add(r.amount)?;
                p.commission.reserve_predecessor =
                    generation.checked_add(1).ok_or(Reject::Bounds)?;
                let mut retained = r.clone();
                retained.realized_height = None;
                if (!self.config.retained_frontier() || retained.amount != Units::ZERO)
                    && p.commission
                        .reserve_results
                        .insert(r.source, retained)
                        .is_some()
                {
                    return Err(Reject::State);
                }
            }
        }
        Ok(())
    }
    fn authority_history_slots(&self) -> usize {
        if self.config.retained_history() {
            return 2;
        }
        history_slots_with_max(
            self.config.epoch_blocks(),
            self.lifetime_native_height() as usize,
        ) + usize::from(self.config.removal_history())
            + if self.config.pr01_h() {
                // Each selected identity can add only its first E01 correction.
                self.pools.len().min(MAX_EVIDENCE_OFFENDERS)
            } else {
                0
            }
    }
    pub(super) fn validate_durable_for_read(&self) -> Result<()> {
        if !self.config.retained_history() {
            return self.validate_durable();
        }
        if self.in_progress.is_some()
            || !self.transient_reserve_captures.is_empty()
            || !self.transient_move_flows.is_empty()
            || !self.transient_entry_units.is_empty()
        {
            return Err(Reject::State);
        }
        self.validate()?;
        let bytes = self.encode_fields()?;
        let hash = digest(b"CEC/DPoS/durable-state/v1", &[&bytes]);
        if self.checked_reward_history_matches(hash) {
            Ok(())
        } else {
            self.validate_durable()
        }
    }
    pub(super) fn validate_durable(&self) -> Result<()> {
        self.audit_retained_controls()?;
        if let Some(rows) = &self.retained_operations {
            rows.audit()?;
            for record in rows.request_records() {
                let (_, r) = record?;
                if let RequestMode::Move(m) = &r.mode {
                    let lot = m.result.as_ref().ok_or(Reject::State)?;
                    if lot.source.move_lineage != [0; 32]
                        && self
                            .move_by_identity(lot.source.move_lineage)?
                            .effective_height
                            >= lot.effective_height
                    {
                        return Err(Reject::State);
                    }
                    self.check_cohort(&lot.source)?;
                    let expected = self.move_source_portion(lot)?;
                    if rows.move_source_clearance(lot.identity()?)?
                        != Some(self.move_source_clearance(lot)?)
                        || rows.move_source_portion(lot.identity()?)? != Some(expected)
                    {
                        return Err(Reject::State);
                    }
                }
            }
            for id in self.requests.keys() {
                if rows.request(*id)?.is_some() {
                    return Err(Reject::State);
                }
            }
            for id in self.entries.keys() {
                if rows.entry(*id)?.is_some() {
                    return Err(Reject::State);
                }
            }
        }
        if let Some(rows) = &self.retained_claims {
            rows.audit()?;
            let origins = self.pools.values().try_fold(0u64, |n, p| {
                n.checked_add(p.commission.reserve_predecessor)
                    .ok_or(Reject::Bounds)
            })?;
            if origins != rows.reserve_origin_count() {
                return Err(Reject::State);
            }
        }
        if self.config.retained_history() {
            for pool in self.pools.keys() {
                self.audit_commission_history(*pool)?;
                self.audit_reserve_history(*pool)?;
            }
        }
        self.validate_admission_permissions()?;
        self.validate_native_lifecycle()?;
        self.validate_retirement()?;
        self.validate_rotation()?;
        self.validate_emergency_removal()?;
        self.validate_remove_after_rotation()?;
        self.replay_durable(&BTreeSet::new(), None).map(|_| ())
    }

    /// Reconstruct selected beginning-of-height cuts through the same checked
    /// chronological accountant used by durable validation. No decoded record
    /// creates evidence authority; the caller retains its sealed selected event.
    pub(super) fn reconstruct_monetary(
        &self,
        requested_cuts: &BTreeSet<(Id, u64)>,
    ) -> Result<(
        monetary::MonetaryBook,
        BTreeMap<(Id, u64), monetary::Snapshot>,
    )> {
        if !self.config.pr01_h() || requested_cuts.is_empty() {
            return Err(Reject::Context);
        }
        let stop = requested_cuts
            .iter()
            .map(|(_, height)| *height)
            .max()
            .ok_or(Reject::Context)?;
        if stop < self.config.initial_height || stop > self.height {
            return Err(Reject::Context);
        }
        let (book, snapshots) = self.replay_durable(requested_cuts, Some(stop))?;
        if requested_cuts
            .iter()
            .any(|cut| !snapshots.contains_key(cut))
        {
            return Err(Reject::Context);
        }
        Ok((book.ok_or(Reject::State)?, snapshots))
    }

    fn replay_durable(
        &self,
        requested_cuts: &BTreeSet<(Id, u64)>,
        stop_at_bob: Option<u64>,
    ) -> Result<(
        Option<monetary::MonetaryBook>,
        BTreeMap<(Id, u64), monetary::Snapshot>,
    )> {
        if (stop_at_bob.is_none() && self.in_progress.is_some())
            || !self.transient_reserve_captures.is_empty()
            || !self.transient_move_flows.is_empty()
            || !self.transient_entry_units.is_empty()
            || self.spent.len() > MAX_CLAIMS
            || self.consumed.len() > MAX_CLAIMS
            || self.schedules.len() > 2
            || self.history.len() > self.authority_history_slots()
        {
            return Err(Reject::State);
        }
        let request_count = usize::try_from(self.request_count()?).map_err(|_| Reject::Bounds)?;
        let entry_count = usize::try_from(self.entry_count()?).map_err(|_| Reject::Bounds)?;
        let base = self.config.initial_height - 1;
        if self.height < base
            || self.history_count()? != self.height - base
            || self.pools.len() != self.live.len()
        {
            return Err(Reject::State);
        }

        if self.registry_at(self.height)? != self.live {
            return Err(Reject::State);
        }
        let mut live = self.genesis_registry();

        // Start at authenticated genesis and replay one accountant and scheduler.
        // Final-state maps never supply weights or override an emitted snapshot.
        let mut accounts = BTreeMap::new();
        let mut credit_ids = BTreeSet::new();
        for genesis_pool in self.genesis.partition().pools() {
            let registration = &genesis_pool.registration;
            let id = registration.pool;
            let actual = self.pools.get(&id).ok_or(Reject::State)?;
            let operator = Units::from_atoms(
                u64::try_from(genesis_pool.self_bond).map_err(|_| Reject::Bounds)?,
            )?;
            let delegation = Units::from_atoms(
                u64::try_from(genesis_pool.delegation).map_err(|_| Reject::Bounds)?,
            )?;
            let initial_assets = operator.checked_add(delegation)?;
            let cohort = digest(
                b"CEC/DPoS/immutable-genesis-cohort/v1",
                &[&self.binding, &id],
            );
            let minimum = self
                .config
                .protocol_minimum
                .max(registration.self_bond_minimum);
            if actual.cohort != cohort
                || actual.consensus != registration.consensus
                || actual.initial_assets != initial_assets
            {
                return Err(Reject::State);
            }
            accounts.insert(
                id,
                PoolAccount {
                    cohort,
                    consensus: registration.consensus,
                    minimum,
                    initial_assets,
                    pool: Pool::new(initial_assets, initial_assets)?,
                    operator: operator.into(),
                    delegation: delegation.into(),
                    commission: rewards::Commission::default(),
                    held: Units::ZERO,
                    paid_native: 0,
                    paid_by_height: BTreeMap::new(),
                    funded_rewards: 0,
                    funded_deposits: 0,
                    unbonded: Units::ZERO,
                    completion_carries: actual.completion_carries,
                },
            );
        }
        // Credits in dynamically registered accounts share the same lifetime
        // namespace as genesis credits; registration never resets occupancy.
        for actual in self.pools.values() {
            for credit in actual.commission.credits.keys() {
                if !credit_ids.insert(*credit) || credit_ids.len() > MAX_CLAIMS {
                    return Err(Reject::State);
                }
            }
        }
        let mut monetary = if self.config.pr01_h() {
            Some(self.initial_monetary_book()?)
        } else {
            None
        };
        let mut wanted_cuts = requested_cuts.clone();
        for event in self.serious_events.values() {
            if stop_at_bob.is_none_or(|stop| event.finalized_height < stop) {
                wanted_cuts.insert((event.validator, event.attribution_height));
            }
        }
        let mut monetary_snapshots = BTreeMap::new();
        // Every accepted request requires its distinct earlier SHARE source
        // append as well as its Reserved/TargetReserved/MoveReserved append. This necessary
        // count invariant also underpins the complete-lifetime byte envelope;
        // exact source membership remains the common proof/public-page audit.
        if request_count
            .checked_mul(2)
            .and_then(|n| n.checked_add(entry_count))
            .ok_or(Reject::Bounds)?
            > usize::try_from(self.claim_count()).map_err(|_| Reject::Bounds)?
        {
            return Err(Reject::State);
        }
        let credits_count = if let Some(rows) = &self.retained_claims {
            usize::try_from(rows.credit_count()).map_err(|_| Reject::Bounds)?
        } else {
            credit_ids.len()
        };
        let realized_reserves = if let Some(rows) = &self.retained_claims {
            usize::try_from(rows.realized_reserve_count()).map_err(|_| Reject::Bounds)?
        } else {
            self.pools
                .values()
                .map(|p| {
                    p.commission
                        .reserve_results
                        .values()
                        .filter(|r| r.realized_height.is_some())
                        .count()
                })
                .sum()
        };
        if request_count
            .checked_add(credits_count)
            .and_then(|n| n.checked_add(realized_reserves))
            .ok_or(Reject::Bounds)?
            > usize::try_from(self.claim_count()).map_err(|_| Reject::Bounds)?
        {
            return Err(Reject::State);
        }
        for record in self.request_records() {
            let (request_id, request_row) = record?;
            let id = &request_id;
            let r = &request_row;
            let requested_block = self
                .history_record(r.requested_height)?
                .ok_or(Reject::State)?;
            let original = match &r.mode {
                RequestMode::Fixed | RequestMode::Reserve { .. } | RequestMode::Move(_) => {
                    &r.pending
                }
                RequestMode::Target(t) => &t.original,
            };
            if *id == [0; 32]
                || r.statement == [0; 32]
                || r.pending.class
                    != if matches!(r.mode, RequestMode::Reserve { .. }) {
                        Class::ReserveReserved
                    } else if matches!(r.mode, RequestMode::Move(_)) {
                        Class::MoveReserved
                    } else {
                        Class::Reserved
                    }
                || r.pending.reservation != *id
                || (r.pending.role == Role::SelfBond && !self.config.operator_share_exits())
                || r.requested_seconds != requested_block.seconds
                || !self.claim_spent_checked(*id)?
                || match &r.mode {
                    RequestMode::Fixed => self.check_cohort(&r.pending).is_err(),
                    RequestMode::Move(m) => {
                        !self.config.reserve_withdrawal()
                            || self.check_cohort(&r.pending).is_err()
                            || r.pending.role != Role::Delegation
                            || r.pending.pool == m.destination
                            || !self.pools.contains_key(&m.destination)
                            || r.pending.units == Units::ZERO
                            || r.pending.effective_height > r.requested_height
                            || r.result.is_some()
                            || m.result.as_ref().is_some_and(|m| m.source != r.pending)
                    }
                    RequestMode::Reserve { result } => {
                        self.check_cohort(&r.pending).is_err()
                            || !self.config.reserve_withdrawal()
                            || self.reserve_result_by_identity(*result).is_err()
                            || r.pending.exposures[0].history != *result
                            || self
                                .reserve_result_by_identity(*result)?
                                .realized_height
                                .is_none_or(|h| h > r.requested_height)
                            || r.result.is_none()
                            || r.effective_height != Some(r.requested_height)
                    }
                    RequestMode::Target(t) => {
                        !self.config.target_withdrawal()
                            || t.height != r.requested_height
                            || t.source != *id
                            || self.check_cohort(&t.original).is_err()
                            || t.pending()? != r.pending
                    }
                }
                || match original.exposures.first() {
                    Some(e) => self
                        .commission_credit_record(r.pending.pool, e.history)?
                        .is_some_and(|c| c.applied_height > r.requested_height),
                    None => false,
                }
            {
                return Err(Reject::State);
            }
            match &r.mode {
                RequestMode::Target(t) if t.withdrawn_units == Units::ZERO => {
                    t.owner_lock().encode()?;
                }
                _ => {
                    r.pending.encode()?;
                }
            }
            // A source cannot borrow an authenticated successor from a future
            // conversion or NO_MOVE. Current lineage authentication alone does
            // not establish that the source existed when this request arrived.
            if self.config.retained_frontier() {
                if original.move_lineage != [0; 32]
                    && self
                        .move_by_identity(original.move_lineage)?
                        .effective_height
                        > r.requested_height
                {
                    return Err(Reject::State);
                }
            } else {
                let mut source = original.clone();
                for depth in 0..=request_count {
                    if source.move_lineage == [0; 32] {
                        break;
                    }
                    if depth == request_count {
                        return Err(Reject::State);
                    }
                    let lot = self.move_by_identity(source.move_lineage)?;
                    if lot.effective_height > r.requested_height {
                        return Err(Reject::State);
                    }
                    source = lot.source;
                }
            }
        }
        for record in self.entry_history_records() {
            let (entry_id, entry_row) = record?;
            let source = &entry_id;
            let r = &entry_row;
            if !self.config.funded_entry()
                || *source == [0; 32]
                || r.statement == [0; 32]
                || !self.source_consumed_checked(*source)?
                || r.pending.reservation != *source
                || r.pending
                    != self.canonical_pending_entry(
                        r.pending.pool,
                        r.pending.role,
                        r.pending.units,
                        *source,
                    )?
                || !self.history_record(r.accepted_height)?.is_some()
                || !self.entry_precedes_retirement(r)
                || !self.entry_precedes_emergency_removal(r)
                || self.excluded_at(r.pending.pool, r.accepted_height)
                || self
                    .key_excluded_at(self.account(r.pending.pool)?.consensus, r.accepted_height)?
                || r.realized_height.is_some_and(|h| {
                    h > self.height || r.result.as_ref().is_none_or(|v| v.effective_height > h)
                })
                || r.refunded_height.is_some_and(|h| {
                    h > self.height
                        || r.realized_height.is_none_or(|v| v > h)
                        || r.result
                            .as_ref()
                            .is_none_or(|v| v.residual_metadata().ok().flatten().is_none())
                })
            {
                return Err(Reject::State);
            }
        }
        if self.config.pr01_h() {
            let debit_count = self.economic_debit_count()?;
            if debit_count > self.claim_count()
                || (!self.config.retained_frontier() && debit_count > MAX_CLAIMS as u64)
            {
                return Err(Reject::Bounds);
            }
            let mut previous = None;
            let mut statements = BTreeSet::new();
            let mut nullifiers = BTreeSet::new();
            let mut paid: BTreeMap<(Id, u64), u128> = BTreeMap::new();
            let mut total_paid: BTreeMap<Id, u128> = BTreeMap::new();
            let mut count = 0u64;
            for row in self.economic_debit_records()? {
                let debit = row?;
                let order = (debit.height, debit.operation_index);
                if previous.is_some_and(|old| old >= order)
                    || self.history_record(debit.height)?.is_none()
                    || debit.statement == [0; 32]
                    || (!self.config.retained_frontier() && !statements.insert(debit.statement))
                    || debit.nullifier == [0; 32]
                    || !self.claim_spent_checked(debit.nullifier)?
                    || (!self.config.retained_frontier() && !nullifiers.insert(debit.nullifier))
                    || !self.pools.contains_key(&debit.pool)
                    || debit.carry.get() >= cec_nam::dpos::Q
                    || debit.second_nullifier.is_some()
                        != matches!(debit.kind, EconomicDebitKind::Merge)
                {
                    return Err(Reject::State);
                }
                if let Some(second) = debit.second_nullifier {
                    if second == [0; 32]
                        || !self.claim_spent_checked(second)?
                        || (!self.config.retained_frontier() && !nullifiers.insert(second))
                    {
                        return Err(Reject::State);
                    }
                }
                previous = Some(order);
                count = count.checked_add(1).ok_or(Reject::Bounds)?;
                if debit.payout_atoms != 0 {
                    let amount = u128::from(Units::from_atoms(debit.payout_atoms)?.get());
                    let total = total_paid.entry(debit.pool).or_default();
                    *total = total.checked_add(amount).ok_or(Reject::Bounds)?;
                    if !self.config.retained_frontier() {
                        let total = paid.entry((debit.pool, debit.height)).or_default();
                        *total = total.checked_add(amount).ok_or(Reject::Bounds)?;
                    }
                }
            }
            if count != debit_count {
                return Err(Reject::State);
            }
            for (pool, p) in &self.pools {
                if total_paid.remove(pool).unwrap_or(0) != p.paid_native {
                    return Err(Reject::State);
                }
                if !self.config.retained_frontier() {
                    for (height, amount) in &p.paid_by_height {
                        if paid.remove(&(*pool, *height)) != Some(*amount) {
                            return Err(Reject::State);
                        }
                    }
                } else if !p.paid_by_height.is_empty() {
                    return Err(Reject::State);
                }
            }
            if !total_paid.is_empty() || !paid.is_empty() {
                return Err(Reject::State);
            }
        } else if !self.monetary_debits.is_empty() {
            return Err(Reject::State);
        }
        if !self.config.retained_frontier()
            && self
                .pools
                .values()
                .map(|p| p.paid_by_height.len())
                .sum::<usize>()
                > usize::try_from(self.claim_count()).map_err(|_| Reject::Bounds)?
        {
            return Err(Reject::State);
        }
        for p in self.pools.values() {
            for (height, amount) in &p.paid_by_height {
                if self.history_record(*height)?.is_none()
                    || *amount == 0
                    || *amount % u128::from(cec_nam::dpos::Q) != 0
                {
                    return Err(Reject::State);
                }
            }
            if !self.config.retained_frontier()
                && p.paid_by_height
                    .values()
                    .try_fold(0u128, |s, a| s.checked_add(*a))
                    .ok_or(Reject::Bounds)?
                    != p.paid_native
            {
                return Err(Reject::State);
            }
        }
        let mut entry_assigned = if let Some(rows) = &self.retained_operations {
            rows.replay_assignments(true)?
        } else {
            retained_operations::ReplayAssignments::legacy()
        };
        let mut unassigned_entries: BTreeMap<Id, entry::EntryRecord> = BTreeMap::new();
        let mut entry_due: BTreeMap<u64, Vec<Id>> = BTreeMap::new();
        let mut current = registry::select_all(&accounts, &BTreeSet::new(), &live)?;
        let mut history = BTreeMap::from([(self.config.initial_height, current.clone())]);
        let mut replay_authority = if self.config.retained_history() {
            let mut archive = retained_authority::RetainedAuthorityHistory::open(
                &self
                    .retained_directory()
                    .ok_or(Reject::Context)?
                    .join("authority"),
                Self::retained_store_identity(&self.genesis, self.config),
                Self::retained_page_context(&self.genesis, self.config),
                self.config.initial_height,
                None,
            )?;
            archive.put(self.config.initial_height, &current)?;
            Some(archive)
        } else {
            None
        };
        let mut schedules: BTreeMap<u64, Scheduled> = BTreeMap::new();
        let mut assigned = if let Some(rows) = &self.retained_operations {
            rows.replay_assignments(false)?
        } else {
            retained_operations::ReplayAssignments::legacy()
        };
        let mut unassigned_requests: BTreeMap<Id, Request> = BTreeMap::new();
        let mut time = (0, 0);
        let mut funded = 0u128;
        let mut retained_subsidy = 0u128;
        let mut retained_fees = 0u128;
        let mut halted_no_eligible = false;
        let mut replay_rows = self
            .history_records(self.config.initial_height, self.height)
            .enumerate();
        'replay: loop {
            if self.config.retained_history() {
                crate::history_work::checkpoint()?;
            }
            for _ in 0..HISTORY_WORK_ROWS {
                let Some((index, row)) = replay_rows.next() else {
                    break 'replay;
                };

                let (height, record) = row?;
                if self.config.retained_history()
                    && let Some(book) = monetary.as_mut()
                {
                    book.begin_retained_candidate();
                }
                let (h, b) = (&height, &record);
                retained_subsidy = retained_subsidy
                    .checked_add(u128::from(b.reward_atoms))
                    .ok_or(Reject::Bounds)?;
                retained_fees = retained_fees
                    .checked_add(u128::from(b.fee_atoms))
                    .ok_or(Reject::Bounds)?;
                if halted_no_eligible
                    || *h != self.config.initial_height + index as u64
                    || b.nanos >= 1_000_000_000
                    || (b.seconds, b.nanos) < time
                    || b.block == [0; 32]
                    || b.evidence_hash == [0; 32]
                {
                    return Err(Reject::State);
                }
                time = (b.seconds, b.nanos);
                // Apply accepted registry facts at their original H. Accounts begin
                // with zero assets; existing H/H+1 authority remains immutable.
                live = self.registry_at(*h)?;
                for (id, row) in &live {
                    if !accounts.contains_key(id) {
                        let mut account = self.new_live_account(&row.origin)?;
                        account.completion_carries =
                            self.pools.get(id).ok_or(Reject::State)?.completion_carries;
                        accounts.insert(*id, account);
                    }
                    accounts.get_mut(id).ok_or(Reject::State)?.minimum = row.minimum;
                }
                let debits = self.economic_debits_at(*h)?;
                let accepted_entries = self.entries_at(*h)?;
                let accepted_requests = self.requests_at(*h)?;
                // Accepted principal is separate stock, never a reward or effective self-bond.
                for (_, r) in &accepted_entries {
                    let p = accounts.get_mut(&r.pending.pool).ok_or(Reject::State)?;
                    if p.pool.supply != Units::ZERO && p.pool.backing == Units::ZERO {
                        return Err(Reject::State);
                    }
                    p.unbonded = p.unbonded.checked_add(r.pending.units)?;
                    p.funded_deposits = p
                        .funded_deposits
                        .checked_add(u128::from(r.pending.units.get()))
                        .ok_or(Reject::Bounds)?;
                }
                for entry_id in entry_due.remove(h).unwrap_or_default() {
                    let entry_value = self.entry_record_checked(entry_id)?.ok_or(Reject::State)?;
                    let id = &entry_id;
                    let r = &entry_value;
                    let q = entry::apply_entry(&mut accounts, &r.pending, monetary.as_mut())?;
                    let expected =
                        entry::make_result(*id, r, *h, b.seconds, b.nanos, b.block, Some(q));
                    if r.result.as_ref() != Some(&expected) {
                        return Err(Reject::State);
                    }
                    if let Some(book) = monetary.as_mut() {
                        self.economic_activate_entry(book, &expected)?;
                    }
                }
                // E occurs before owner operations and rewards, using the emitted request groups.
                if let Some(scheduled) = schedules.remove(h) {
                    // Conversions are canonical by request ID and precede ordinary exits.
                    for id in &scheduled.requests {
                        let request_value = self.request_record(*id)?.ok_or(Reject::State)?;
                        let request = &request_value;
                        if let RequestMode::Move(m) = &request.mode {
                            if monetary.is_some() {
                                return Err(Reject::State);
                            }
                            let quote = redelegation::apply_move(
                                &mut accounts,
                                &request.pending,
                                m.destination,
                            )?;
                            let mut expected = redelegation::make_result(
                                *id,
                                request,
                                *h,
                                b.seconds,
                                b.nanos,
                                b.block,
                                Some(quote),
                                self.config,
                                self.binding,
                            )?;
                            expected.vector = redelegation::vector_digest(&scheduled.powers);
                            if m.result.as_ref() != Some(&expected) {
                                return Err(Reject::State);
                            }
                        }
                    }
                    for id in &scheduled.requests {
                        let request_value = self.request_record(*id)?.ok_or(Reject::State)?;
                        let request = &request_value;
                        if matches!(request.mode, RequestMode::Move(_)) {
                            continue;
                        }
                        let quote = accounts[&request.pending.pool].pool;
                        let (pool, assets, expected) = if let Some(book) = monetary.as_mut() {
                            self.economic_exit(
                                book, *id, request, quote, *h, b.seconds, b.nanos, b.block,
                            )?
                        } else {
                            scheduler::exit_result(
                                *id,
                                request,
                                quote,
                                *h,
                                b.seconds,
                                b.nanos,
                                b.block,
                                self.config,
                                None,
                            )?
                        };
                        if request.result.as_ref() != Some(&expected) {
                            return Err(Reject::State);
                        }
                        if let Some(book) = monetary.as_ref() {
                            self.economic_sync(book, &mut accounts)?;
                        } else {
                            let p = accounts
                                .get_mut(&request.pending.pool)
                                .ok_or(Reject::State)?;
                            p.pool = pool;
                            p.debit_role(request.pending.role, request.pending.units)?;
                            p.held = p.held.checked_add(assets)?;
                        }
                    }
                    current = scheduled.powers;
                    history.insert(*h, current.clone());
                    if let Some(archive) = replay_authority.as_mut() {
                        archive.put(*h, &current)?;
                        while history.len() > 2 {
                            history.pop_first();
                        }
                    }
                }
                if let Some(book) = monetary.as_mut() {
                    for (pool, height) in &wanted_cuts {
                        if height == h {
                            monetary_snapshots.insert(
                                (*pool, *height),
                                self.economic_snapshot(book, *pool, *height, &current)?,
                            );
                        }
                    }
                    if stop_at_bob == Some(*h) {
                        return Ok((monetary, monetary_snapshots));
                    }
                    let events = self
                        .serious_events
                        .values()
                        .filter(|event| event.finalized_height == *h)
                        .cloned()
                        .collect::<Vec<_>>();
                    self.economic_assess(book, &events, &monetary_snapshots, &current)?;
                    self.economic_sync(book, &mut accounts)?;
                }
                if b.authority != self.authority_snapshot(*h)?.identity {
                    return Err(Reject::State);
                }
                for (id, p) in &mut accounts {
                    self.replay_commission_phase(*id, p, *h, false)?;
                }
                if let Some(book) = monetary.as_mut() {
                    for pool_id in self.pools.keys() {
                        for capture in self.reserve_phase_records(*pool_id, *h, false)? {
                            self.economic_capture(book, &capture)?;
                        }
                        for credit in self
                            .phase_credits(*pool_id, *h, false)?
                            .iter()
                            .filter(|credit| credit.kind == CommissionKind::Reserve)
                        {
                            self.economic_reserve_credit(book, credit)?;
                        }
                    }
                    self.economic_sync(book, &mut accounts)?;
                }
                for (id, r) in &accepted_entries {
                    if unassigned_entries.insert(*id, r.clone()).is_some() {
                        return Err(Reject::State);
                    }
                }
                for (id, r) in &accepted_requests {
                    if unassigned_requests.insert(*id, r.clone()).is_some() {
                        return Err(Reject::State);
                    }
                }
                let mut positions = BTreeSet::new();
                for control in self.controls_at(*h) {
                    let (_, control) = control?;
                    if !positions.insert(control.accepted_operation) {
                        return Err(Reject::State);
                    }
                }
                if self.config.removal_history() || self.config.live_registry() {
                    if let Some(r) = self
                        .emergency_removal
                        .as_ref()
                        .filter(|r| r.accepted_height == *h)
                    {
                        positions.insert(r.accepted_operation);
                    }
                    if let Some(r) = self
                        .removal_after_rotation
                        .as_ref()
                        .filter(|r| r.accepted_height == *h)
                    {
                        if !positions.insert(r.accepted_operation) {
                            return Err(Reject::State);
                        }
                    }
                    if let Some(r) = self.rotation.as_ref().filter(|r| r.accepted_height == *h) {
                        if !positions.insert(r.accepted_operation) {
                            return Err(Reject::State);
                        }
                    }
                    for (_, entry) in &accepted_entries {
                        if !positions.insert(entry.accepted_operation) {
                            return Err(Reject::State);
                        }
                    }
                }
                for (_, r) in &accepted_requests {
                    if let RequestMode::Move(m) = &r.mode {
                        if !self.move_precedes_emergency_removal(r)
                            || (self.config.removal_history() || self.config.live_registry())
                                && !positions.insert(m.accepted_operation)
                        {
                            return Err(Reject::State);
                        }
                        let no_evidence = if monetary.is_some() {
                            self.claim_evidence_clear(&r.pending, *h)?
                        } else {
                            !self.evidence.iter().any(|e| e.finalized_height <= *h)
                        };
                        self.check_move_clearance(&r.pending, *h, b.seconds, no_evidence)?;
                        if !no_evidence {
                            return Err(Reject::State);
                        }
                        for id in [r.pending.pool, m.destination] {
                            let p = accounts.get(&id).ok_or(Reject::State)?;
                            if (!current.iter().any(|p| p.pool == id)
                                && !(id == r.pending.pool && self.excluded_at(id, *h)))
                                || (id == m.destination && self.excluded_at(id, *h))
                                || p.pool.backing == Units::ZERO
                                || p.pool.supply == Units::ZERO
                            {
                                return Err(Reject::State);
                            }
                        }
                    }
                    if let RequestMode::Target(t) = &r.mode {
                        if !positions.insert(t.operation_index) {
                            return Err(Reject::State);
                        }
                        let (backing, supply) = if let Some(book) = monetary.as_ref() {
                            (self.economic_assets(book, &t.original)?, t.original.units)
                        } else {
                            let q = accounts.get(&t.original.pool).ok_or(Reject::State)?.pool;
                            (q.backing, q.supply.into())
                        };
                        t.validate_quote(backing, supply)?;
                        self.check_target_horizon_at(
                            t.height,
                            t.retained_units,
                            t.withdrawn_units,
                        )?;
                    }
                }
                for debit in &debits {
                    if !positions.insert(debit.operation_index)
                    && !(matches!(debit.kind, EconomicDebitKind::ReserveBranches { .. })
                        && self.request_record(debit.nullifier)?.is_some_and(|request| matches!(&request.mode,
                            RequestMode::Target(target) if target.operation_index == debit.operation_index)
                            || (self.config.removal_history() || self.config.live_registry()) && matches!(&request.mode,
                                RequestMode::Move(movement) if movement.accepted_operation == debit.operation_index)))
                { return Err(Reject::State); }
                }
                if let Some(book) = monetary.as_mut() {
                    for debit in debits.iter().filter(|debit| {
                        matches!(debit.kind, EconomicDebitKind::ReserveBranches { .. })
                    }) {
                        self.economic_apply_debit(book, debit)?;
                    }
                }
                let immediate = unassigned_requests
                    .iter()
                    .filter(|(id, r)| {
                        r.pending.units != Units::ZERO
                            && !matches!(r.mode, RequestMode::Move(_))
                            && r.requested_height <= *h
                            && (matches!(r.mode, RequestMode::Reserve { .. })
                                || (!current.iter().any(|p| p.pool == r.pending.pool)
                                    && !schedules.values().any(|s| {
                                        s.powers.iter().any(|p| p.pool == r.pending.pool)
                                    })))
                    })
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>();
                for id in immediate {
                    let request_value = self.request_record(id)?.ok_or(Reject::State)?;
                    let request = &request_value;
                    let quote = accounts[&request.pending.pool].pool;
                    let (pool, assets, expected) = if let Some(book) = monetary.as_mut() {
                        self.economic_exit(
                            book, id, request, quote, *h, b.seconds, b.nanos, b.block,
                        )?
                    } else {
                        scheduler::exit_result(
                            id,
                            request,
                            quote,
                            *h,
                            b.seconds,
                            b.nanos,
                            b.block,
                            self.config,
                            None,
                        )?
                    };
                    if request.result.as_ref() != Some(&expected) {
                        return Err(Reject::State);
                    }
                    if let Some(book) = monetary.as_ref() {
                        self.economic_sync(book, &mut accounts)?;
                    } else if !matches!(request.mode, RequestMode::Reserve { .. }) {
                        let p = accounts
                            .get_mut(&request.pending.pool)
                            .ok_or(Reject::State)?;
                        p.pool = pool;
                        p.debit_role(request.pending.role, request.pending.units)?;
                        p.held = p.held.checked_add(assets)?;
                    }
                    assigned.insert(id, *h)?;
                    unassigned_requests.remove(&id);
                }
                let refunded_entries = self.entry_refunds_at(*h)?;
                // Apply dated native payout flow, so lifetime history can exceed
                // MAX without inflating current held or pending stock during replay.
                for (id, p) in &mut accounts {
                    let mut entry_paid = Units::ZERO;
                    for (_, r) in refunded_entries
                        .iter()
                        .filter(|(_, r)| r.pending.pool == *id)
                    {
                        let residual = r
                            .result
                            .as_ref()
                            .ok_or(Reject::State)?
                            .residual_metadata()?
                            .ok_or(Reject::State)?
                            .units;
                        let (atoms, carry) = residual.units()?.atoms_and_carry();
                        p.unbonded = p.unbonded.checked_sub(residual)?;
                        p.held = p.held.checked_add(carry)?;
                        entry_paid = entry_paid.checked_add(Units::from_atoms(atoms)?)?;
                    }
                    if let Some(paid) = self.paid_at(*id, *h)? {
                        let ordinary = paid
                            .checked_sub(u128::from(entry_paid.get()))
                            .ok_or(Reject::State)?;
                        p.held = p.held.checked_sub(Units::new(
                            u64::try_from(ordinary).map_err(|_| Reject::Bounds)?,
                        )?)?;
                        p.paid_native = p.paid_native.checked_add(paid).ok_or(Reject::Bounds)?;
                        if !self.config.retained_frontier() {
                            p.paid_by_height.insert(*h, paid);
                        }
                    } else if entry_paid != Units::ZERO {
                        return Err(Reject::State);
                    }
                }
                if let Some(book) = monetary.as_mut() {
                    for debit in debits.iter().filter(|debit| {
                        !matches!(debit.kind, EconomicDebitKind::ReserveBranches { .. })
                    }) {
                        self.economic_apply_debit(book, debit)?;
                    }
                    // Newly accepted never-bonded principal commutes with prior
                    // owner debits and is absent from this height's exposure cut.
                    for (source, record) in &accepted_entries {
                        self.economic_accept_entry(book, *source, record)?;
                    }
                    self.economic_sync(book, &mut accounts)?;
                }
                let gross_atoms = b
                    .reward_atoms
                    .checked_add(b.fee_atoms)
                    .ok_or(Reject::Bounds)?;
                let allocations = registry::allocate(gross_atoms, &current)?;
                if allocations.len() != b.allocations.len() {
                    return Err(Reject::State);
                }
                for (id, atoms) in allocations {
                    let p = accounts.get_mut(&id).ok_or(Reject::State)?;
                    let recorded = b.allocations.get(&id).ok_or(Reject::State)?;
                    // A zero quota is provenance, not an opportunity to convert an old reserve.
                    let accrual = if let Some(book) = monetary.as_mut() {
                        self.economic_accrue(
                            book,
                            id,
                            *h,
                            b.block,
                            p.commission.reserve,
                            Units::from_atoms(atoms)?,
                            self.commission_rate_at(id, *h)?,
                            p.commission.rate_carry,
                        )?
                    } else if atoms == 0 {
                        rewards::Accrual {
                            pool: p.pool,
                            reserve: p.commission.reserve,
                            commission: Units::ZERO,
                            minted: Units::ZERO,
                            cost: Units::ZERO,
                            rate_carry: p.commission.rate_carry,
                        }
                    } else {
                        rewards::accrue(
                            p.pool,
                            p.commission.reserve,
                            Units::from_atoms(atoms)?,
                            self.commission_rate_at(id, *h)?,
                            p.commission.rate_carry,
                        )?
                    };
                    let expected = PoolAccrual {
                        allocation_atoms: atoms,
                        quote_backing: p.pool.backing,
                        quote_supply: p.pool.supply,
                        reserve_before: p.commission.reserve,
                        commission: accrual.commission,
                        minted: accrual.minted,
                        cost: accrual.cost,
                        rate_carry: accrual.rate_carry,
                    };
                    if *recorded != expected {
                        return Err(Reject::State);
                    }
                    p.pool = accrual.pool;
                    p.operator = p.operator.checked_add(accrual.minted)?;
                    p.commission.minted = p.commission.minted.checked_add(accrual.minted)?;
                    p.commission.reserve = accrual.reserve;
                    p.commission.rate_carry = accrual.rate_carry;
                    p.funded_rewards = p
                        .funded_rewards
                        .checked_add(u128::from(Units::from_atoms(atoms)?.get()))
                        .ok_or(Reject::Bounds)?;
                    if let Some(book) = monetary.as_mut() {
                        self.economic_sync(book, &mut accounts)?;
                    }
                }
                // H's snapshot is immutable and uses post-reward backing projected through exits.
                if self.is_snapshot(*h) {
                    let effective = h.checked_add(2).ok_or(Reject::Bounds)?;
                    let ids = unassigned_requests
                        .iter()
                        .filter(|(id, r)| {
                            r.pending.units != Units::ZERO && r.requested_height <= *h
                        })
                        .map(|(id, _)| *id)
                        .collect::<Vec<_>>();
                    let entry_ids = unassigned_entries
                        .iter()
                        .filter(|(_, r)| r.accepted_height <= *h)
                        .map(|(id, _)| *id)
                        .collect::<Vec<_>>();
                    // Borrow the retained history unless this historical projection
                    // needs a live-registry or monetary overlay.
                    let mut projection_state = std::borrow::Cow::Borrowed(self);
                    if self.live != live {
                        projection_state.to_mut().live = live.clone();
                    }
                    if monetary.is_some() {
                        let projected = projection_state.to_mut();
                        projected.monetary = monetary.clone();
                        projected.pools = accounts.clone();
                        projected.current = current.clone();
                        projected.height = *h;
                        projected.history = history.clone();
                        projected.schedules = schedules.clone();
                    }
                    {
                        let projected = projection_state.to_mut();
                        projected.requests = ids
                            .iter()
                            .map(|id| Ok((*id, self.request_record(*id)?.ok_or(Reject::State)?)))
                            .collect::<Result<BTreeMap<_, _>>>()?;
                        projected.entries = entry_ids
                            .iter()
                            .map(|id| {
                                Ok((*id, self.entry_record_checked(*id)?.ok_or(Reject::State)?))
                            })
                            .collect::<Result<BTreeMap<_, _>>>()?;
                    }
                    if monetary.is_some() {
                        // Retained requests contain final results; only these unassigned
                        // chronological candidates are made pending for deterministic H replay.
                        for id in &ids {
                            let request = projection_state
                                .to_mut()
                                .requests
                                .get_mut(id)
                                .ok_or(Reject::State)?;
                            request.effective_height = None;
                            if let RequestMode::Move(movement) = &mut request.mode {
                                movement.result = None;
                            }
                        }
                        let candidate = pr01::candidate(
                            &projection_state,
                            &accounts,
                            &current,
                            &entry_ids,
                            &ids,
                            *h,
                        )?;
                        if candidate.powers.is_empty() {
                            halted_no_eligible = true;
                        } else {
                            accounts = candidate.accounts;
                            monetary = Some(candidate.monetary);
                            for (id, expected) in candidate.results {
                                let request_value =
                                    self.request_record(id)?.ok_or(Reject::State)?;
                                let RequestMode::Move(movement) = &request_value.mode else {
                                    return Err(Reject::State);
                                };
                                if movement.result.as_ref() != Some(&expected) {
                                    return Err(Reject::State);
                                }
                                assigned.insert(id, expected.effective_height)?;
                                unassigned_requests.remove(&id);
                            }
                            for id in &candidate.entries.refused {
                                let entry_value =
                                    self.entry_record_checked(*id)?.ok_or(Reject::State)?;
                                let request = &entry_value;
                                let expected = entry::make_result(
                                    *id, request, *h, b.seconds, b.nanos, b.block, None,
                                );
                                if request.result.as_ref() != Some(&expected) {
                                    return Err(Reject::State);
                                }
                                self.economic_activate_entry(
                                    monetary.as_mut().ok_or(Reject::State)?,
                                    &expected,
                                )?;
                                entry_assigned.insert(*id, *h)?;
                                unassigned_entries.remove(id);
                            }
                            for id in &candidate.entries.scheduled {
                                entry_assigned.insert(*id, effective)?;
                                unassigned_entries.remove(id);
                                entry_due.entry(effective).or_default().push(*id);
                            }
                            for id in &candidate.scheduled {
                                assigned.insert(*id, effective)?;
                                unassigned_requests.remove(&*id);
                            }
                            self.economic_sync(
                                monetary.as_ref().ok_or(Reject::State)?,
                                &mut accounts,
                            )?;
                            if schedules
                                .insert(
                                    effective,
                                    Scheduled {
                                        emitted_height: *h,
                                        powers: candidate.powers,
                                        requests: candidate.scheduled,
                                    },
                                )
                                .is_some()
                            {
                                return Err(Reject::State);
                            }
                        }
                    } else {
                        let entries = entry::projection(
                            &projection_state,
                            &accounts,
                            &current,
                            &entry_ids,
                            &ids,
                            *h,
                        )?;
                        if entries.monetary.is_some() {
                            let projected = projection_state.to_mut();
                            projected.monetary = entries.monetary.clone();
                            projected.pools = entries.accounts.clone();
                        }
                        let projection = redelegation::projection(
                            &projection_state,
                            &entries.accounts,
                            &current,
                            &ids,
                            *h,
                        )?;
                        if projection.powers.is_empty() {
                            halted_no_eligible = true;
                        } else {
                            for id in &entries.refused {
                                let entry_value =
                                    self.entry_record_checked(*id)?.ok_or(Reject::State)?;
                                let r = &entry_value;
                                let expected = entry::make_result(
                                    *id, r, *h, b.seconds, b.nanos, b.block, None,
                                );
                                if r.result.as_ref() != Some(&expected) {
                                    return Err(Reject::State);
                                }
                                if let Some(book) = monetary.as_mut() {
                                    self.economic_activate_entry(book, &expected)?;
                                    self.economic_sync(book, &mut accounts)?;
                                }
                                entry_assigned.insert(*id, *h)?;
                                unassigned_entries.remove(id);
                            }
                            for id in &entries.scheduled {
                                entry_assigned.insert(*id, effective)?;
                                unassigned_entries.remove(id);
                                entry_due.entry(effective).or_default().push(*id);
                            }
                            for id in &projection.no_moves {
                                let request_value =
                                    self.request_record(*id)?.ok_or(Reject::State)?;
                                let request = &request_value;
                                let RequestMode::Move(m) = &request.mode else {
                                    return Err(Reject::State);
                                };
                                let expected = redelegation::make_result(
                                    *id,
                                    request,
                                    *h,
                                    b.seconds,
                                    b.nanos,
                                    b.block,
                                    None,
                                    self.config,
                                    self.binding,
                                )?;
                                if m.result.as_ref() != Some(&expected) {
                                    return Err(Reject::State);
                                }
                                assigned.insert(*id, *h)?;
                                unassigned_requests.remove(&*id);
                                if let Some(book) = monetary.as_mut() {
                                    book.release_branches(2)?;
                                }
                            }
                            for id in &projection.scheduled {
                                assigned.insert(*id, effective)?;
                                unassigned_requests.remove(&*id);
                            }
                            let powers = projection.powers;
                            if schedules
                                .insert(
                                    effective,
                                    Scheduled {
                                        emitted_height: *h,
                                        powers,
                                        requests: projection.scheduled,
                                    },
                                )
                                .is_some()
                            {
                                return Err(Reject::State);
                            }
                        }
                    }
                }
                if !self.is_snapshot(*h)
                    && (self.emergency_removal_accepted_at(*h)
                        || self
                            .serious_events
                            .values()
                            .any(|event| event.finalized_height == *h))
                {
                    let mut powers = schedules
                        .values()
                        .next_back()
                        .map_or_else(|| current.clone(), |schedule| schedule.powers.clone());
                    self.exclude_tombstones(&mut powers, *h)?;
                    if powers.is_empty() {
                        halted_no_eligible = true;
                    } else {
                        registry::validate(&powers)?;
                        if schedules
                            .insert(
                                h.checked_add(2).ok_or(Reject::Bounds)?,
                                Scheduled {
                                    emitted_height: *h,
                                    powers,
                                    requests: Vec::new(),
                                },
                            )
                            .is_some()
                        {
                            return Err(Reject::State);
                        }
                    }
                }
                for (id, p) in &mut accounts {
                    self.replay_commission_phase(*id, p, *h, true)?;
                }
                if let Some(book) = monetary.as_mut() {
                    for pool_id in self.pools.keys() {
                        for credit in self
                            .phase_credits(*pool_id, *h, true)?
                            .iter()
                            .filter(|credit| credit.kind == CommissionKind::Reserve)
                        {
                            self.economic_reserve_credit(book, credit)?;
                        }
                    }
                    self.economic_sync(book, &mut accounts)?;
                }
                if let Some(rows) = &self.retained_operations {
                    for id in rows.no_excess_retired_at(*h)? {
                        unassigned_requests.remove(&id);
                    }
                }
                let outstanding = unassigned_entries
                    .len()
                    .checked_add(unassigned_requests.len())
                    .and_then(|n| {
                        n.checked_add(schedules.values().map(|s| s.requests.len()).sum::<usize>())
                    })
                    .and_then(|n| n.checked_add(entry_due.values().map(Vec::len).sum::<usize>()))
                    .ok_or(Reject::Bounds)?;
                if outstanding > MAX_CLAIMS {
                    return Err(Reject::Bounds);
                }
                funded = funded
                    .checked_add(u128::from(Units::from_atoms(gross_atoms)?.get()))
                    .ok_or(Reject::Bounds)?;
            }
        }
        if self.config.retained_history()
            && stop_at_bob.is_none()
            && (retained_subsidy != self.retained_funded_subsidy
                || retained_fees != self.retained_funded_fees)
        {
            return Err(Reject::State);
        }
        if halted_no_eligible != self.halted_no_eligible
            || current != self.current
            || history != self.history
            || schedules != self.schedules
            || time != (self.seconds, self.nanos)
            || replay_authority != self.retained_authority
        {
            return Err(Reject::State);
        }
        for record in self.request_records() {
            let (request_id, request_row) = record?;
            let id = &request_id;
            let r = &request_row;
            let decided = match &r.mode {
                RequestMode::Move(_) if self.config.pr01_h() => assigned.get(*id)?.is_some(),
                _ => r.effective_height.is_some_and(|h| h <= self.height),
            };
            if r.effective_height != assigned.get(*id)?
                || r.finished() != decided
                || (r.realized && !r.finished() && r.pending.units != Units::ZERO)
                || (r.realized
                    && matches!(&r.mode, RequestMode::Move(m)
                    if m.result.as_ref().is_some_and(|lot| lot.quote.is_some()) && self.move_activation(*id)?.is_none()))
            {
                return Err(Reject::State);
            }
        }
        for record in self.entry_history_records() {
            let (entry_id, entry_row) = record?;
            let id = &entry_id;
            let r = &entry_row;
            if r.effective_height != entry_assigned.get(*id)?
                || r.result.is_some() != r.effective_height.is_some_and(|h| h <= self.height)
            {
                return Err(Reject::State);
            }
        }
        let mut actual_funded = 0u128;
        for (id, p) in accounts {
            let actual = &self.pools[&id];
            if p != *actual {
                return Err(Reject::State);
            }
            actual_funded = actual_funded
                .checked_add(actual.funded_rewards)
                .ok_or(Reject::Bounds)?;
        }
        if actual_funded != funded {
            return Err(Reject::State);
        }
        let retained_consumed = self.retained_claims.as_ref().map(|rows| rows.id_rows(b'U'));
        let consumed: Box<dyn Iterator<Item = Result<Id>> + '_> = match retained_consumed {
            Some(rows) => Box::new(rows.map(|row| {
                let (k, _) = row?;
                k[1..].try_into().map_err(|_| Reject::State)
            })),
            None => Box::new(self.consumed.iter().copied().map(Ok)),
        };
        for id in consumed {
            let id = id?;
            if !credit_ids.contains(&id)
                && !self
                    .retained_claims
                    .as_ref()
                    .map(|rows| rows.credit(id))
                    .transpose()?
                    .flatten()
                    .is_some()
                && !self.is_vesting_source(&id)
                && self.entry_record_checked(id)?.is_none()
                && !self.reserve_consumption_known(id)?
            {
                self.entitlement(id)?;
            }
        }
        let mut seen = BTreeSet::new();
        for e in &self.evidence {
            let b = self
                .history_record(e.finalized_height)?
                .ok_or(Reject::State)?;
            if e.identity == [0; 32]
                || !seen.insert((
                    e.identity,
                    if self.config.pr01_h() {
                        e.finalized_height
                    } else {
                        0
                    },
                ))
                || e.finalized_seconds != b.seconds
                || e.finalized_nanos != b.nanos
                || e.offense_nanos >= 1_000_000_000
                || (e.offense_seconds, e.offense_nanos) > (e.finalized_seconds, e.finalized_nanos)
                || e.offense_height < self.config.initial_height
                || e.offense_height > e.finalized_height
                || e.offense_seconds > e.finalized_seconds
            {
                return Err(Reject::State);
            }
        }
        self.validate_serious_evidence()?;
        if monetary.as_ref() != self.monetary.as_ref() {
            return Err(Reject::State);
        }
        Ok((monetary, monetary_snapshots))
    }
}
fn replay_credit(
    p: &mut PoolAccount,
    c: &CommissionCredit,
    selected_minted: Shares,
    retain: bool,
) -> Result<()> {
    match c.kind {
        CommissionKind::Shares => {
            if selected_minted > p.commission.minted
                || c.metadata.units != selected_minted.checked_sub(p.commission.claimed_units)?
            {
                return Err(Reject::State);
            }
            p.commission.claimed_units =
                p.commission.claimed_units.checked_add(c.metadata.units)?;
        }
        CommissionKind::Reserve => {
            if c.metadata.units != p.commission.reserve
                || c.reserve_predecessor != p.commission.reserve_predecessor
            {
                return Err(Reject::State);
            }
            p.commission.reserve_predecessor = p
                .commission
                .reserve_predecessor
                .checked_add(1)
                .ok_or(Reject::Bounds)?;
            p.commission.reserve = p.commission.reserve.checked_sub(c.metadata.units)?;
            p.commission.claimed_reserve =
                p.commission.claimed_reserve.checked_add(c.metadata.units)?;
            p.held = p.held.checked_add(c.metadata.units)?;
        }
    }
    if retain && p.commission.credits.insert(c.identity, c.clone()).is_some() {
        return Err(Reject::State);
    }
    Ok(())
}

fn encode_verdict(b: &mut Vec<u8>, v: &EvidenceVerdict) -> Result<()> {
    b.extend(v.identity);
    b.push(v.category.map(|c| c as u8).unwrap_or(0));
    b.push(v.disposition as u8);
    b.push(u8::from(v.engine_expired));
    u64b(b, v.reference_height);
    u64b(b, v.reference_seconds);
    b.extend(v.reference_nanos.to_le_bytes());
    b.push(u8::from(v.conflicting_height.is_some()));
    if let Some(h) = v.conflicting_height {
        u64b(b, h);
    }
    u64b(b, v.trusted_height);
    b.extend(v.trusted_header);
    b.extend(v.history_digest);
    count(b, v.offenders.len())?;
    for offender in &v.offenders {
        b.extend(offender.consensus);
        u64b(b, offender.power);
        u64b(b, offender.attribution_height);
    }
    Ok(())
}
fn encode_serious_event(b: &mut Vec<u8>, e: &SeriousEventReference) {
    b.extend(e.identity);
    b.extend(e.validator);
    b.extend(e.evidence);
    b.push(e.category as u8);
    u64b(b, e.reference_height);
    u64b(b, e.attribution_height);
    b.extend(e.historical_consensus);
    u64b(b, e.finalized_height);
    b.extend(e.finalized_block);
}
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let n = self.count(maximum)?;
        self.take(n)
    }

    fn category(&mut self) -> Result<Option<EvidenceCategory>> {
        match self.take(1)?[0] {
            0 => Ok(None),
            1 => Ok(Some(EvidenceCategory::DuplicateVote)),
            2 => Ok(Some(EvidenceCategory::AttributableLightClientAttack)),
            _ => Err(Reject::Encoding),
        }
    }
    fn verdict(&mut self) -> Result<EvidenceVerdict> {
        let identity = self.id()?;
        let category = self.category()?;
        let disposition = match self.take(1)?[0] {
            1 => EvidenceDisposition::VerifiedTimely,
            2 => EvidenceDisposition::VerifiedLate,
            3 => EvidenceDisposition::VerifiedNonAttributable,
            4 => EvidenceDisposition::DuplicateAlreadyRecorded,
            _ => return Err(Reject::Encoding),
        };
        let engine_expired = self.boolean()?;
        let reference_height = self.u64()?;
        let reference_seconds = self.u64()?;
        let reference_nanos = self.u32()?;
        let conflicting_height = if self.boolean()? {
            Some(self.u64()?)
        } else {
            None
        };
        let trusted_height = self.u64()?;
        let trusted_header = self.id()?;
        let history_digest = self.id()?;
        let n = self.count(MAX_EVIDENCE_OFFENDERS)?;
        let mut offenders = Vec::with_capacity(n);
        for _ in 0..n {
            offenders.push(EvidenceOffender {
                consensus: self.id()?,
                power: self.u64()?,
                attribution_height: self.u64()?,
            });
        }
        Ok(EvidenceVerdict {
            identity,
            category,
            disposition,
            engine_expired,
            reference_height,
            reference_seconds,
            reference_nanos,
            conflicting_height,
            trusted_height,
            trusted_header,
            history_digest,
            offenders,
        })
    }
    fn serious_event(&mut self) -> Result<SeriousEventReference> {
        let identity = self.id()?;
        let validator = self.id()?;
        let evidence = self.id()?;
        let category = self.category()?.ok_or(Reject::Encoding)?;
        let reference_height = self.u64()?;
        let attribution_height = self.u64()?;
        let historical_consensus = self.id()?;
        let finalized_height = self.u64()?;
        let finalized_block = self.id()?;
        Ok(SeriousEventReference {
            identity,
            validator,
            evidence,
            category,
            reference_height,
            attribution_height,
            historical_consensus,
            finalized_height,
            finalized_block,
        })
    }

    fn economic_debit(&mut self) -> Result<EconomicDebit> {
        let height = self.u64()?;
        let operation_index = self.u32()?;
        let statement = self.id()?;
        let nullifier = self.id()?;
        let second_nullifier = if self.boolean()? {
            Some(self.id()?)
        } else {
            None
        };
        let pool = self.id()?;
        let role = match self.take(1)?[0] {
            1 => Role::SelfBond,
            2 => Role::Delegation,
            _ => return Err(Reject::Encoding),
        };
        let kind = match self.take(1)?[0] {
            1 => EconomicDebitKind::Redeem { domain: self.id()? },
            2 => EconomicDebitKind::RefundEntry { source: self.id()? },
            3 => EconomicDebitKind::Merge,
            4 => EconomicDebitKind::ReserveBranches { count: self.u32()? },
            _ => return Err(Reject::Encoding),
        };
        Ok(EconomicDebit {
            height,
            operation_index,
            statement,
            nullifier,
            second_nullifier,
            pool,
            role,
            kind,
            input_units: self.units()?,
            payout_atoms: self.u64()?,
            carry: self.units()?,
        })
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Reject::Encoding)?;
        let v = self.b.get(self.pos..end).ok_or(Reject::Encoding)?;
        self.pos = end;
        Ok(v)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Reject::Encoding)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| Reject::Encoding)?,
        ))
    }
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(
            self.take(16)?.try_into().map_err(|_| Reject::Encoding)?,
        ))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| Reject::Encoding)?,
        ))
    }
    fn count(&mut self, max: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Reject::Bounds);
        }
        Ok(n)
    }
    fn boolean(&mut self) -> Result<bool> {
        match self.take(1)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Reject::Encoding),
        }
    }
    fn live_candidate(&mut self, continuity: bool) -> Result<LiveCandidate> {
        let pool = self.id()?;
        let operator = self.id()?;
        let consensus = self.id()?;
        let financial_owner =
            cec_nam::note::FieldBytes::new(self.id()?).map_err(|_| Reject::Encoding)?;
        let initial_commission = self.u32()?;
        let commission = self.u32()?;
        let maximum_commission = self.u32()?;
        let sequence = self.u32()?;
        let self_bond_minimum = self.u64()?;
        let metadata = String::from_utf8(
            self.blob(cec_nam::genesis_partition::MAX_METADATA)?
                .to_vec(),
        )
        .map_err(|_| Reject::Encoding)?;
        let paused = self.boolean()?;
        let retired = self.boolean()?;
        let origin = cec_nam::genesis_partition::Registration {
            pool,
            operator,
            consensus,
            financial_owner,
            initial_commission,
            commission,
            maximum_commission,
            self_bond_minimum,
            metadata,
            sequence,
            paused,
            retired,
        };
        let mut row = LiveCandidate {
            consensus: origin.consensus,
            consensus_effective_height: 0,
            financial_key: None,
            retired: origin.retired,
            origin,
            metadata: String::from_utf8(
                self.blob(cec_nam::genesis_partition::MAX_METADATA)?
                    .to_vec(),
            )
            .map_err(|_| Reject::Encoding)?,
            paused: self.boolean()?,
            minimum: self.u64()?,
            sequence: self.u64()?,
            registered_height: self.u64()?,
            accepted_commission: self.u32()?,
            accepted_maximum_commission: self.u32()?,
            commission_effective_height: self.u64()?,
        };
        if continuity {
            row.consensus = self.id()?;
            row.consensus_effective_height = self.u64()?;
            row.financial_key = if self.boolean()? {
                Some(self.id()?)
            } else {
                None
            };
            row.retired = self.boolean()?;
        }
        Ok(row)
    }
    fn units(&mut self) -> Result<Units> {
        Units::decode(self.take(8)?)
    }
    fn shares(&mut self) -> Result<Shares> {
        Shares::decode(self.take(16)?)
    }
    fn metadata(&mut self) -> Result<Metadata> {
        let n = self.count(4096)?;
        Metadata::decode(self.take(n)?)
    }
    fn power(&mut self) -> Result<Power> {
        Ok(Power {
            pool: self.id()?,
            consensus: self.id()?,
            power: self.u64()?,
        })
    }
    fn powers(&mut self) -> Result<Vec<Power>> {
        let n = self.count(32)?;
        let mut values = Vec::with_capacity(n);
        for _ in 0..n {
            values.push(self.power()?);
        }
        registry::validate(&values)?;
        Ok(values)
    }
    fn move_quote(&mut self) -> Result<MoveQuote> {
        Ok(MoveQuote {
            source_backing: self.units()?,
            source_supply: self.units()?,
            destination_backing: self.units()?,
            destination_supply: self.units()?,
            assets: self.units()?,
            destination_units: self.units()?,
            cost: self.units()?,
            residual: self.units()?,
        })
    }
    fn optional_move_quote(&mut self) -> Result<Option<MoveQuote>> {
        if self.boolean()? {
            Ok(Some(self.move_quote()?))
        } else {
            Ok(None)
        }
    }
    fn move_result(&mut self, source: Metadata) -> Result<MoveResult> {
        let key = self.id()?;
        let request = self.id()?;
        let statement = self.id()?;
        let destination = self.id()?;
        let settled_height = self.u64()?;
        let effective_height = self.u64()?;
        let vector = self.id()?;
        let quote = self.optional_move_quote()?;
        let refusal = match self.take(1)?[0] {
            0 => None,
            1 => Some(MoveRefusal::Evidence),
            2 => Some(MoveRefusal::Admission),
            3 => Some(MoveRefusal::Disjoint),
            4 => Some(MoveRefusal::ZeroValue),
            5 => Some(MoveRefusal::Destination),
            _ => return Err(Reject::Encoding),
        };
        if quote.is_some() == refusal.is_some() {
            return Err(Reject::Encoding);
        }
        Ok(MoveResult {
            key,
            request,
            statement,
            source,
            destination,
            settled_height,
            effective_height,
            vector,
            quote,
            refusal,
        })
    }
    fn result(&mut self) -> Result<ExitResult> {
        Ok(ExitResult {
            dimension: match self.take(1)?[0] {
                0 => ExitDimension::Shares,
                1 => ExitDimension::Reserve { result: self.id()? },
                _ => return Err(Reject::Encoding),
            },
            request: self.id()?,
            statement: self.id()?,
            effective_height: self.u64()?,
            effective_seconds: self.u64()?,
            effective_nanos: self.u32()?,
            block: self.id()?,
            quote_backing: self.units()?,
            quote_supply: self.shares()?,
            requested_units: self.shares()?,
            metadata: self.metadata()?,
            liability_deadline: self.u64()?,
        })
    }
}

#[cfg(test)]
mod admission_codec_tests {
    use super::*;

    #[test]
    fn b10_p2_permission_capacity_is_distinct_from_p1() {
        let rows = BTreeMap::from([([1; 32], 2), ([2; 32], 5)]);
        let mut bytes = Vec::new();
        encode_admission_permissions(
            &mut bytes,
            &rows,
            cec_core::pndr_dpos_b10_binding::MAX_ADMISSION_MARKERS,
        )
        .unwrap();
        assert!(
            encode_admission_permissions(
                &mut Vec::new(),
                &rows,
                cec_core::pndr_dpos_b10_p2_binding::MAX_ADMISSION_MARKERS
            )
            .is_err()
        );
        assert!(
            read_admission_permissions(
                &mut Reader { b: &bytes, pos: 0 },
                cec_core::pndr_dpos_b10_p2_binding::MAX_ADMISSION_MARKERS
            )
            .is_err()
        );
        assert_eq!(bytes.len(), 4 + 2 * 40);
    }

    #[test]
    fn b10_p3_permission_capacity_does_not_widen_p1_p2() {
        let rows = (1u8..=8).map(|i| ([i; 32], u64::from(i))).collect();
        let mut bytes = Vec::new();
        encode_admission_permissions(
            &mut bytes,
            &rows,
            cec_core::pndr_dpos_b10_p3_binding::MAX_ADMISSION_MARKERS,
        )
        .unwrap();
        let mut reader = Reader { b: &bytes, pos: 0 };
        assert_eq!(
            read_admission_permissions(
                &mut reader,
                cec_core::pndr_dpos_b10_p3_binding::MAX_ADMISSION_MARKERS
            )
            .unwrap(),
            rows
        );
        for limit in [
            cec_core::pndr_dpos_b10_binding::MAX_ADMISSION_MARKERS,
            cec_core::pndr_dpos_b10_p2_binding::MAX_ADMISSION_MARKERS,
        ] {
            assert!(encode_admission_permissions(&mut Vec::new(), &rows, limit).is_err());
            assert!(read_admission_permissions(&mut Reader { b: &bytes, pos: 0 }, limit).is_err());
        }
    }

    #[test]
    fn b10_permission_rows_are_bounded_canonical_and_complete() {
        let rows = BTreeMap::from([([1; 32], 2), ([2; 32], 5)]);
        let mut bytes = Vec::new();
        encode_admission_permissions(&mut bytes, &rows, 2).unwrap();
        let mut reader = Reader { b: &bytes, pos: 0 };
        assert_eq!(read_admission_permissions(&mut reader, 2).unwrap(), rows);
        assert_eq!(reader.pos, bytes.len());
        for malformed in [
            bytes[..bytes.len() - 1].to_vec(),
            // Duplicate exact IDs and descending IDs are both noncanonical.
            [2u32.to_le_bytes().to_vec(), bytes[4..44].repeat(2)].concat(),
            [
                bytes[..4].to_vec(),
                bytes[44..].to_vec(),
                bytes[4..44].to_vec(),
            ]
            .concat(),
            3u32.to_le_bytes().to_vec(),
        ] {
            assert!(
                read_admission_permissions(
                    &mut Reader {
                        b: &malformed,
                        pos: 0
                    },
                    2
                )
                .is_err()
            );
        }
    }
}

pub(super) fn encode_request_record(id: Id, r: &Request, config: Config) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    b.extend(id);
    b.extend(r.statement);
    match &r.mode {
        RequestMode::Fixed => b.push(0),
        RequestMode::Move(m) => {
            b.push(3);
            b.extend(m.destination);
            if config.removal_history() || config.live_registry() {
                b.extend(m.accepted_operation.to_le_bytes());
            }
        }
        RequestMode::Reserve { result } => {
            b.push(2);
            b.extend(result);
        }
        RequestMode::Target(t) => {
            b.push(1);
            u64b(&mut b, t.height);
            b.extend(t.operation_index.to_le_bytes());
            b.extend(t.quote_backing.encode());
            b.extend(t.quote_supply.encode());
            b.extend(t.retained_units.encode());
            // original_units and withdrawn_units are derived from the
            // authenticated original and retained units, never extra authority.
            u64b(&mut b, t.target_atoms);
            b.extend(t.source);
            bytes(&mut b, &t.original.encode()?)?;
        }
    }
    // NO_EXCESS has no zero private claim or economic exit.
    let pending = match &r.mode {
        RequestMode::Target(t) if t.withdrawn_units == Units::ZERO => t.owner_lock(),
        _ => r.pending.clone(),
    };
    bytes(&mut b, &pending.encode()?)?;
    if let RequestMode::Move(m) = &r.mode {
        b.push(u8::from(m.result.is_some()));
        if let Some(result) = &m.result {
            move_result(&mut b, result);
        }
    }
    u64b(&mut b, r.requested_height);
    u64b(&mut b, r.requested_seconds);
    b.push(u8::from(r.effective_height.is_some()));
    if let Some(h) = r.effective_height {
        u64b(&mut b, h);
    }
    b.push(u8::from(r.result.is_some()));
    if let Some(v) = &r.result {
        result(&mut b, v)?;
    }
    b.push(u8::from(r.realized));

    Ok(b)
}
pub(super) fn encode_entry_record(
    source: Id,
    r: &entry::EntryRecord,
    config: Config,
) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    b.extend(source);
    b.extend(r.statement);
    bytes(&mut b, &r.pending.encode()?)?;
    u64b(&mut b, r.accepted_height);
    if config.retirement() || config.removal_history() || config.live_registry() {
        b.extend(r.accepted_operation.to_le_bytes());
    }
    for height in [r.effective_height, r.realized_height, r.refunded_height] {
        b.push(u8::from(height.is_some()));
        if let Some(h) = height {
            u64b(&mut b, h);
        }
    }
    b.push(u8::from(r.result.is_some()));
    if let Some(result) = &r.result {
        u64b(&mut b, result.effective_height);
        u64b(&mut b, result.effective_seconds);
        b.extend(result.effective_nanos.to_le_bytes());
        b.extend(result.block);
        b.push(u8::from(result.quote.is_some()));
        if let Some(q) = &result.quote {
            for u in [q.backing, q.supply, q.units, q.cost, q.residual] {
                b.extend(u.encode());
            }
        }
    }

    Ok(b)
}
fn read_request_record(r: &mut Reader<'_>, config: Config) -> Result<(Id, Request)> {
    let id = r.id()?;
    let statement = r.id()?;
    let mut mode = match r.take(1)?[0] {
        0 => RequestMode::Fixed,
        3 => RequestMode::Move(redelegation::MoveRecord {
            destination: r.id()?,
            accepted_operation: if config.removal_history() || config.live_registry() {
                r.u32()?
            } else {
                0
            },
            result: None,
        }),
        2 => RequestMode::Reserve { result: r.id()? },
        1 => {
            let height = r.u64()?;
            let operation_index = r.u32()?;
            let quote_backing = r.units()?;
            let quote_supply = r.shares()?;
            let retained_units = r.shares()?;
            let target_atoms = r.u64()?;
            let source = r.id()?;
            let original = r.metadata()?;
            RequestMode::Target(TargetSelection {
                height,
                operation_index,
                quote_backing,
                quote_supply,
                original_units: original.units,
                withdrawn_units: original.units.checked_sub(retained_units)?,
                retained_units,
                target_atoms,
                source,
                original,
            })
        }
        _ => return Err(Reject::Encoding),
    };
    let encoded_pending = r.metadata()?;
    let pending = match &mode {
        RequestMode::Target(t) if t.withdrawn_units == Units::ZERO => {
            if encoded_pending != t.owner_lock() {
                return Err(Reject::Encoding);
            }
            t.pending()?
        }
        _ => encoded_pending,
    };
    if let RequestMode::Move(m) = &mut mode {
        m.result = if r.boolean()? {
            Some(r.move_result(pending.clone())?)
        } else {
            None
        };
    }
    let requested_height = r.u64()?;
    let requested_seconds = r.u64()?;
    let effective_height = if r.boolean()? { Some(r.u64()?) } else { None };
    let result = if r.boolean()? {
        Some(r.result()?)
    } else {
        None
    };
    let realized = r.boolean()?;
    Ok((
        id,
        Request {
            mode,
            statement,
            pending,
            requested_height,
            requested_seconds,
            effective_height,
            result,
            realized,
        },
    ))
}
fn read_entry_record(r: &mut Reader<'_>, config: Config) -> Result<(Id, entry::EntryRecord)> {
    let source = r.id()?;
    let statement = r.id()?;
    let pending = r.metadata()?;
    let accepted_height = r.u64()?;
    let accepted_operation =
        if config.retirement() || config.removal_history() || config.live_registry() {
            r.u32()?
        } else {
            0
        };
    let effective_height = if r.boolean()? { Some(r.u64()?) } else { None };
    let realized_height = if r.boolean()? { Some(r.u64()?) } else { None };
    let refunded_height = if r.boolean()? { Some(r.u64()?) } else { None };
    let result = if r.boolean()? {
        Some(EntryResult {
            source,
            statement,
            pending: pending.clone(),
            accepted_height,
            effective_height: r.u64()?,
            effective_seconds: r.u64()?,
            effective_nanos: r.u32()?,
            block: r.id()?,
            quote: if r.boolean()? {
                Some(EntryQuote {
                    backing: r.units()?,
                    supply: r.units()?,
                    units: r.units()?,
                    cost: r.units()?,
                    residual: r.units()?,
                })
            } else {
                None
            },
        })
    } else {
        None
    };
    Ok((
        source,
        entry::EntryRecord {
            statement,
            pending,
            accepted_height,
            accepted_operation,
            effective_height,
            result,
            realized_height,
            refunded_height,
        },
    ))
}
pub(super) fn decode_request_record(bytes: &[u8], config: Config) -> Result<(Id, Request)> {
    let mut r = Reader { b: bytes, pos: 0 };
    let row = read_request_record(&mut r, config)?;
    if r.pos != bytes.len() {
        return Err(Reject::Encoding);
    }
    Ok(row)
}
pub(super) fn decode_entry_record(
    bytes: &[u8],
    config: Config,
) -> Result<(Id, entry::EntryRecord)> {
    let mut r = Reader { b: bytes, pos: 0 };
    let row = read_entry_record(&mut r, config)?;
    if r.pos != bytes.len() {
        return Err(Reject::Encoding);
    }
    Ok(row)
}

pub(super) fn economic_debit_record_bytes(debit: &EconomicDebit) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode_economic_debit(&mut bytes, debit);
    bytes
}
pub(super) fn decode_economic_debit_record(bytes: &[u8]) -> Result<EconomicDebit> {
    let mut r = Reader { b: bytes, pos: 0 };
    let debit = r.economic_debit()?;
    if r.pos != bytes.len() {
        return Err(Reject::Encoding);
    }
    Ok(debit)
}

pub(super) fn encode_live_candidate_record(row: &LiveCandidate) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    live_candidate(&mut bytes, row, true)?;
    Ok(bytes)
}
pub(super) fn decode_live_candidate_record(bytes: &[u8]) -> Result<LiveCandidate> {
    let mut r = Reader { b: bytes, pos: 0 };
    let row = r.live_candidate(true)?;
    if r.pos != bytes.len() {
        return Err(Reject::Encoding);
    }
    Ok(row)
}

pub(super) fn encode_evidence_record(
    observed: &ObservedEvidence,
    verdict: &FinalizedEvidenceVerdict,
) -> Result<Vec<u8>> {
    if observed.identity != verdict.verdict.identity
        || observed.finalized_height != verdict.finalized_height
    {
        return Err(Reject::Context);
    }
    let mut raw = b"DPEVROW2".to_vec();
    raw.extend(observed.identity);
    raw.push(u8::from(observed.validator.is_some()));
    if let Some(validator) = observed.validator {
        raw.extend(validator);
    }
    for value in [
        observed.offense_height,
        observed.offense_seconds,
        observed.finalized_height,
        observed.finalized_seconds,
    ] {
        raw.extend(value.to_le_bytes());
    }
    for value in [
        observed.offense_nanos,
        observed.finalized_nanos,
        observed.kind,
    ] {
        raw.extend(value.to_le_bytes());
    }
    encode_verdict(&mut raw, &verdict.verdict)?;
    Ok(raw)
}
pub(super) fn decode_evidence_record(
    raw: &[u8],
) -> Result<(ObservedEvidence, FinalizedEvidenceVerdict)> {
    if raw.len() > 16384 {
        return Err(Reject::Bounds);
    }
    let mut r = Reader { b: raw, pos: 0 };
    if r.take(8)? != b"DPEVROW2" {
        return Err(Reject::Encoding);
    }
    let identity = r.id()?;
    let validator = if r.boolean()? { Some(r.id()?) } else { None };
    let observed = ObservedEvidence {
        identity,
        validator,
        offense_height: r.u64()?,
        offense_seconds: r.u64()?,
        finalized_height: r.u64()?,
        finalized_seconds: r.u64()?,
        offense_nanos: r.u32()?,
        finalized_nanos: r.u32()?,
        kind: r.u32()?,
    };
    let verdict = FinalizedEvidenceVerdict {
        finalized_height: observed.finalized_height,
        verdict: r.verdict()?,
    };
    if r.pos != raw.len() || observed.identity != verdict.verdict.identity {
        return Err(Reject::Encoding);
    }
    Ok((observed, verdict))
}
