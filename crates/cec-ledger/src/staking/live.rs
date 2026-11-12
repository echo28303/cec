//! Authenticated current candidate population, seeded once by immutable genesis.
//! Receipts retain exact signed/funded candidates; they never create stake.
use super::*;
use cec_nam::{
    dpos::admin::{CheckedControl, Context, ControlAction, ControlRequest},
    genesis_partition::Registration,
    operation::{Candidate, Kind},
};

pub const MAX_LIVE_POOLS: usize = 128;
pub const MAX_CONTROLS: usize = 64;
pub const LIVE_MAX_HEIGHT: u64 = 128;
/// Closed offline application capability. No native membership/financial grant.
// Accepted 977cc275 B02-F1 source closure, independently length-framed and SHA256
// derived before B03. Retained objects keep that meaning; B03 never migrates them.
pub fn live_registry_profile() -> Id {
    [
        7, 221, 115, 232, 112, 150, 172, 178, 94, 249, 243, 255, 157, 134, 71, 69, 17, 189, 50,
        100, 198, 242, 65, 160, 232, 236, 107, 198, 212, 123, 118, 71,
    ]
}

/// Closed current B03 capability: no public admission or administrator replacement.
pub fn authority_continuity_profile() -> Id {
    static PROFILE: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| digest(b"CEC/DPoS/B03/authority-continuity/v1", &[
        &s07_profile(),
        b"12000ms;five-block-epochs;128-blocks;32-stable-financial-slots;32-active;64-total-controls;192-native-keys;original-admin-only;D03-no-replacement;D02-permanent-decrease;H+2;all-old-all-target",
        include_bytes!("live.rs"), include_bytes!("registry.rs"), include_bytes!("codec.rs"),
        include_bytes!("scheduler.rs"), include_bytes!("entry.rs"), include_bytes!("mod.rs"),
        include_bytes!("rewards.rs"), include_bytes!("../../../cec-nam/src/dpos/admin_control.rs"),
        include_bytes!("../../../cec-core/src/handover.rs"), include_bytes!("../../../cec-core/src/handover_limits.rs"),
    ]))
}

#[derive(Clone, PartialEq, Eq)]
pub struct LiveCandidate {
    pub origin: Registration,
    pub metadata: String,
    /// Accepted voluntary predicate. Effective power remains in authority history.
    pub paused: bool,
    pub minimum: u64,
    pub sequence: u64,
    pub registered_height: u64,
    /// Latest accepted commitment, including a pending prospective reduction.
    pub accepted_commission: u32,
    pub accepted_maximum_commission: u32,
    /// Last pricing edit's E; zero means immutable registration terms only.
    pub commission_effective_height: u64,
    /// B03 current accepted key; immutable origin remains unchanged.
    pub consensus: Id,
    /// Last successor's prospective E. A new rotation cannot overwrite it.
    pub consensus_effective_height: u64,
    /// Explicit financial-protocol key, never financial_owner FieldBytes.
    pub financial_key: Option<Id>,
    /// Permanent voluntary retirement; Return cannot clear it.
    pub retired: bool,
}
impl LiveCandidate {
    pub(super) fn from_origin(origin: Registration, registered_height: u64) -> Self {
        Self {
            metadata: origin.metadata.clone(),
            paused: origin.paused,
            minimum: origin.self_bond_minimum,
            sequence: 0,
            registered_height,
            accepted_commission: origin.commission,
            accepted_maximum_commission: origin.maximum_commission,
            commission_effective_height: 0,
            consensus: origin.consensus,
            consensus_effective_height: 0,
            financial_key: None,
            retired: origin.retired,
            origin,
        }
    }
    pub(super) fn accept_commission(
        &mut self,
        current: u32,
        maximum: u32,
        accepted: u64,
        effective: u64,
    ) -> Result<()> {
        if accepted < self.commission_effective_height {
            return Err(Reject::Conflict);
        }
        if current > self.accepted_commission
            || maximum > self.accepted_maximum_commission
            || current > self.origin.initial_commission
            || current > maximum
            || maximum > cec_nam::genesis_partition::COMMISSION_SCALE
            || effective <= accepted
        {
            return Err(Reject::Authorization);
        }
        self.accepted_commission = current;
        self.accepted_maximum_commission = maximum;
        self.commission_effective_height = effective;
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct ControlReceipt {
    pub candidate: Vec<u8>,
    pub accepted_height: u64,
    pub accepted_operation: u32,
}
impl ControlReceipt {
    pub fn request(&self) -> Result<ControlRequest> {
        control_request(&Candidate::decode(&self.candidate).map_err(|_| Reject::Encoding)?)
    }
}
fn control_request(candidate: &Candidate) -> Result<ControlRequest> {
    let Kind::DposAdmin { statement } = &candidate.body.kind else {
        return Err(Reject::Context);
    };
    ControlRequest::decode(statement).map_err(|_| Reject::Encoding)
}
impl State {
    pub(super) fn genesis_registry(&self) -> BTreeMap<Id, LiveCandidate> {
        self.genesis
            .partition()
            .pools()
            .iter()
            .map(|p| {
                (p.registration.pool, {
                    let mut row = LiveCandidate::from_origin(
                        p.registration.clone(),
                        self.config.initial_height - 1,
                    );
                    row.minimum = row.minimum.max(self.config.protocol_minimum);
                    row
                })
            })
            .collect()
    }
    pub fn candidate(&self, pool: Id) -> Option<&LiveCandidate> {
        self.live.get(&pool)
    }
    pub fn candidates(&self) -> impl Iterator<Item = (&Id, &LiveCandidate)> {
        self.live.iter()
    }
    pub fn registration(&self, pool: Id) -> Result<&Registration> {
        Ok(&self.live.get(&pool).ok_or(Reject::Context)?.origin)
    }
    pub fn control_receipt(&self, id: Id) -> Option<&ControlReceipt> {
        self.controls.get(&id)
    }
    pub fn control_receipts(&self) -> impl Iterator<Item = (&Id, &ControlReceipt)> {
        self.controls.iter()
    }
    pub(super) fn new_live_account(&self, r: &Registration) -> Result<PoolAccount> {
        Ok(PoolAccount {
            cohort: digest(
                b"CEC/DPoS/live-registration-cohort/v1",
                &[&self.binding, &r.pool],
            ),
            consensus: r.consensus,
            minimum: r.self_bond_minimum.max(self.config.protocol_minimum),
            initial_assets: Units::ZERO,
            pool: Pool::new(Units::ZERO, Units::ZERO)?,
            operator: Shares::ZERO,
            delegation: Shares::ZERO,
            commission: rewards::Commission::default(),
            held: Units::ZERO,
            paid_native: 0,
            paid_by_height: BTreeMap::new(),
            funded_rewards: 0,
            funded_deposits: 0,
            unbonded: Units::ZERO,
            completion_carries: [0; 2],
        })
    }
    fn control_base_context(&self, request: &ControlRequest) -> Result<()> {
        if !self.config.live_registry()
            || request.context.network != self.genesis.allocations().bootstrap().network
            || request.context.genesis != self.genesis.artifact_identity()
            || request.context.state_binding != self.binding
            || request.nam_context != self.genesis.context().identity()
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
    fn apply_control_row(
        &self,
        rows: &mut BTreeMap<Id, LiveCandidate>,
        request: &ControlRequest,
        height: u64,
    ) -> Result<()> {
        match &request.action {
            ControlAction::Register {
                registration: r, ..
            } => {
                if rows.len() >= MAX_LIVE_POOLS
                    || rows.contains_key(&r.pool)
                    || r.self_bond_minimum < self.config.protocol_minimum
                    || rows.values().any(|row| {
                        [
                            row.origin.operator,
                            row.origin.consensus,
                            row.consensus,
                            row.financial_key.unwrap_or([0; 32]),
                        ]
                        .iter()
                        .any(|key| *key == r.operator || *key == r.consensus)
                    })
                    || self
                        .used_consensus_before(request)
                        .contains_key(&r.operator)
                    || self
                        .used_consensus_before(request)
                        .contains_key(&r.consensus)
                    || self.rotation.as_ref().is_some_and(|old| {
                        old.request.new_key == r.operator || old.request.new_key == r.consensus
                    })
                {
                    return Err(Reject::Authorization);
                }
                let mut row = LiveCandidate::from_origin(r.clone(), height);
                row.sequence = request.sequence;
                rows.insert(r.pool, row);
            }
            action => {
                if request.continuity_action() && !self.config.authority_continuity() {
                    return Err(Reject::Authorization);
                }
                if let ControlAction::FinancialEnroll { financial_key, .. } = action {
                    if self.genesis.partition().pools().len()
                        + rows.values().filter(|r| r.financial_key.is_some()).count()
                        >= cec_core::handover::Capacity::DposB03Local.max_slots()
                        || self
                            .genesis
                            .partition()
                            .pools()
                            .iter()
                            .any(|p| p.registration.pool == request.pool)
                        || rows.values().any(|r| {
                            r.financial_key == Some(*financial_key)
                                || r.origin.operator == *financial_key
                                || r.origin.consensus == *financial_key
                                || r.consensus == *financial_key
                        })
                        || self
                            .used_consensus_before(request)
                            .contains_key(financial_key)
                    {
                        return Err(Reject::Authorization);
                    }
                }
                if let ControlAction::RotateConsensus { new_key, .. } = action {
                    if rows.values().any(|r| {
                        r.origin.operator == *new_key
                            || r.origin.consensus == *new_key
                            || r.consensus == *new_key
                            || r.financial_key == Some(*new_key)
                    }) || self.used_consensus_before(request).contains_key(new_key)
                    {
                        return Err(Reject::Authorization);
                    }
                }
                let row = rows.get_mut(&request.pool).ok_or(Reject::Context)?;
                match action {
                    ControlAction::FinancialEnroll { financial_key, .. } => {
                        if row.financial_key.is_some() || row.retired {
                            return Err(Reject::Authorization);
                        }
                        row.financial_key = Some(*financial_key);
                    }
                    ControlAction::RotateConsensus {
                        old_key, new_key, ..
                    } => {
                        if *old_key != row.consensus
                            || row.retired
                            || height < row.consensus_effective_height
                            || self.excluded_at(request.pool, height)
                            || !self
                                .authority_at(height)?
                                .iter()
                                .any(|p| p.pool == request.pool && p.consensus == *old_key)
                        {
                            return Err(Reject::Authorization);
                        }
                        let e = self
                            .routine_snapshot_including(height)?
                            .checked_add(2)
                            .ok_or(Reject::Bounds)?;
                        if e > self.config.initial_height + self.max_native_height() - 1 {
                            return Err(Reject::Bounds);
                        }
                        row.consensus = *new_key;
                        row.consensus_effective_height = e;
                    }
                    ControlAction::Retire => {
                        if row.retired {
                            return Err(Reject::Authorization);
                        }
                        row.retired = true;
                    }
                    ControlAction::Metadata { metadata } => row.metadata = metadata.clone(),
                    ControlAction::Pause => row.paused = true,
                    // Only this one predicate changes. Retirement/evidence history stays intact.
                    ControlAction::Return => row.paused = false,
                    ControlAction::HigherMinimum { minimum } => {
                        if *minimum < row.minimum || *minimum < self.config.protocol_minimum {
                            return Err(Reject::Authorization);
                        }
                        row.minimum = *minimum;
                    }
                    ControlAction::Commission { current, maximum } => {
                        let effective = self
                            .routine_snapshot_including(height)?
                            .checked_add(2)
                            .ok_or(Reject::Bounds)?;
                        // Reserve a prospective coordinate inside this closed domain.
                        if effective
                            > self
                                .config
                                .initial_height
                                .checked_add(self.max_native_height() - 1)
                                .ok_or(Reject::Bounds)?
                        {
                            return Err(Reject::Bounds);
                        }
                        row.accept_commission(*current, *maximum, height, effective)?;
                    }
                    ControlAction::Register { .. } => unreachable!(),
                }
                row.sequence = request.sequence;
            }
        }
        Ok(())
    }
    /// Chronological reconstruction never consults today's mutable metadata for
    /// an earlier cut. Funding is checked by the common ledger's exact replay.
    pub(super) fn registry_at(&self, height: u64) -> Result<BTreeMap<Id, LiveCandidate>> {
        let mut rows = self.genesis_registry();
        if !self.config.live_registry() {
            if !self.controls.is_empty() {
                return Err(Reject::Context);
            }
            return Ok(rows);
        }
        if self.controls.len() > MAX_CONTROLS {
            return Err(Reject::Bounds);
        }
        let mut controls = self.controls.iter().collect::<Vec<_>>();
        controls.sort_by_key(|(_, r)| (r.accepted_height, r.accepted_operation));
        let mut positions = BTreeSet::new();
        let mut requests = BTreeSet::new();
        let mut context = None;
        for (id, receipt) in controls {
            if receipt.accepted_height > height {
                continue;
            }
            if receipt.accepted_height < self.config.initial_height
                || (!self.blocks.contains_key(&receipt.accepted_height)
                    && !(self.in_progress.is_some() && receipt.accepted_height == self.height))
                || !positions.insert((receipt.accepted_height, receipt.accepted_operation))
            {
                return Err(Reject::Context);
            }
            let candidate = Candidate::decode(&receipt.candidate).map_err(|_| Reject::Encoding)?;
            let request = control_request(&candidate)?;
            self.control_base_context(&request)?;
            if context.is_some_and(|c| c != request.context)
                || !requests.insert((request.pool, request.request_id))
                || candidate.identity().map_err(|_| Reject::Encoding)? != *id
            {
                return Err(Reject::Context);
            }
            context = Some(request.context);
            let original = rows.get(&request.pool);
            let sequence = original
                .map_or(Some(1), |r| r.sequence.checked_add(1))
                .ok_or(Reject::Bounds)?;
            request
                .verify_candidate(
                    &candidate,
                    request.context,
                    original.map(|r| &r.origin),
                    sequence,
                )
                .map_err(|_| Reject::Authorization)?;
            self.apply_control_row(&mut rows, &request, receipt.accepted_height)?;
        }
        Ok(rows)
    }
    pub(super) fn validate_live_registry(&self) -> Result<()> {
        if self.config.live_registry() && self.live.len() > MAX_LIVE_POOLS {
            return Err(Reject::Bounds);
        }
        if self.controls.values().any(|r| {
            r.accepted_height > self.height
                || r.accepted_height < self.config.initial_height
                || (!self.blocks.contains_key(&r.accepted_height)
                    && !(self.in_progress.is_some() && r.accepted_height == self.height))
        }) {
            return Err(Reject::State);
        }
        if self.live != self.registry_at(self.height)? || self.live.keys().ne(self.pools.keys()) {
            return Err(Reject::State);
        }
        Ok(())
    }
    pub fn check_live_control(
        &self,
        candidate: &Candidate,
        expected: Context,
    ) -> Result<CheckedControl> {
        let request = control_request(candidate)?;
        self.control_base_context(&request)?;
        // Exact retained retries preserve the original accepted coordinate and
        // signatures. They never consume a fresh sequence or create another duty.
        if self.config.authority_continuity() {
            let id = candidate.identity().map_err(|_| Reject::Encoding)?;
            if let Some(receipt) = self.controls.get(&id) {
                if receipt.candidate != candidate.encode().map_err(|_| Reject::Encoding)? {
                    return Err(Reject::Conflict);
                }
                let original = if matches!(request.action, ControlAction::Register { .. }) {
                    None
                } else {
                    Some(self.registration(request.pool)?)
                };
                return request
                    .verify_candidate(candidate, expected, original, request.sequence)
                    .map_err(|_| Reject::Authorization);
            }
        }
        if self.halted_no_eligible || self.controls.len() >= MAX_CONTROLS {
            return Err(Reject::Bounds);
        }
        if self.controls.values().any(|r| {
            r.request()
                .is_ok_and(|r| r.pool == request.pool && r.request_id == request.request_id)
        }) {
            return Err(Reject::Conflict);
        }
        let original = self.live.get(&request.pool);
        let sequence = original
            .map_or(Some(1), |r| r.sequence.checked_add(1))
            .ok_or(Reject::Bounds)?;
        let checked = request
            .verify_candidate(candidate, expected, original.map(|r| &r.origin), sequence)
            .map_err(|_| Reject::Authorization)?;
        let mut rows = self.live.clone();
        let accepted_height = self
            .height
            .checked_add(u64::from(self.in_progress.is_none()))
            .ok_or(Reject::Bounds)?;
        self.apply_control_row(&mut rows, &request, accepted_height)?;
        Ok(checked)
    }
    pub(crate) fn accept_live_control(
        &mut self,
        candidate: &Candidate,
        checked: &CheckedControl,
        position: u32,
    ) -> Result<()> {
        if self.in_progress.is_none()
            || checked.candidate_identity() != candidate.identity().map_err(|_| Reject::Encoding)?
        {
            return Err(Reject::Context);
        }
        let checked = self.check_live_control(candidate, checked.request().context)?;
        if self.config.authority_continuity()
            && self.controls.contains_key(&checked.candidate_identity())
        {
            return Ok(());
        }
        let request = checked.request();
        let mut next = self.clone();
        if let ControlAction::Register { registration, .. } = &request.action {
            next.pools
                .insert(registration.pool, next.new_live_account(registration)?);
            next.reserved_slots = next.reserved_slots.checked_add(16).ok_or(Reject::Bounds)?;
        }
        let mut rows = next.live.clone();
        next.apply_control_row(&mut rows, request, next.height)?;
        next.live = rows;
        next.pools
            .get_mut(&request.pool)
            .ok_or(Reject::State)?
            .minimum = next.live[&request.pool].minimum;
        next.controls.insert(
            checked.candidate_identity(),
            ControlReceipt {
                candidate: candidate.encode().map_err(|_| Reject::Encoding)?,
                accepted_height: next.height,
                accepted_operation: position,
            },
        );
        next.validate_live_registry()?;
        next.maximum_encoded_bytes()?;
        next.check_completion_horizon(0)?;
        *self = next;
        Ok(())
    }
}

impl State {
    fn used_consensus_before(&self, request: &ControlRequest) -> BTreeMap<Id, Id> {
        let mut result = self
            .genesis
            .partition()
            .pools()
            .iter()
            .map(|p| (p.registration.consensus, p.registration.pool))
            .collect::<BTreeMap<_, _>>();
        // Per-pool sequence gives canonical order for that pool. Cross-pool
        // accepted ordering is supplied by retained receipt coordinates.
        let current = self
            .controls
            .values()
            .find(|r| r.request().is_ok_and(|r| r == *request));
        let position = current.map(|r| (r.accepted_height, r.accepted_operation));
        for r in self
            .controls
            .values()
            .filter(|r| position.is_none_or(|p| (r.accepted_height, r.accepted_operation) < p))
        {
            if let Ok(c) = r.request() {
                match c.action {
                    ControlAction::Register { registration, .. } => {
                        result.insert(registration.consensus, c.pool);
                    }
                    ControlAction::RotateConsensus { new_key, .. } => {
                        result.insert(new_key, c.pool);
                    }
                    _ => (),
                }
            }
        }
        result
    }
    /// Ordered immutable financial slots at one historical authority coordinate.
    /// Genesis keys must be supplied in the authenticated descriptor order.
    pub fn financial_mapping(&self, genesis: &[(Id, Id)], height: u64) -> Result<Vec<(Id, Id)>> {
        if !self.config.authority_continuity()
            || genesis.len() != self.genesis.partition().pools().len()
        {
            return Err(Reject::Context);
        }
        let mut pools = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (pool, key) in genesis {
            if !self
                .genesis
                .partition()
                .pools()
                .iter()
                .any(|p| p.registration.pool == *pool)
                || !pools.insert(*pool)
                || !keys.insert(*key)
                || *key == [0; 32]
                || self
                    .live
                    .values()
                    .any(|r| r.origin.operator == *key || r.origin.consensus == *key)
            {
                return Err(Reject::Context);
            }
        }
        let mut result = genesis.to_vec();
        let mut controls = self
            .controls
            .values()
            .filter(|r| r.accepted_height <= height)
            .collect::<Vec<_>>();
        controls.sort_by_key(|r| (r.accepted_height, r.accepted_operation));
        for receipt in controls {
            let request = receipt.request()?;
            if let ControlAction::FinancialEnroll { financial_key, .. } = request.action {
                if !pools.insert(request.pool) || !keys.insert(financial_key) {
                    return Err(Reject::Authorization);
                }
                result.push((request.pool, financial_key));
            }
        }
        if result.len() > cec_core::handover::Capacity::DposB03Local.max_slots() {
            return Err(Reject::Bounds);
        }
        Ok(result)
    }
    /// All authorized successor requests in their canonical administration order.
    pub fn consensus_history(&self, pool: Id) -> Result<Vec<(Id, Id, u64, u64, u64, Id)>> {
        let mut receipts = self.controls.values().collect::<Vec<_>>();
        receipts.sort_by_key(|r| (r.accepted_height, r.accepted_operation));
        let mut result = Vec::new();
        for receipt in receipts {
            let request = receipt.request()?;
            if request.pool != pool {
                continue;
            }
            if let ControlAction::RotateConsensus {
                old_key, new_key, ..
            } = request.action
            {
                let h = self.routine_snapshot_including(receipt.accepted_height)?;
                result.push((
                    old_key,
                    new_key,
                    receipt.accepted_height,
                    h,
                    h.checked_add(2).ok_or(Reject::Bounds)?,
                    request.identity().map_err(|_| Reject::Encoding)?,
                ));
            }
        }
        Ok(result)
    }
}
