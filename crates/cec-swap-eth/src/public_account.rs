//! Dedicated EOA nonce and fee ledger. Latest mining and finalized charging are
//! separate: a provisional receipt releases cash reservation, never fee authority.
use crate::public_evidence::{ReceiptCertificate, SEPOLIA};
use crate::{Address, Hash, NonceBook, TransactionPlan, code_hash, digest};
#[cfg(test)]
use cec_swap_core::public_policy::{ACTION_FEE, GAS};
use cec_swap_core::{
    Error, Result,
    adapter::Action,
    public_policy::{EXTRA_RESERVE, MAX_FEE_PER_GAS, MAX_PRIORITY_FEE, PolicyVersion, ROLE_FEE},
    terms::Role,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub fn action_index(a: Action) -> Result<usize> {
    match a {
        Action::FundExternal => Ok(0),
        Action::ClaimExternal => Ok(1),
        Action::RefundExternal => Ok(2),
        Action::WithdrawExternal { .. } => Ok(3),
        _ => Err(Error::State),
    }
}
pub fn gas_cost(p: &TransactionPlan) -> Result<u128> {
    (p.gas as u128).checked_mul(p.max_fee).ok_or(Error::Fee)
}
pub fn initial_fees(
    base: u128,
    rewards: [u128; 5],
    gas: u64,
    action: Action,
) -> Result<(u128, u128)> {
    initial_fees_for(PolicyVersion::V1, base, rewards, gas, action)
}
pub fn initial_fees_for(
    version: PolicyVersion,
    base: u128,
    mut rewards: [u128; 5],
    gas: u64,
    action: Action,
) -> Result<(u128, u128)> {
    rewards.sort();
    let priority = rewards[2].max(1_000_000_000);
    let max = base
        .checked_mul(2)
        .and_then(|n| n.checked_add(priority))
        .ok_or(Error::Fee)?;
    if priority > MAX_PRIORITY_FEE
        || max > MAX_FEE_PER_GAS
        || (gas as u128).checked_mul(max).ok_or(Error::Fee)?
            > version.action_fee()[action_index(action)?]
    {
        return Err(Error::Fee);
    }
    Ok((max, priority))
}
pub fn gas_limit(action: Action, estimate: Option<u64>) -> Result<u64> {
    gas_limit_for(PolicyVersion::V1, action, estimate)
}
pub fn gas_limit_for(version: PolicyVersion, action: Action, estimate: Option<u64>) -> Result<u64> {
    let i = action_index(action)?;
    let caps = version.gas();
    if i == 1 || i == 3 {
        return Ok(caps[i]);
    }
    let gas = estimate
        .ok_or(Error::Fee)?
        .checked_mul(6)
        .and_then(|n| n.checked_add(4))
        .ok_or(Error::Fee)?
        / 5;
    if gas == 0 || gas > caps[i] {
        return Err(Error::Fee);
    }
    Ok(gas)
}
pub fn remaining_budget(a: Action) -> Result<u128> {
    remaining_budget_for(PolicyVersion::V1, a)
}
pub fn remaining_budget_for(version: PolicyVersion, a: Action) -> Result<u128> {
    let fees = version.action_fee();
    match a {
        Action::FundExternal => fees[1].max(fees[2]).checked_add(fees[3]).ok_or(Error::Fee),
        Action::ClaimExternal | Action::RefundExternal => Ok(fees[3]),
        Action::WithdrawExternal { .. } => Ok(0),
        _ => Err(Error::State),
    }
}

/// No Debug: calldata and signed versions may contain a possible first reveal.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicPreparation {
    pub intent: Hash,
    pub action: Action,
    pub plan: TransactionPlan,
    pub input: Vec<u8>,
    pub signed: Option<Vec<u8>>,
    pub replacement_of: Option<Hash>,
    pub created_at: u64,
    pub last_replacement_at: u64,
    pub broadcast_attempts: u32,
    pub possible_exposure: bool,
    pub retirement: bool,
    pub receipt: Option<ReceiptCertificate>,
    #[serde(default)]
    pub historical_receipts: Vec<ReceiptCertificate>,
    pub finalized: bool,
}
impl PublicPreparation {
    pub fn transaction(&self) -> Option<Hash> {
        self.signed.as_ref().map(|b| code_hash(b))
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicAccount {
    pub address: Address,
    pub role: Role,
    pub agreement: Hash,
    #[serde(default, skip_serializing_if = "policy_is_v1")]
    pub policy_version: PolicyVersion,
    pub origin_nonce: u64,
    pub nonces: NonceBook,
    pub prepared: BTreeMap<String, PublicPreparation>,
    pub latest_nonce: u64,
    pub finalized_nonce: u64,
    pub pending_nonce: u64,
    pub frozen: bool,
    pub initialized: bool,
}
fn policy_is_v1(version: &PolicyVersion) -> bool {
    *version == PolicyVersion::V1
}
impl PublicAccount {
    pub fn initialize(
        address: Address,
        role: Role,
        agreement: Hash,
        l: u64,
        f: u64,
        p: u64,
        code_empty: bool,
        pool_empty: bool,
        latest_balance: u128,
        finalized_balance: u128,
        principal: u128,
    ) -> Result<Self> {
        Self::initialize_for(
            PolicyVersion::V1,
            address,
            role,
            agreement,
            l,
            f,
            p,
            code_empty,
            pool_empty,
            latest_balance,
            finalized_balance,
            principal,
        )
    }
    pub fn initialize_for(
        policy_version: PolicyVersion,
        address: Address,
        role: Role,
        agreement: Hash,
        l: u64,
        f: u64,
        p: u64,
        code_empty: bool,
        pool_empty: bool,
        latest_balance: u128,
        finalized_balance: u128,
        principal: u128,
    ) -> Result<Self> {
        let minimum = ROLE_FEE[if role == Role::CecContributor { 0 } else { 1 }]
            .checked_add(EXTRA_RESERVE)
            .and_then(|n| {
                n.checked_add(if role == Role::ExternalContributor {
                    principal
                } else {
                    0
                })
            })
            .ok_or(Error::Fee)?;
        if address == [0; 20] || agreement == [0; 32] || !code_empty {
            return Err(Error::Signer);
        }
        if l != 0 || f != 0 || p != 0 || !pool_empty {
            return Err(Error::NonceConflict);
        }
        if latest_balance < minimum || finalized_balance < minimum {
            return Err(Error::Fee);
        }
        Ok(Self {
            address,
            role,
            agreement,
            policy_version,
            origin_nonce: 0,
            nonces: NonceBook::default(),
            prepared: BTreeMap::new(),
            latest_nonce: 0,
            finalized_nonce: 0,
            pending_nonce: 0,
            frozen: false,
            initialized: true,
        })
    }
    /// Compare persisted account metadata with the version authenticated in terms.
    pub fn validate_policy(&self, version: PolicyVersion) -> Result<()> {
        if self.policy_version != version {
            return Err(Error::Network);
        }
        Ok(())
    }
    pub fn validate_restore(&self) -> Result<()> {
        if self.address == [0; 20]
            || self.agreement == [0; 32]
            || self.origin_nonce != 0
            || !self.initialized
            || self.prepared.len() > 32
            || self.latest_nonce > 8
            || self.finalized_nonce > self.latest_nonce
            || self.pending_nonce < self.latest_nonce
            || self.pending_nonce > 8
        {
            return Err(Error::NonceConflict);
        }
        let mut allocations = BTreeSet::new();
        for (key, p) in &self.prepared {
            if *key != hex::encode(p.intent)
                || p.plan.signer != self.address
                || p.plan.chain != SEPOLIA
                || p.plan.calldata_digest != digest(&p.input)
            {
                return Err(Error::Intent);
            }
            self.validate_plan(&p.plan, p.action)?;
            if let Some(bytes) = &p.signed {
                cec_swap_base::transaction::verify_signed(bytes, &p.plan, &p.input)
                    .map_err(|_| Error::Signature)?;
            }
            allocations.insert(p.plan.nonce);
        }
        if allocations.len() > 8 || (0..self.latest_nonce).any(|n| !allocations.contains(&n)) {
            return Err(Error::NonceConflict);
        }
        let mut attempts: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
        for nonce in &allocations {
            let versions: Vec<_> = self
                .prepared
                .values()
                .filter(|p| p.plan.nonce == *nonce)
                .collect();
            if versions.len() > 4 {
                return Err(Error::Limit);
            }
            let first = versions.first().ok_or(Error::Intent)?;
            let category = action_index(first.action)?;
            if (self.role == Role::CecContributor && matches!(category, 0 | 2))
                || (self.role == Role::ExternalContributor && category == 1)
            {
                return Err(Error::Intent);
            }
            attempts.entry(category).or_default().insert(*nonce);
            for version in &versions {
                if version.action != first.action
                    || version.input != first.input
                    || version.plan.to != first.plan.to
                    || version.plan.value != first.plan.value
                    || version.plan.gas != first.plan.gas
                {
                    return Err(Error::Intent);
                }
                if let Some(previous) = version.replacement_of {
                    if !self
                        .prepared
                        .values()
                        .any(|p| p.plan.nonce == *nonce && p.transaction() == Some(previous))
                    {
                        return Err(Error::Intent);
                    }
                }
            }
        }
        if attempts.values().any(|nonces| nonces.len() > 2) {
            return Err(Error::Limit);
        }
        self.cumulative(None, 0)?;
        for nonce in 0..self.latest_nonce {
            if !self
                .prepared
                .values()
                .any(|p| p.plan.nonce == nonce && p.receipt.is_some())
            {
                return Err(Error::NonceConflict);
            }
        }
        Ok(())
    }
    pub fn validate_plan(&self, p: &TransactionPlan, a: Action) -> Result<()> {
        let i = action_index(a)?;
        let gas = self.policy_version.gas();
        let fees = self.policy_version.action_fee();
        if p.chain != SEPOLIA
            || p.signer != self.address
            || p.gas == 0
            || p.gas > gas[i]
            || (i == 1 || i == 3) && p.gas != gas[i]
            || p.max_fee > MAX_FEE_PER_GAS
            || p.priority_fee > MAX_PRIORITY_FEE
            || p.priority_fee > p.max_fee
            || p.l1_fee_cap != 0
            || gas_cost(p)? > fees[i]
        {
            return Err(Error::Fee);
        }
        Ok(())
    }
    pub fn frozen_check(&self) -> Result<()> {
        if self.frozen {
            Err(Error::NonceConflict)
        } else {
            Ok(())
        }
    }
    pub fn synchronize(
        &mut self,
        l: u64,
        f: u64,
        p: u64,
        receipts: BTreeMap<Hash, ReceiptCertificate>,
        pool: Vec<Hash>,
    ) -> Result<()> {
        let result = self.synchronize_inner(l, f, p, receipts, pool);
        if result.is_err() {
            self.frozen = true;
        }
        result
    }
    fn synchronize_inner(
        &mut self,
        l: u64,
        f: u64,
        p: u64,
        receipts: BTreeMap<Hash, ReceiptCertificate>,
        pool: Vec<Hash>,
    ) -> Result<()> {
        if f > l || p < l || l > 8 || p > 8 {
            return Err(Error::NonceConflict);
        }
        let known: BTreeSet<_> = self
            .prepared
            .values()
            .filter_map(PublicPreparation::transaction)
            .collect();
        if pool.iter().any(|h| !known.contains(h)) {
            return Err(Error::NonceConflict);
        }
        for n in 0..l {
            if !self.prepared.values().any(|v| {
                v.plan.nonce == n && v.transaction().is_some_and(|h| receipts.contains_key(&h))
            }) {
                return Err(Error::NonceConflict);
            }
        }
        for n in l..p {
            if !self
                .prepared
                .values()
                .any(|v| v.plan.nonce == n && v.transaction().is_some_and(|h| pool.contains(&h)))
            {
                return Err(Error::NonceConflict);
            }
        }
        // Reorg restores all original reservations, including multiple old nonces.
        self.nonces.pending.clear();
        for v in self.prepared.values_mut() {
            if let Some(old) = &v.receipt {
                if !v
                    .historical_receipts
                    .iter()
                    .any(|r| r.transaction == old.transaction && r.block == old.block)
                {
                    v.historical_receipts.push(old.clone());
                }
            }
            v.receipt = v.transaction().and_then(|h| receipts.get(&h).cloned());
            v.finalized = v.plan.nonce < f && v.receipt.is_some();
            if v.plan.nonce >= l {
                self.nonces
                    .pending
                    .entry(v.plan.nonce)
                    .and_modify(|old| {
                        if v.plan.max_fee > old.max_fee {
                            *old = v.plan.clone()
                        }
                    })
                    .or_insert_with(|| v.plan.clone());
            }
        }
        self.latest_nonce = l;
        self.finalized_nonce = f;
        self.pending_nonce = p;
        Ok(())
    }
    pub fn cumulative(&self, proposed: Option<&TransactionPlan>, remaining: u128) -> Result<u128> {
        let mut by_nonce: BTreeMap<u64, u128> = BTreeMap::new();
        let mut finalized = BTreeMap::<u64, Hash>::new();
        for p in self.prepared.values().filter(|p| p.finalized) {
            let r = p.receipt.as_ref().ok_or(Error::Observation)?;
            if finalized
                .insert(p.plan.nonce, r.transaction)
                .is_some_and(|old| old != r.transaction)
            {
                return Err(Error::Observation);
            }
            by_nonce.insert(p.plan.nonce, r.gas_cost()?);
        }
        for p in self
            .prepared
            .values()
            .filter(|p| !finalized.contains_key(&p.plan.nonce))
        {
            let cost = gas_cost(&p.plan)?;
            by_nonce
                .entry(p.plan.nonce)
                .and_modify(|v| *v = (*v).max(cost))
                .or_insert(cost);
        }
        if let Some(p) = proposed {
            let cost = gas_cost(p)?;
            by_nonce
                .entry(p.nonce)
                .and_modify(|v| *v = (*v).max(cost))
                .or_insert(cost);
        }
        let total = by_nonce
            .values()
            .try_fold(remaining, |n, v| n.checked_add(*v).ok_or(Error::Fee))?;
        if total
            > ROLE_FEE[if self.role == Role::CecContributor {
                0
            } else {
                1
            }]
        {
            return Err(Error::Fee);
        }
        Ok(total)
    }
    pub fn allocate(&mut self, preparation: PublicPreparation, balance: u128) -> Result<()> {
        self.frozen_check()?;
        let key = hex::encode(preparation.intent);
        if let Some(old) = self.prepared.get(&key) {
            return if old.action == preparation.action
                && old.plan == preparation.plan
                && old.input == preparation.input
            {
                Ok(())
            } else {
                Err(Error::Intent)
            };
        }
        self.validate_plan(&preparation.plan, preparation.action)?;
        if !self.nonces.pending.is_empty()
            || self.prepared.len() >= 32
            || preparation.plan.nonce != self.latest_nonce
            || preparation.plan.nonce >= 8
        {
            return Err(Error::NonceConflict);
        }
        let prior: Vec<_> = self
            .prepared
            .values()
            .filter(|p| p.action.tag() == preparation.action.tag())
            .collect();
        let distinct: BTreeSet<_> = prior.iter().map(|p| p.plan.nonce).collect();
        if !distinct.is_empty() {
            let current = *distinct.iter().next_back().ok_or(Error::State)?;
            if distinct.len() >= 2
                || !prior.iter().any(|p| {
                    p.plan.nonce == current && p.receipt.as_ref().is_some_and(|r| !r.success)
                })
            {
                return Err(Error::State);
            }
        }
        let remaining = remaining_budget_for(self.policy_version, preparation.action)?;
        self.cumulative(Some(&preparation.plan), remaining)?;
        self.nonces
            .reserve(
                preparation.plan.clone(),
                self.latest_nonce,
                balance,
                remaining.checked_add(EXTRA_RESERVE).ok_or(Error::Fee)?,
            )
            .map_err(|_| Error::Fee)?;
        self.prepared.insert(key, preparation);
        Ok(())
    }
    pub fn replace(
        &mut self,
        old_intent: Hash,
        p: PublicPreparation,
        balance: u128,
        now: u64,
        explicit_early: bool,
    ) -> Result<()> {
        self.frozen_check()?;
        let old = self
            .prepared
            .get(&hex::encode(old_intent))
            .ok_or(Error::Intent)?;
        if old.receipt.is_some()
            || old.plan.nonce != p.plan.nonce
            || old.action != p.action
            || old.input != p.input
            || old.plan.to != p.plan.to
            || old.plan.value != p.plan.value
            || old.plan.gas != p.plan.gas
            || old.plan.calldata_digest != p.plan.calldata_digest
            || p.replacement_of != old.transaction()
        {
            return Err(Error::Intent);
        }
        let count = self
            .prepared
            .values()
            .filter(|v| v.plan.nonce == p.plan.nonce)
            .count();
        let last_lineage_replacement = self
            .prepared
            .values()
            .filter(|v| v.plan.nonce == p.plan.nonce)
            .map(|v| v.last_replacement_at)
            .max()
            .unwrap_or(old.created_at);
        if count >= 4
            || self.prepared.len() >= 32
            || now < last_lineage_replacement
            || (count > 1 && now - last_lineage_replacement < 60)
            || !explicit_early && now.saturating_sub(old.created_at) < 60
        {
            return Err(Error::Limit);
        }
        self.validate_plan(&p.plan, p.action)?;
        let remaining = remaining_budget_for(self.policy_version, p.action)?;
        self.cumulative(Some(&p.plan), remaining)?;
        self.nonces
            .replace(
                p.plan.clone(),
                1250,
                MAX_FEE_PER_GAS,
                balance,
                remaining.checked_add(EXTRA_RESERVE).ok_or(Error::Fee)?,
            )
            .map_err(|_| Error::Fee)?;
        self.prepared.insert(hex::encode(p.intent), p);
        Ok(())
    }
    /// No alternate payload is synthesized. Authority depends on independent
    /// public bytes or finalized expiry, rather than a retained private secret.
    pub fn retirement(
        &self,
        intent: Hash,
        public_secret: Option<&[u8; 32]>,
        hashlock: Hash,
        credit: u128,
        principal: u128,
        credit_owner: Address,
        resolution_claim: bool,
        f_timestamp: u64,
        expiry: u64,
        f_continuous: bool,
    ) -> Result<PublicPreparation> {
        self.frozen_check()?;
        let p = self
            .prepared
            .get(&hex::encode(intent))
            .ok_or(Error::Intent)?;
        if p.plan.nonce < self.latest_nonce || p.receipt.is_some() {
            return Err(Error::State);
        }
        match p.action {
            Action::ClaimExternal => {
                if !resolution_claim
                    || credit != principal
                    || credit_owner != self.address
                    || public_secret.is_none_or(|s| digest(s) != hashlock)
                {
                    return Err(Error::State);
                }
            }
            Action::RefundExternal => {
                if resolution_claim || credit != principal || credit_owner != self.address {
                    return Err(Error::State);
                }
            }
            Action::FundExternal => {
                if f_timestamp < expiry || !f_continuous || p.plan.value != principal {
                    return Err(Error::Deadline);
                }
            }
            _ => return Err(Error::State),
        }
        let mut retained = p.clone();
        retained.retirement = true;
        Ok(retained)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Header, public_evidence::CertifiedLog};
    fn account() -> PublicAccount {
        PublicAccount::initialize(
            [1; 20],
            Role::CecContributor,
            [2; 32],
            0,
            0,
            0,
            true,
            true,
            500_000_000_000_000_000,
            500_000_000_000_000_000,
            1,
        )
        .unwrap()
    }
    fn preparation(action: Action, intent: u8, nonce: u64) -> PublicPreparation {
        let gas = GAS[action_index(action).unwrap()];
        let input = vec![intent; 68];
        PublicPreparation {
            intent: [intent; 32],
            action,
            plan: TransactionPlan {
                chain: SEPOLIA,
                signer: [1; 20],
                to: [3; 20],
                value: if action == Action::FundExternal { 1 } else { 0 },
                nonce,
                calldata_digest: digest(&input),
                gas,
                max_fee: 10_000_000_000,
                priority_fee: 1_000_000_000,
                l1_fee_cap: 0,
            },
            input,
            signed: None,
            replacement_of: None,
            created_at: 100,
            last_replacement_at: 100,
            broadcast_attempts: 0,
            possible_exposure: action == Action::ClaimExternal,
            retirement: false,
            receipt: None,
            historical_receipts: vec![],
            finalized: false,
        }
    }
    fn mined(p: &PublicPreparation, success: bool) -> ReceiptCertificate {
        ReceiptCertificate {
            transaction: p.transaction().unwrap_or([8; 32]),
            block: Header {
                number: 1,
                hash: [9; 32],
                parent: [0; 32],
                timestamp: 100,
            },
            success,
            gas_used: 20_000,
            effective_gas_price: 1_000_000_000,
            logs: Vec::<CertifiedLog>::new(),
        }
    }
    #[test]
    fn l15_initialization_requires_zero_both_heads_empty_code_pool_and_full_gas() {
        let minimum = ROLE_FEE[0] + EXTRA_RESERVE;
        assert!(
            PublicAccount::initialize(
                [1; 20],
                Role::CecContributor,
                [2; 32],
                0,
                0,
                0,
                true,
                true,
                minimum,
                minimum,
                0
            )
            .is_ok()
        );
        for (l, f, p, code, pool, balance) in [
            (1, 0, 1, true, true, minimum),
            (0, 1, 0, true, true, minimum),
            (0, 0, 1, true, true, minimum),
            (0, 0, 0, false, true, minimum),
            (0, 0, 0, true, false, minimum),
            (0, 0, 0, true, true, minimum - 1),
        ] {
            assert!(
                PublicAccount::initialize(
                    [1; 20],
                    Role::CecContributor,
                    [2; 32],
                    l,
                    f,
                    p,
                    code,
                    pool,
                    balance,
                    minimum,
                    0
                )
                .is_err()
            );
        }
    }
    #[test]
    fn l19_exact_fee_extremes_bumps_overflow_and_measured_funding_rejection() {
        assert_eq!(
            gas_limit(Action::FundExternal, Some(278069)),
            Err(Error::Fee)
        );
        assert_eq!(
            gas_limit(Action::FundExternal, Some(278081)),
            Err(Error::Fee)
        );
        assert_eq!(gas_limit(Action::FundExternal, Some(250000)), Ok(300000));
        assert_eq!(gas_limit(Action::ClaimExternal, None), Ok(200000));
        assert_eq!(
            gas_limit(
                Action::WithdrawExternal {
                    destination: [1; 20]
                },
                None
            ),
            Ok(360000)
        );
        assert!(initial_fees(u128::MAX, [1; 5], 200000, Action::ClaimExternal).is_err());
        assert!(
            initial_fees(
                50_000_000_000,
                [1_000_000_000; 5],
                200000,
                Action::ClaimExternal
            )
            .is_err()
        );
        assert!(initial_fees(1, [MAX_PRIORITY_FEE + 1; 5], 200000, Action::ClaimExternal).is_err());
        let mut a = account();
        let old = preparation(Action::ClaimExternal, 4, 0);
        a.allocate(old.clone(), 500_000_000_000_000_000).unwrap();
        let mut bumped = old.clone();
        bumped.intent = [5; 32];
        bumped.plan.max_fee = 11_250_000_000;
        bumped.plan.priority_fee = 1_125_000_000;
        bumped.replacement_of = old.transaction();
        assert!(
            a.replace(
                old.intent,
                bumped.clone(),
                500_000_000_000_000_000,
                101,
                true
            )
            .is_ok()
        );
        let mut third = bumped.clone();
        third.intent = [6; 32];
        third.plan.max_fee = 12_656_250_000;
        third.plan.priority_fee = 1_265_625_000;
        assert!(
            a.replace(bumped.intent, third, 500_000_000_000_000_000, 120, true)
                .is_err()
        );
    }
    #[test]
    fn l11_l18_provisional_nonce_unknown_and_reorg_backlog() {
        let mut a = account();
        let mut p = preparation(Action::ClaimExternal, 4, 0);
        p.signed = Some(vec![2, 4]);
        a.prepared.insert(hex::encode(p.intent), p.clone());
        let r = mined(&p, true);
        a.synchronize(1, 0, 1, BTreeMap::from([(r.transaction, r)]), vec![])
            .unwrap();
        assert!(a.nonces.pending.is_empty());
        assert!(!a.prepared.values().next().unwrap().finalized);
        assert!(a.cumulative(None, 0).unwrap() > 20_000_000_000_000);
        a.synchronize(0, 0, 0, BTreeMap::new(), vec![]).unwrap();
        assert_eq!(a.nonces.pending.len(), 1);
        assert!(
            !a.prepared
                .values()
                .next()
                .unwrap()
                .historical_receipts
                .is_empty()
        );
        assert_eq!(
            a.synchronize(1, 0, 1, BTreeMap::new(), vec![]),
            Err(Error::NonceConflict)
        );
        assert!(a.frozen);
        let mut b = account();
        assert_eq!(
            b.synchronize(0, 0, 1, BTreeMap::new(), vec![[9; 32]]),
            Err(Error::NonceConflict)
        );
    }
    #[test]
    fn l19_finalized_nonce_charged_once_across_superseded_versions() {
        let mut a = account();
        let mut p = preparation(Action::ClaimExternal, 4, 0);
        p.signed = Some(vec![2, 4]);
        p.receipt = Some(mined(&p, false));
        p.finalized = true;
        let mut replacement = p.clone();
        replacement.intent = [5; 32];
        replacement.plan.max_fee = 90_000_000_000;
        replacement.finalized = false;
        replacement.receipt = None;
        a.prepared.insert(hex::encode(p.intent), p);
        a.prepared
            .insert(hex::encode(replacement.intent), replacement);
        assert_eq!(a.cumulative(None, 0).unwrap(), 20_000_000_000_000);
    }
    #[test]
    fn l11_l20_retirement_exact_intent_public_bytes_and_finalized_expiry() {
        let mut a = account();
        let p = preparation(Action::ClaimExternal, 4, 0);
        a.prepared.insert(hex::encode(p.intent), p.clone());
        let secret = [7; 32];
        let hash = digest(&secret);
        assert!(
            a.retirement(p.intent, None, hash, 10, 10, [1; 20], true, 999, 500, true)
                .is_err()
        );
        let retained = a
            .retirement(
                p.intent,
                Some(&secret),
                hash,
                10,
                10,
                [1; 20],
                true,
                999,
                500,
                true,
            )
            .unwrap();
        assert_eq!(retained.plan, p.plan);
        assert_eq!(retained.input, p.input);
        assert!(retained.retirement);
        let fund = preparation(Action::FundExternal, 5, 0);
        a.prepared.insert(hex::encode(fund.intent), fund.clone());
        for (f, continuity) in [(499, true), (500, false)] {
            assert!(
                a.retirement(
                    fund.intent,
                    None,
                    hash,
                    0,
                    1,
                    [1; 20],
                    false,
                    f,
                    500,
                    continuity
                )
                .is_err()
            );
        }
        assert_eq!(
            a.retirement(
                fund.intent,
                None,
                hash,
                0,
                1,
                [1; 20],
                false,
                500,
                500,
                true
            )
            .unwrap()
            .plan
            .value,
            1
        );
    }
    #[test]
    fn l03_current_withdrawal_lineage_and_alternate_destination_attempt_cap() {
        let mut a = account();
        let mut first = preparation(
            Action::WithdrawExternal {
                destination: [4; 20],
            },
            4,
            0,
        );
        first.receipt = Some(mined(&first, false));
        first.finalized = true;
        a.prepared.insert(hex::encode(first.intent), first);
        a.latest_nonce = 1;
        a.finalized_nonce = 1;
        let second = preparation(
            Action::WithdrawExternal {
                destination: [5; 20],
            },
            5,
            1,
        );
        a.allocate(second.clone(), 500_000_000_000_000_000).unwrap();
        assert!(
            a.allocate(
                preparation(
                    Action::WithdrawExternal {
                        destination: [6; 20]
                    },
                    6,
                    2
                ),
                500_000_000_000_000_000
            )
            .is_err()
        );
    }
}

#[cfg(test)]
#[path = "public_account_variants.rs"]
mod qualification;
