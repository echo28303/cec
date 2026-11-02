//! Claim-private rows live in the sole encrypted wallet and ordinary PNDR archive.
use super::*;
use cec_nam::dpos::{Claim, Statement, Witness};
const PLAN: &[u8] = b"p/dpos-plan/";
const CLAIM: &[u8] = b"p/dpos-claim/";
const CANDIDATE: &[u8] = b"p/dpos-candidate/";
const RESULT: &[u8] = b"p/dpos-reserve-result/";
const STATUS: &[u8] = b"dpos-status/";
const LOCK: &[u8] = b"dpos-lock/";
const ADOPT: &[u8] = b"dpos-adopt/";
pub(crate) const MAX_PLANS: usize = 32;
pub(crate) const MAX_RESERVE_CAPTURES: usize = 3;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathData {
    position: u32,
    siblings: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimData {
    pub binding: Id,
    pub profile: Id,
    pub claim: String,
    pub plan: Id,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanData {
    pub schema: String,
    pub id: Id,
    pub statement: String,
    pub native_root: Id,
    pub inputs: Vec<String>,
    pub paths: Vec<PathData>,
    pub outputs: Vec<String>,
    pub payout: Option<String>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CandidateData {
    pub id: Id,
    pub bytes: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct StatusData {
    pub tx: Option<Id>,
    pub confirmed: Option<(u64, u32)>,
}
/// Immutable authenticated capture data. This is a protected reference to the
/// existing accountant result, never a second balance or a claim opening.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResultData {
    pub plan: Id,
    pub transaction: Id,
    pub index: u32,
    pub binding: Id,
    pub profile: Id,
    pub nam_context: Id,
    pub identity: Id,
    pub source: Id,
    pub statement: Id,
    pub pool: Id,
    pub predecessor: u64,
    pub applied_height: u64,
    pub applied_seconds: u64,
    pub applied_nanos: u32,
    pub block: Id,
    pub origin: Id,
    pub origin_height: u64,
    pub amount: u64,
}
impl ResultData {
    pub(crate) fn authenticated(
        plan: &PlanData,
        transaction: Id,
        inclusion: (u64, u32),
        result: &cec_ledger::staking::ReserveResult,
    ) -> Result<Self> {
        let s = plan.public()?;
        let selection = s.reserve_selection.ok_or(WalletError::History)?;
        if s.action != cec_nam::dpos::Action::CaptureReserve
            || result.source != s.entitlement
            || result.pool != selection.pool
            || result.predecessor != selection.predecessor
            || result.statement
                != cec_nam::digest(
                    b"CEC/DPoS/reserve-owner-request/v1",
                    &[&s.encode().map_err(|_| WalletError::Artifact)?],
                )
            || result.applied_height != inclusion.0
        {
            return Err(WalletError::History);
        }
        Ok(Self {
            plan: plan.id,
            transaction,
            index: inclusion.1,
            binding: s.binding,
            profile: s.profile,
            nam_context: s.nam_context,
            identity: result.identity,
            source: result.source,
            statement: result.statement,
            pool: result.pool,
            predecessor: result.predecessor,
            applied_height: result.applied_height,
            applied_seconds: result.applied_seconds,
            applied_nanos: result.applied_nanos,
            block: result.block,
            origin: result.origin,
            origin_height: result.origin_height,
            amount: result.amount.get(),
        })
    }
    pub(crate) fn matches(&self, result: &cec_ledger::staking::ReserveResult) -> bool {
        self.identity == result.identity
            && self.source == result.source
            && self.statement == result.statement
            && self.pool == result.pool
            && self.predecessor == result.predecessor
            && self.applied_height == result.applied_height
            && self.applied_seconds == result.applied_seconds
            && self.applied_nanos == result.applied_nanos
            && self.block == result.block
            && self.origin == result.origin
            && self.origin_height == result.origin_height
            && self.amount == result.amount.get()
    }
}
fn decode_bytes(value: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    cec_api::decode(value, max)
        .map(Zeroizing::new)
        .map_err(|_| WalletError::Artifact)
}
impl PlanData {
    pub(crate) fn from_witness(w: &Witness, native_root: Id) -> Result<Self> {
        if w.statement.native_root.bytes() != native_root {
            return Err(WalletError::History);
        }
        let statement = w.statement.encode().map_err(|_| WalletError::Artifact)?;
        let id = cec_nam::digest(b"CEC/DPoS/owner-plan/v1", &[&statement, &native_root]);
        Ok(Self {
            schema: "cec-dpos-owner-plan-v1".into(),
            id,
            statement: cec_api::encode(&statement),
            native_root,
            inputs: w
                .input_claims()
                .iter()
                .map(|c| {
                    c.encode()
                        .map(|b| cec_api::encode(&b))
                        .map_err(|_| WalletError::Artifact)
                })
                .collect::<Result<_>>()?,
            paths: w
                .input_memberships()
                .iter()
                .map(|p| PathData {
                    position: p.position,
                    siblings: p.siblings.iter().map(|s| s.bytes()).collect(),
                })
                .collect(),
            outputs: w
                .output_claims()
                .iter()
                .map(|c| {
                    c.encode()
                        .map(|b| cec_api::encode(&b))
                        .map_err(|_| WalletError::Artifact)
                })
                .collect::<Result<_>>()?,
            payout: w
                .payout_opening()
                .map(|p| {
                    p.encode()
                        .map(|b| cec_api::encode(&b))
                        .map_err(|_| WalletError::Artifact)
                })
                .transpose()?,
        })
    }
    pub(crate) fn public(&self) -> Result<Statement> {
        Statement::decode(&decode_bytes(
            &self.statement,
            cec_nam::dpos::MAX_STATEMENT_BYTES,
        )?)
        .map_err(|_| WalletError::Artifact)
    }
    pub(crate) fn witness(&self, secret: cec_nam::note::FieldBytes) -> Result<Witness> {
        let statement = self.public()?;
        if statement.native_root.bytes() != self.native_root {
            return Err(WalletError::Artifact);
        }
        if self.schema != "cec-dpos-owner-plan-v1"
            || self.id
                != cec_nam::digest(
                    b"CEC/DPoS/owner-plan/v1",
                    &[
                        &statement.encode().map_err(|_| WalletError::Artifact)?,
                        &self.native_root,
                    ],
                )
            || self.paths.len() > 2
        {
            return Err(WalletError::Artifact);
        }
        let claims = |values: &[String]| {
            values
                .iter()
                .map(|v| Claim::decode(&decode_bytes(v, 335)?).map_err(|_| WalletError::Artifact))
                .collect::<Result<Vec<_>>>()
        };
        let paths = self
            .paths
            .iter()
            .map(|p| {
                if p.siblings.len() != 32 {
                    return Err(WalletError::Artifact);
                }
                let siblings = p
                    .siblings
                    .iter()
                    .map(|b| cec_nam::note::FieldBytes::new(*b).map_err(|_| WalletError::Artifact))
                    .collect::<Result<Vec<_>>>()?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                Ok(cec_nam::proof::Membership {
                    position: p.position,
                    siblings,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let payout = self
            .payout
            .as_ref()
            .map(|p| {
                cec_nam::note::Opening::decode(&decode_bytes(p, 104)?)
                    .map_err(|_| WalletError::Artifact)
            })
            .transpose()?;
        Witness::retained(
            statement,
            secret.field(),
            claims(&self.inputs)?,
            paths,
            claims(&self.outputs)?,
            payout,
        )
        .map_err(|_| WalletError::Artifact)
    }
}
impl ClaimData {
    pub(crate) fn opening(&self) -> Result<Claim> {
        Claim::decode(&decode_bytes(&self.claim, 335)?).map_err(|_| WalletError::Artifact)
    }
}
/// Private reservation follows the SAME financial source as authority signing.
/// A retained uncertain prefix cannot be replaced by another cutoff/randomness.
pub(crate) fn financial_source(s: &Statement) -> Result<Option<Id>> {
    if !s.action.owner_association() {
        return Ok(None);
    }
    Ok(Some(if let Some(selection) = s.reserve_selection {
        selection.source(s.binding)
    } else if let Some(selection) = s.commission_selection {
        selection.source(
            s.binding,
            s.outputs.first().ok_or(WalletError::Artifact)?.1.pool,
        )
    } else {
        s.entitlement
    }))
}
impl WalletStore {
    pub(crate) fn dpos_plan(&mut self, id: &Id) -> Result<PlanData> {
        self.optional(&key(PLAN, id))?
            .ok_or(WalletError::UnknownOperation)
    }
    pub(crate) fn dpos_status(&mut self, id: &Id) -> Result<StatusData> {
        self.optional(current_key(STATUS, id)?.as_bytes())?
            .ok_or(WalletError::UnknownOperation)
    }
    pub(crate) fn dpos_candidate(&mut self, id: &Id) -> Result<Option<CandidateData>> {
        self.optional(&key(CANDIDATE, id))
    }
    pub(crate) fn dpos_claim(&mut self, cm: &Id) -> Result<ClaimData> {
        self.optional(&key(CLAIM, cm))?.ok_or(WalletError::Note)
    }
    pub(crate) fn dpos_result(&mut self, identity: &Id) -> Result<ResultData> {
        let result: ResultData = self
            .optional(&key(RESULT, identity))?
            .ok_or(WalletError::History)?;
        if result.identity != *identity {
            return Err(WalletError::Artifact);
        }
        Ok(result)
    }
    pub(crate) fn dpos_results(&mut self) -> Result<Vec<ResultData>> {
        let page =
            self.engine
                .prefix(RESULT, None, MAX_PLANS + 1, indexed_store::MAX_PAGE_BYTES)?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS {
            return Err(WalletError::Limit);
        }
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn dpos_claim_locked(&mut self, nf: &Id) -> Result<bool> {
        Ok(self
            .engine
            .read(current_key(LOCK, nf)?.as_bytes())?
            .is_some())
    }
    pub(crate) fn dpos_source_locked(&mut self, source: &Id) -> Result<bool> {
        Ok(self
            .engine
            .read(current_key(ADOPT, source)?.as_bytes())?
            .is_some())
    }
    pub(crate) fn dpos_plans(&mut self) -> Result<Vec<PlanData>> {
        let page = self
            .engine
            .prefix(PLAN, None, MAX_PLANS + 1, indexed_store::MAX_PAGE_BYTES)?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS {
            return Err(WalletError::Limit);
        }
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn dpos_claims(&mut self) -> Result<Vec<ClaimData>> {
        let page = self.engine.prefix(
            CLAIM,
            None,
            MAX_PLANS * 2 + 1,
            indexed_store::MAX_PAGE_BYTES,
        )?;
        if page.next.is_some() || page.rows.len() > MAX_PLANS * 2 {
            return Err(WalletError::Limit);
        }
        page.rows.into_iter().map(|(_, raw)| decode(&raw)).collect()
    }
    pub(crate) fn dpos_reserve(&mut self, plan: &PlanData) -> Result<()> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        if let Some(retained) = self.optional::<PlanData>(&key(PLAN, &plan.id))? {
            return if retained == *plan {
                Ok(())
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let plans = self.dpos_plans()?;
        let statement = plan.public()?;
        if plans.len() >= MAX_PLANS {
            return Err(WalletError::Limit);
        }
        // Optional work preserves either role's realization, settlement, redemption
        // and the two-input Merge of the resulting carries,
        // in the same budget as commission Reserve realization. An uncertain capture
        // may produce a positive result; only confirmed EMPTY removes that obligation.
        // A retained realization already occupies its promised plan slot, even
        // when its outcome is uncertain. Original locks remain unchanged.
        let mut exits = std::collections::BTreeSet::new();
        let mut exit_realizations = std::collections::BTreeMap::new();
        let mut settlements = std::collections::BTreeMap::new();
        let mut redemptions = std::collections::BTreeMap::new();
        let mut merges = Vec::new();
        let mut carry_counts = std::collections::BTreeMap::new();
        let mut reserve_realizations = std::collections::BTreeSet::new();
        let mut captures = Vec::new();
        for p in plans.iter().chain(std::iter::once(plan)) {
            let s = p.public()?;
            match s.action {
                cec_nam::dpos::Action::CaptureReserve => {
                    captures.push((p.id, s));
                }
                cec_nam::dpos::Action::RequestExit => {
                    let pending = &s.outputs.last().ok_or(WalletError::Artifact)?.1;
                    *carry_counts
                        .entry((
                            s.binding,
                            s.profile,
                            s.nam_context,
                            pending.pool,
                            pending.role as u8,
                        ))
                        .or_insert(0usize) += 1;
                    exits.insert((
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.last().ok_or(WalletError::Artifact)?.clone(),
                    ));
                }
                cec_nam::dpos::Action::RealizeExit => {
                    let input = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.inputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    let output = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    if exit_realizations.insert(input, output).is_some() {
                        return Err(WalletError::Artifact);
                    }
                }
                cec_nam::dpos::Action::Settle => {
                    let input = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.inputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    let output = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    if settlements.insert(input, output).is_some() {
                        return Err(WalletError::Artifact);
                    }
                }
                cec_nam::dpos::Action::Redeem => {
                    let input = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.inputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    let output = (
                        s.binding,
                        s.profile,
                        s.nam_context,
                        p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                    );
                    if redemptions.insert(input, output).is_some() {
                        return Err(WalletError::Artifact);
                    }
                }
                cec_nam::dpos::Action::Merge => {
                    merges.push((p, s));
                }
                cec_nam::dpos::Action::RealizeReserve => {
                    reserve_realizations.insert(s.entitlement);
                }
                _ => (),
            }
        }
        let adding_capture = statement.action == cec_nam::dpos::Action::CaptureReserve;
        if adding_capture && captures.len() > MAX_RESERVE_CAPTURES {
            return Err(WalletError::Limit);
        }
        // Exact private lineage, rather than a caller-supplied reservation tag,
        // discharges each promise. Each retained plan occupies its own slot;
        // realization leaves Settle and Redeem outstanding, settlement leaves Redeem.
        let mut future = 0;
        let mut mature = std::collections::BTreeSet::new();
        for exit in exits {
            future += match exit_realizations.get(&exit) {
                None => 3,
                Some(realized) => match settlements.get(realized) {
                    None => 2,
                    Some(resolved) => match redemptions.get(resolved) {
                        None => 1,
                        Some(carry) => {
                            mature.insert(carry.clone());
                            0
                        }
                    },
                },
            };
        }
        // Retained randomized private claims identify BOTH branches exactly.
        // A plan consumes one prepaid slot even while its result is uncertain;
        // its original two locks remain installed by the same encrypted batch.
        let mut consumed_merges = std::collections::BTreeSet::new();
        loop {
            let mut progress = false;
            for (p, s) in &merges {
                if consumed_merges.contains(&p.id) || p.inputs.len() != 2 {
                    continue;
                }
                let inputs = p
                    .inputs
                    .iter()
                    .map(|claim| (s.binding, s.profile, s.nam_context, claim.clone()))
                    .collect::<Vec<_>>();
                if inputs[0] == inputs[1] || inputs.iter().any(|input| !mature.contains(input)) {
                    continue;
                }
                for input in inputs {
                    mature.remove(&input);
                }
                mature.insert((
                    s.binding,
                    s.profile,
                    s.nam_context,
                    p.outputs.first().ok_or(WalletError::Artifact)?.clone(),
                ));
                let first = &s.inputs[0];
                let count = carry_counts
                    .get_mut(&(
                        s.binding,
                        s.profile,
                        s.nam_context,
                        first.pool,
                        first.role as u8,
                    ))
                    .ok_or(WalletError::Artifact)?;
                *count = count.checked_sub(1).ok_or(WalletError::Artifact)?;
                consumed_merges.insert(p.id);
                progress = true;
            }
            if !progress {
                break;
            }
        }
        future += carry_counts
            .values()
            .map(|count| count.saturating_sub(1))
            .sum::<usize>();
        let results = self.dpos_results()?;
        for (id, s) in captures {
            if id == plan.id {
                future += 1;
                continue;
            }
            let status = self.dpos_status(&id)?;
            let mut matching = results.iter().filter(|r| r.plan == id);
            let result = matching.next();
            let selection = s.reserve_selection.ok_or(WalletError::Artifact)?;
            let statement_id = cec_nam::digest(
                b"CEC/DPoS/reserve-owner-request/v1",
                &[&s.encode().map_err(|_| WalletError::Artifact)?],
            );
            if matching.next().is_some()
                || status.confirmed.is_some() != result.is_some()
                || result.is_some_and(|r| {
                    status.tx != Some(r.transaction)
                        || status.confirmed != Some((r.applied_height, r.index))
                        || r.source != s.entitlement
                        || r.binding != s.binding
                        || r.profile != s.profile
                        || r.nam_context != s.nam_context
                        || r.pool != selection.pool
                        || r.predecessor != selection.predecessor
                        || r.statement != statement_id
                })
            {
                return Err(WalletError::Artifact);
            }
            if result.is_none_or(|r| r.amount != 0 && !reserve_realizations.contains(&r.identity)) {
                future += 1;
            }
        }
        if plans.len() + 1 + future > MAX_PLANS {
            return Err(WalletError::Limit);
        }
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let witness = plan.witness(secret)?;
        let statement = &witness.statement;
        for nf in &statement.nullifiers {
            if self.dpos_claim_locked(&nf.bytes())? {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let source = financial_source(statement)?;
        if let Some(source) = source
            && self
                .engine
                .read(current_key(ADOPT, &source)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut batch = self.batch();
        batch.retained(key(PLAN, &plan.id), plan)?;
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                tx: None,
                confirmed: None,
            },
        )?;
        for nf in &statement.nullifiers {
            batch.current(current_key(LOCK, &nf.bytes())?, &plan.id)?;
        }
        if let Some(source) = source {
            batch.current(current_key(ADOPT, &source)?, &plan.id)?;
        }
        self.commit(batch)
    }
    pub(crate) fn dpos_retain_candidate(
        &mut self,
        plan: &PlanData,
        candidate: &cec_nam::operation::Candidate,
    ) -> Result<()> {
        let retained = self.dpos_plan(&plan.id)?;
        let statement = retained.public()?;
        if retained.statement != plan.statement
            || !matches!(&candidate.body.kind,cec_nam::operation::Kind::DposClaim{statement:bytes} if *bytes==statement.encode().map_err(|_|WalletError::Artifact)?)
            || candidate.body.root.bytes() != plan.native_root
        {
            return Err(WalletError::Artifact);
        }
        let bytes = candidate.encode().map_err(|_| WalletError::Artifact)?;
        let tx = candidate.identity().map_err(|_| WalletError::Artifact)?;
        if let Some(old) = self.dpos_candidate(&plan.id)? {
            return if old
                == (CandidateData {
                    id: tx,
                    bytes: cec_api::encode(&bytes),
                }) {
                Ok(())
            } else {
                Err(WalletError::RecoveryGuarded)
            };
        }
        let mut batch = self.batch();
        batch.retained(
            key(CANDIDATE, &plan.id),
            &CandidateData {
                id: tx,
                bytes: cec_api::encode(&bytes),
            },
        )?;
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                tx: Some(tx),
                confirmed: None,
            },
        )?;
        self.commit(batch)
    }
    pub(crate) fn dpos_confirm_rows(
        &mut self,
        plan: &PlanData,
        tx: Id,
        inclusion: (u64, u32),
        note: Option<(&NamNoteData, &pndr_import::ImportAssociation)>,
        result: Option<&ResultData>,
    ) -> Result<()> {
        if self.dpos_plan(&plan.id)? != *plan {
            return Err(WalletError::RecoveryGuarded);
        }
        let status = self.dpos_status(&plan.id)?;
        if status.tx != Some(tx) {
            return Err(WalletError::RecoveryGuarded);
        }
        // Reconstruct the exact private witness even for an idempotent retry:
        // the old status alone cannot establish retained payout/carry ownership.
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let witness = plan.witness(secret)?;
        let statement = &witness.statement;
        if (statement.action == cec_nam::dpos::Action::CaptureReserve) != result.is_some()
            || result.is_some_and(|r| {
                r.plan != plan.id || r.transaction != tx || (r.applied_height, r.index) != inclusion
            })
        {
            return Err(WalletError::History);
        }
        match (witness.payout_opening(), note) {
            (Some(opening), Some((note, association))) => {
                let nf = opening
                    .nullifier(secret.field())
                    .map_err(|_| WalletError::Note)?
                    .bytes();
                let metadata = self.metadata()?;
                if note.origin != tx
                    || note.output_index != 0
                    || !note.internal
                    || note.nullifier != nf
                    || note.opening()? != *opening
                    || association.network != metadata.network
                    || association.genesis
                        != metadata
                            .binding
                            .as_ref()
                            .ok_or(WalletError::Network)?
                            .genesis
                    || association.profile != metadata.profile
                    || association.tid != tx
                    || association.output_index != 0
                    || association.commitment != note.commitment
                    || association.nullifier != nf
                    || association.position != note.position
                    || association.accepted_height != inclusion.0
                {
                    return Err(WalletError::Note);
                }
            }
            (None, None) => (),
            _ => return Err(WalletError::Note),
        }
        if let Some(old) = status.confirmed {
            if old != inclusion {
                return Err(WalletError::History);
            }
            if let Some(result) = result
                && self.dpos_result(&result.identity)? != *result
            {
                return Err(WalletError::History);
            }
            for ((cm, _), claim) in statement.outputs.iter().zip(&plan.outputs) {
                let row = self.dpos_claim(&cm.bytes())?;
                if row.binding != statement.binding
                    || row.profile != statement.profile
                    || row.claim != *claim
                    || row.plan != plan.id
                {
                    return Err(WalletError::History);
                }
            }
            if let Some((note, association)) = note
                && (self.nam_note(&note.nullifier)?.as_ref() != Some(note)
                    || self.pndr_association(&note.nullifier)?.as_ref() != Some(association))
            {
                return Err(WalletError::Note);
            }
            return Ok(());
        }
        let mut batch = self.batch();
        if let Some(result) = result {
            batch.retained(key(RESULT, &result.identity), result)?;
        }
        for ((cm, _), claim) in statement.outputs.iter().zip(&plan.outputs) {
            batch.retained(
                key(CLAIM, &cm.bytes()),
                &ClaimData {
                    binding: statement.binding,
                    profile: statement.profile,
                    claim: claim.clone(),
                    plan: plan.id,
                },
            )?;
        }
        if let Some((note, association)) = note {
            self.nam_append_owned_note(&mut batch, note, association)?;
        }
        batch.current(
            current_key(STATUS, &plan.id)?,
            &StatusData {
                tx: Some(tx),
                confirmed: Some(inclusion),
            },
        )?;
        self.commit(batch)
    }
    pub(crate) fn audit_dpos_owner(&mut self) -> Result<()> {
        let secret = crate::nam_spending_secret(&*self.seed_copy()?)?;
        let plans = self.dpos_plans()?;
        let mut inventory: std::collections::BTreeMap<
            Vec<u8>,
            std::collections::BTreeSet<Vec<u8>>,
        > = [PLAN, CLAIM, CANDIDATE, RESULT]
            .into_iter()
            .map(|prefix| (prefix.to_vec(), Default::default()))
            .collect();
        for prefix in [STATUS, LOCK, ADOPT] {
            inventory.insert(
                CurrentIndexKey::new(prefix)?.as_bytes().to_vec(),
                Default::default(),
            );
        }
        let mut expect = |prefix: &[u8], id: &Id, current: bool| -> Result<()> {
            let (prefix, row) = if current {
                (
                    CurrentIndexKey::new(prefix)?.as_bytes().to_vec(),
                    current_key(prefix, id)?.as_bytes().to_vec(),
                )
            } else {
                (prefix.to_vec(), key(prefix, id))
            };
            if !inventory
                .get_mut(&prefix)
                .ok_or(WalletError::Artifact)?
                .insert(row)
            {
                return Err(WalletError::Artifact);
            }
            Ok(())
        };
        for plan in plans {
            expect(PLAN, &plan.id, false)?;
            expect(STATUS, &plan.id, true)?;
            let witness = plan.witness(secret)?;
            let s = &witness.statement;
            let status = self.dpos_status(&plan.id)?;
            for nf in &s.nullifiers {
                expect(LOCK, &nf.bytes(), true)?;
                let lock: Id = self
                    .optional(current_key(LOCK, &nf.bytes())?.as_bytes())?
                    .ok_or(WalletError::Artifact)?;
                if lock != plan.id {
                    return Err(WalletError::Artifact);
                }
            }
            if let Some(source) = financial_source(s)? {
                expect(ADOPT, &source, true)?;
                let owner: Id = self
                    .optional(current_key(ADOPT, &source)?.as_bytes())?
                    .ok_or(WalletError::Artifact)?;
                if owner != plan.id {
                    return Err(WalletError::Artifact);
                }
            }
            if let Some(candidate) = self.dpos_candidate(&plan.id)? {
                expect(CANDIDATE, &plan.id, false)?;
                let c = cec_nam::operation::Candidate::decode(&decode_bytes(
                    &candidate.bytes,
                    cec_nam::operation::MAX_CANDIDATE,
                )?)
                .map_err(|_| WalletError::Artifact)?;
                if candidate.id != c.identity().map_err(|_| WalletError::Artifact)?
                    || status.tx != Some(candidate.id)
                    || !matches!(&c.body.kind,cec_nam::operation::Kind::DposClaim{statement} if *statement==s.encode().map_err(|_|WalletError::Artifact)?)
                {
                    return Err(WalletError::Artifact);
                }
            } else if status.tx.is_some() || status.confirmed.is_some() {
                return Err(WalletError::Artifact);
            }
            if status.confirmed.is_some() {
                if s.action == cec_nam::dpos::Action::CaptureReserve {
                    let rows = self.dpos_results()?;
                    if rows.iter().filter(|r| r.plan == plan.id).count() != 1 {
                        return Err(WalletError::Artifact);
                    }
                }
                if let Some(opening) = witness.payout_opening() {
                    let nf = opening
                        .nullifier(secret.field())
                        .map_err(|_| WalletError::Note)?
                        .bytes();
                    let note = self.nam_note(&nf)?.ok_or(WalletError::Note)?;
                    let association = self.pndr_association(&nf)?.ok_or(WalletError::Note)?;
                    if Some(note.origin) != status.tx
                        || note.output_index != 0
                        || note.commitment
                            != opening.commitment().map_err(|_| WalletError::Note)?.bytes()
                        || note
                            .opening()?
                            .encode()
                            .map_err(|_| WalletError::Note)?
                            .as_slice()
                            != opening.encode().map_err(|_| WalletError::Note)?.as_slice()
                        || association.tid != note.origin
                        || association.commitment != note.commitment
                        || association.nullifier != nf
                        || association.position != note.position
                    {
                        return Err(WalletError::Note);
                    }
                }
                for (cm, _) in &s.outputs {
                    expect(CLAIM, &cm.bytes(), false)?;
                    let row = self.dpos_claim(&cm.bytes())?;
                    if row.plan != plan.id
                        || row
                            .opening()?
                            .commitment(row.binding, row.profile)
                            .map_err(|_| WalletError::Artifact)?
                            != *cm
                    {
                        return Err(WalletError::Artifact);
                    }
                }
            }
        }
        for row in self.dpos_results()? {
            expect(RESULT, &row.identity, false)?;
            let plan = self.dpos_plan(&row.plan)?;
            let s = plan.public()?;
            let status = self.dpos_status(&row.plan)?;
            let selection = s.reserve_selection.ok_or(WalletError::Artifact)?;
            if s.action != cec_nam::dpos::Action::CaptureReserve
                || status.tx != Some(row.transaction)
                || status.confirmed != Some((row.applied_height, row.index))
                || row.binding != s.binding
                || row.profile != s.profile
                || row.nam_context != s.nam_context
                || row.source != s.entitlement
                || row.pool != selection.pool
                || row.predecessor != selection.predecessor
                || row.statement
                    != cec_nam::digest(
                        b"CEC/DPoS/reserve-owner-request/v1",
                        &[&s.encode().map_err(|_| WalletError::Artifact)?],
                    )
                || row.identity == [0; 32]
                || row.origin == [0; 32]
                || row.block == [0; 32]
                || row.origin_height > row.applied_height
                || row.applied_nanos >= 1_000_000_000
                || self.dpos_result(&row.identity)? != row
            {
                return Err(WalletError::Artifact);
            }
        }
        for row in self.dpos_claims()? {
            let claim = row.opening()?;
            let plan = self.dpos_plan(&row.plan)?;
            let s = plan.public()?;
            if self.dpos_status(&row.plan)?.confirmed.is_none()
                || row.binding != s.binding
                || row.profile != s.profile
                || !s.outputs.iter().any(|(cm, m)| {
                    claim.commitment(row.binding, row.profile).ok() == Some(*cm)
                        && claim.metadata == *m
                })
            {
                return Err(WalletError::Artifact);
            }
        }
        drop(expect);
        // Enumerate owning namespaces as well as following references: an orphan
        // candidate/status/claim/source cannot disappear behind a missing plan.
        let known_keys = inventory
            .values()
            .flat_map(|keys| keys.iter().cloned())
            .collect::<std::collections::BTreeSet<_>>();
        for (prefix, expected) in inventory {
            let page = self.engine.prefix(
                &prefix,
                None,
                MAX_PLANS * 2 + 1,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            if page.next.is_some()
                || page
                    .rows
                    .into_iter()
                    .map(|(key, _)| key)
                    .collect::<std::collections::BTreeSet<_>>()
                    != expected
            {
                return Err(WalletError::Artifact);
            }
        }
        // Reject unknown DPoS namespaces too, rather than silently ignoring
        // unsupported inventory. Page within existing limits; fail on the first
        // unknown key, so traversal is bounded by the expected closure plus one.
        let current_prefix = CurrentIndexKey::new(b"dpos-")?;
        for prefix in [b"p/dpos-".as_slice(), current_prefix.as_bytes()] {
            let mut cursor = None;
            let mut seen = 0usize;
            loop {
                let page = self.engine.prefix(
                    prefix,
                    cursor.as_ref(),
                    32,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (key, _) in page.rows {
                    seen = seen.checked_add(1).ok_or(WalletError::Limit)?;
                    if seen > known_keys.len() || !known_keys.contains(&key) {
                        return Err(WalletError::Artifact);
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl Drop for PlanData {
    fn drop(&mut self) {
        self.inputs.zeroize();
        self.outputs.zeroize();
        self.payout.zeroize();
        for path in &mut self.paths {
            path.siblings.zeroize();
            path.position.zeroize();
        }
    }
}
impl Drop for ClaimData {
    fn drop(&mut self) {
        self.claim.zeroize();
    }
}
