//! Serious evidence DATA and deterministic reduction. Only the pinned verifier
//! can supply a checked batch; decoded public rows never create that authority.
use super::*;
use serde::{Deserialize, Serialize};

pub const MAX_EVIDENCE_OFFENDERS: usize = 32;

pub fn s07_profile() -> Id {
    digest(b"CEC/DPoS/S07-PR01-H/development/v1", &[b"H-settlement-after-rewards;E-power-and-observed-clocks;H1-destination-rewards;one-height-source-attribution-retained-evidence;dual-first-events;stable-key-final-body;quantized-before-positive-issuance;private-u128;terminal-supported-evidence;permanent-identity-key-exclusion;composed-H+2;historical-origin-debt;conserved-lag-rewards;terminal-commit-and-halt;closed-financial-admission"])
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EvidenceCategory {
    DuplicateVote = 1,
    AttributableLightClientAttack = 2,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EvidenceDisposition {
    VerifiedTimely = 1,
    VerifiedLate = 2,
    VerifiedNonAttributable = 3,
    DuplicateAlreadyRecorded = 4,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceOffender {
    pub consensus: Id,
    pub power: u64,
    pub attribution_height: u64,
}
/// Public verdict DATA. The public shape is deliberately not a verified token.
/// Historical material is retained in the signed public closure identified by
/// history_digest; trusted_header is the exact canonical comparison header hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceVerdict {
    pub identity: Id,
    pub category: Option<EvidenceCategory>,
    pub disposition: EvidenceDisposition,
    pub engine_expired: bool,
    pub reference_height: u64,
    pub reference_seconds: u64,
    pub reference_nanos: u32,
    pub conflicting_height: Option<u64>,
    pub trusted_height: u64,
    pub trusted_header: Id,
    pub history_digest: Id,
    pub offenders: Vec<EvidenceOffender>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedEvidenceVerdict {
    pub finalized_height: u64,
    pub verdict: EvidenceVerdict,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeriousAssessment {
    AssessmentPending,
    Assessed,
    PartiallyCollected,
    FullyCollected,
    NoMonetaryEligibility,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriousEventReference {
    pub identity: Id,
    pub validator: Id,
    pub evidence: Id,
    pub category: EvidenceCategory,
    pub reference_height: u64,
    /// Sealed offender attribution, not the light client's common reference.
    /// The economic cut is after scheduled activation at this height and before
    /// evidence deductions, owner operations, or that height's reward.
    pub attribution_height: u64,
    pub historical_consensus: Id,
    pub finalized_height: u64,
    pub finalized_block: Id,
}
impl State {
    /// E01 is also the permanent security record. Monetary collection, deposits,
    /// operator actions and a different key cannot erase this stable identity.
    pub fn is_tombstoned(&self, validator: Id) -> bool {
        self.excluded_at(validator, self.height)
    }
    pub fn consensus_key_tombstoned(&self, consensus: Id) -> bool {
        assert!(
            self.retained_controls.is_none(),
            "use checked tombstone lookup"
        );
        self.checked_consensus_key_tombstoned(consensus)
            .expect("legacy in-memory key history")
    }
    pub fn checked_consensus_key_tombstoned(&self, consensus: Id) -> Result<bool> {
        self.key_excluded_at(consensus, self.height)
    }
    pub(super) fn excluded_at(&self, validator: Id, height: u64) -> bool {
        self.serious_events
            .get(&validator)
            .is_some_and(|event| event.finalized_height <= height)
    }
    pub(super) fn key_excluded_at(&self, consensus: Id, height: u64) -> Result<bool> {
        for event in self
            .serious_events
            .values()
            .filter(|event| event.finalized_height <= height)
        {
            if event.historical_consensus == consensus {
                return Ok(true);
            }
            if (self.config.rotation_history() || self.config.authority_continuity())
                && self.checked_consensus_key_owner(consensus)? == Some(event.validator)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn exclude_tombstones(&self, powers: &mut Vec<Power>, height: u64) -> Result<()> {
        let mut selected = Vec::with_capacity(powers.len());
        for power in powers.iter() {
            if !self.excluded_at(power.pool, height)
                && !self.key_excluded_at(power.consensus, height)?
                && !self.retired_for_selection(power.pool, height)
                && !self.disabled_for_selection(power.pool, height)
            {
                selected.push(power.clone());
            }
        }
        self.rotate_selection(&mut selected, height);
        *powers = selected;
        Ok(())
    }
    /// V2 returns the current inclusion batch; use the checked per-height
    /// reader for exact earlier sealed verdicts.
    pub fn evidence_verdicts(&self) -> &[FinalizedEvidenceVerdict] {
        &self.evidence_verdicts
    }
    pub fn serious_event(&self, validator: Id) -> Option<&SeriousEventReference> {
        self.serious_events.get(&validator)
    }
    pub fn serious_events(&self) -> &BTreeMap<Id, SeriousEventReference> {
        &self.serious_events
    }
    pub fn serious_assessment(&self, validator: Id) -> Option<SeriousAssessment> {
        let selected = self.serious_events.get(&validator)?;
        let Some(assessment) = self.monetary.as_ref().and_then(|book| {
            book.events.get(&monetary::EventOrder {
                finalized_height: selected.finalized_height,
                identity: selected.identity,
            })
        }) else {
            return Some(SeriousAssessment::AssessmentPending);
        };
        Some(match assessment.status().ok()? {
            monetary::CollectionStatus::NoMonetaryEligibility => {
                SeriousAssessment::NoMonetaryEligibility
            }
            monetary::CollectionStatus::FullyCollected => SeriousAssessment::FullyCollected,
            monetary::CollectionStatus::PartiallyCollected => SeriousAssessment::PartiallyCollected,
            monetary::CollectionStatus::Assessed => SeriousAssessment::Assessed,
        })
    }
    /// Reduce the complete authenticated batch before any same-block owner work.
    pub(super) fn ingest_checked_evidence(
        &mut self,
        height: u64,
        block: Id,
        evidence: &[ObservedEvidence],
        records: &[EvidenceVerdict],
    ) -> Result<()> {
        if !self.config.pr01_h() || records.len() != evidence.len() {
            return Err(Reject::Authorization);
        }
        if self.config.retained_frontier() {
            self.monetary
                .as_mut()
                .ok_or(Reject::State)?
                .with_retained_candidate_work(|work, rows| {
                    let count = u64::try_from(records.len()).map_err(|_| Reject::Bounds)?;
                    work.reads = work
                        .reads
                        .checked_sub(count.checked_mul(34 * 6).ok_or(Reject::Bounds)?)
                        .ok_or(Reject::Bounds)?;
                    *rows = rows.checked_sub(count).ok_or(Reject::Bounds)?;
                    Ok(())
                })?;
        }
        let mut records = records.to_vec();
        records.sort_by_key(|v| v.identity);
        if records.windows(2).any(|w| w[0].identity == w[1].identity) {
            return Err(Reject::Context);
        }
        for mut verdict in records {
            let observed = evidence
                .iter()
                .find(|e| e.identity == verdict.identity)
                .ok_or(Reject::Context)?;
            self.validate_verdict(&verdict, observed)?;
            if self.first_evidence_verdict(verdict.identity)?.is_some() {
                // The verifier still checks every included instance. A repeat is
                // retained without changing the original reference or its time.
                verdict.disposition = EvidenceDisposition::DuplicateAlreadyRecorded;
                self.validate_verdict(&verdict, observed)?;
            }
            self.evidence_verdicts.push(FinalizedEvidenceVerdict {
                finalized_height: height,
                verdict,
            });
        }
        let selected = self.derive_serious_events()?;
        for (validator, event) in selected {
            if let Some(old) = self.serious_events.get(&validator) {
                if old != &event
                    && (!self.config.retained_frontier()
                        || old.finalized_height > event.finalized_height)
                {
                    return Err(Reject::State);
                }
            } else {
                if event.finalized_height != height || event.finalized_block != block {
                    return Err(Reject::State);
                }
                self.serious_events.insert(validator, event);
            }
        }
        Ok(())
    }
    fn validate_verdict(
        &self,
        verdict: &EvidenceVerdict,
        observed: &ObservedEvidence,
    ) -> Result<()> {
        use EvidenceDisposition::*;
        if verdict.identity != observed.identity
            || verdict.reference_height != observed.offense_height
            || verdict.reference_seconds != observed.offense_seconds
            || verdict.reference_nanos != observed.offense_nanos
            || verdict.history_digest == [0; 32]
            || verdict.offenders.len() > MAX_EVIDENCE_OFFENDERS
            || verdict
                .offenders
                .windows(2)
                .any(|w| w[0].consensus >= w[1].consensus)
        {
            return Err(Reject::Context);
        }
        if verdict.disposition == DuplicateAlreadyRecorded {
            let original = self
                .first_evidence_verdict(verdict.identity)?
                .ok_or(Reject::State)?;
            let original = &original.verdict;
            if verdict.category != original.category
                || verdict.reference_height != original.reference_height
                || verdict.reference_seconds != original.reference_seconds
                || verdict.reference_nanos != original.reference_nanos
                || verdict.conflicting_height != original.conflicting_height
                || verdict.offenders != original.offenders
            {
                return Err(Reject::State);
            }
            return Ok(());
        }
        let reference = self
            .history_record(verdict.reference_height)?
            .ok_or(Reject::Context)?;
        if (reference.seconds, reference.nanos)
            != (verdict.reference_seconds, verdict.reference_nanos)
        {
            return Err(Reject::Context);
        }
        if verdict.category.is_none()
            || verdict.trusted_height == 0
            || verdict.trusted_header == [0; 32]
        {
            return Err(Reject::Context);
        }
        if verdict.category == Some(EvidenceCategory::DuplicateVote)
            && (verdict.conflicting_height.is_some() || verdict.offenders.len() != 1)
        {
            return Err(Reject::Context);
        }
        if verdict.category == Some(EvidenceCategory::AttributableLightClientAttack)
            && verdict
                .conflicting_height
                .is_none_or(|h| h < verdict.reference_height)
        {
            return Err(Reject::Context);
        }
        if verdict.disposition == VerifiedNonAttributable && !verdict.offenders.is_empty()
            || verdict.disposition == VerifiedTimely && verdict.offenders.is_empty()
        {
            return Err(Reject::Context);
        }
        if matches!(verdict.disposition, VerifiedTimely | VerifiedLate)
            && (verdict.disposition == VerifiedTimely)
                != (self.evidence_assessment(observed)?.timely && !verdict.engine_expired)
        {
            return Err(Reject::Context);
        }
        for offender in &verdict.offenders {
            self.offender_pool(offender)?;
        }
        Ok(())
    }
    fn offender_pool(&self, offender: &EvidenceOffender) -> Result<Id> {
        if offender.consensus == [0; 32]
            || offender.power == 0
            || offender.attribution_height > self.height
        {
            return Err(Reject::Context);
        }
        let authority = self.authority_at(offender.attribution_height)?;
        let mut found = authority
            .iter()
            .filter(|p| p.consensus == offender.consensus && p.power == offender.power);
        let pool = found.next().ok_or(Reject::Context)?.pool;
        if found.next().is_some() {
            return Err(Reject::Context);
        }
        Ok(pool)
    }
    fn derive_serious_events(&self) -> Result<BTreeMap<Id, SeriousEventReference>> {
        let mut candidates = BTreeMap::new();
        for row in &self.evidence_verdicts {
            self.fold_serious_event(row, &mut candidates)?;
        }
        Ok(candidates
            .into_iter()
            .map(|(id, (_, _, event))| (id, event))
            .collect())
    }
    fn fold_serious_event(
        &self,
        row: &FinalizedEvidenceVerdict,
        candidates: &mut BTreeMap<Id, (u64, (u64, u8, Id, Id), SeriousEventReference)>,
    ) -> Result<()> {
        let v = &row.verdict;
        if v.disposition != EvidenceDisposition::VerifiedTimely || v.engine_expired {
            return Ok(());
        }
        let category = v.category.ok_or(Reject::State)?;
        let block = self
            .history_record(row.finalized_height)?
            .ok_or(Reject::State)?;
        for offender in &v.offenders {
            let validator = self.offender_pool(offender)?;
            let key = (
                v.reference_height,
                category as u8,
                v.identity,
                offender.consensus,
            );
            let identity = digest(
                b"CEC/DPoS/serious-event-reference/v1",
                &[
                    &self.binding,
                    &validator,
                    &v.identity,
                    &[category as u8],
                    &v.reference_height.to_le_bytes(),
                    &v.reference_seconds.to_le_bytes(),
                    &v.reference_nanos.to_le_bytes(),
                    &v.history_digest,
                    &v.trusted_header,
                    &offender.consensus,
                    &offender.attribution_height.to_le_bytes(),
                    &row.finalized_height.to_le_bytes(),
                    &block.block,
                    &block.evidence_hash,
                ],
            );
            let event = SeriousEventReference {
                identity,
                validator,
                evidence: v.identity,
                category,
                reference_height: v.reference_height,
                attribution_height: offender.attribution_height,
                historical_consensus: offender.consensus,
                finalized_height: row.finalized_height,
                finalized_block: block.block,
            };
            if candidates
                .get(&validator)
                .is_none_or(|old| (row.finalized_height, key) < (old.0, old.1))
            {
                candidates.insert(validator, (row.finalized_height, key, event));
            }
        }
        Ok(())
    }
    pub(super) fn validate_serious_evidence(&self) -> Result<()> {
        if self.config.retained_frontier() {
            return self.validate_retained_evidence();
        }
        if !self.config.pr01_h() {
            return if self.evidence_verdicts.is_empty() && self.serious_events.is_empty() {
                Ok(())
            } else {
                Err(Reject::Authorization)
            };
        }
        if self.evidence_verdicts.len() != self.evidence.len()
            || self.evidence_verdicts.len() > MAX_CLAIMS
            || self.serious_events.len() > self.pools.len()
            || self.evidence_verdicts.windows(2).any(|w| {
                (w[0].finalized_height, w[0].verdict.identity)
                    >= (w[1].finalized_height, w[1].verdict.identity)
            })
        {
            return Err(Reject::State);
        }
        let mut seen = BTreeSet::new();
        for row in &self.evidence_verdicts {
            let observed = self
                .evidence
                .iter()
                .find(|e| {
                    e.identity == row.verdict.identity && e.finalized_height == row.finalized_height
                })
                .ok_or(Reject::State)?;
            self.validate_verdict(&row.verdict, observed)?;
            if (row.verdict.disposition == EvidenceDisposition::DuplicateAlreadyRecorded)
                != !seen.insert(row.verdict.identity)
            {
                return Err(Reject::State);
            }
        }
        if self.derive_serious_events()? != self.serious_events {
            return Err(Reject::State);
        }
        Ok(())
    }

    fn first_evidence_verdict(&self, identity: Id) -> Result<Option<FinalizedEvidenceVerdict>> {
        if let Some(archive) = &self.retained_evidence {
            if let Some(record) = archive.first(identity)? {
                return Ok(Some(record));
            }
        }
        Ok(self
            .evidence_verdicts
            .iter()
            .find(|row| {
                row.verdict.identity == identity
                    && row.verdict.disposition != EvidenceDisposition::DuplicateAlreadyRecorded
            })
            .cloned())
    }
    pub(super) fn archive_current_evidence(&mut self) -> Result<()> {
        if self.retained_evidence.is_none() {
            return Ok(());
        }
        if self.in_progress.is_some()
            || self
                .evidence
                .iter()
                .any(|row| row.finalized_height != self.height)
        {
            return Err(Reject::State);
        }
        let scope = self.history_append_scope()?;
        let archive = self.retained_evidence.as_ref().ok_or(Reject::State)?;
        // Reopening selected DATA always performs a full external audit before
        // any effect. An owning live append carries only this exact checked root.
        let mut candidates = archive.checked_candidates(scope)?.ok_or(Reject::Context)?;
        for verdict in &self.evidence_verdicts {
            let observed = self
                .evidence
                .iter()
                .find(|row| {
                    row.identity == verdict.verdict.identity
                        && row.finalized_height == verdict.finalized_height
                })
                .ok_or(Reject::State)?;
            self.validate_observed_evidence(observed)?;
            self.validate_verdict(&verdict.verdict, observed)?;
            self.fold_serious_event(verdict, &mut candidates)?;
        }
        let archive = self.retained_evidence.as_mut().ok_or(Reject::State)?;
        self.monetary
            .as_mut()
            .ok_or(Reject::State)?
            .with_retained_candidate_work(|work, rows| {
                archive.append(&self.evidence, &self.evidence_verdicts, work, rows)
            })?;
        archive.install_checked_candidates(scope, candidates)?;
        self.evidence.clear();
        self.evidence_verdicts.clear();
        Ok(())
    }
    pub(super) fn evidence_rows_at(
        &self,
        height: u64,
    ) -> Result<Vec<(ObservedEvidence, FinalizedEvidenceVerdict)>> {
        if let Some(archive) = &self.retained_evidence {
            let mut rows = archive.at_height(height)?;
            for observed in self
                .evidence
                .iter()
                .filter(|row| row.finalized_height == height)
            {
                let verdict = self
                    .evidence_verdicts
                    .iter()
                    .find(|row| {
                        row.finalized_height == height && row.verdict.identity == observed.identity
                    })
                    .ok_or(Reject::State)?;
                if rows
                    .iter()
                    .any(|(row, _)| row.identity == observed.identity)
                {
                    return Err(Reject::State);
                }
                rows.push((observed.clone(), verdict.clone()));
            }
            Ok(rows)
        } else {
            self.evidence
                .iter()
                .filter(|row| row.finalized_height == height)
                .map(|observed| {
                    let verdict = self
                        .evidence_verdicts
                        .iter()
                        .find(|row| {
                            row.finalized_height == height
                                && row.verdict.identity == observed.identity
                        })
                        .ok_or(Reject::State)?;
                    Ok((observed.clone(), verdict.clone()))
                })
                .collect()
        }
    }
    pub fn checked_observed_evidence_at(&self, height: u64) -> Result<Vec<ObservedEvidence>> {
        if !self.config.pr01_h() {
            return Ok(self
                .evidence
                .iter()
                .filter(|row| row.finalized_height == height)
                .cloned()
                .collect());
        }
        Ok(self
            .evidence_rows_at(height)?
            .into_iter()
            .map(|(row, _)| row)
            .collect())
    }
    pub fn checked_evidence_verdicts_at(
        &self,
        height: u64,
    ) -> Result<Vec<FinalizedEvidenceVerdict>> {
        let mut rows: Vec<_> = self
            .evidence_rows_at(height)?
            .into_iter()
            .map(|(_, row)| row)
            .collect();
        rows.sort_by_key(|row| row.verdict.identity);
        Ok(rows)
    }
    fn validate_observed_evidence(&self, observed: &ObservedEvidence) -> Result<()> {
        let block = self
            .history_record(observed.finalized_height)?
            .ok_or(Reject::State)?;
        if observed.identity == [0; 32]
            || observed.finalized_seconds != block.seconds
            || observed.finalized_nanos != block.nanos
            || observed.offense_nanos >= 1_000_000_000
            || (observed.offense_seconds, observed.offense_nanos)
                > (observed.finalized_seconds, observed.finalized_nanos)
            || observed.offense_height < self.config.initial_height
            || observed.offense_height > observed.finalized_height
            || observed.offense_seconds > observed.finalized_seconds
        {
            return Err(Reject::State);
        }
        Ok(())
    }
    /// Full external audit streams exact old pairs once. Hot checked transitions
    /// extend their owning roots and inspect only the bounded current batch.
    fn validate_retained_evidence(&self) -> Result<()> {
        let archive = self.retained_evidence.as_ref().ok_or(Reject::State)?;
        if self.evidence.len() != self.evidence_verdicts.len()
            || self.evidence.len() > MAX_CLAIMS
            || self.serious_events.len() > self.pools.len()
            || archive.last_height() > self.height
        {
            return Err(Reject::State);
        }
        let scope = self.history_append_scope()?;
        let mut candidates = if let Some(checked) = archive.checked_candidates(scope)? {
            checked
        } else {
            let mut candidates = BTreeMap::new();
            archive.audit_visit(|observed, verdict| {
                self.validate_observed_evidence(observed)?;
                self.validate_verdict(&verdict.verdict, observed)?;
                self.fold_serious_event(verdict, &mut candidates)
            })?;
            candidates
        };
        let archived_candidates = candidates.clone();
        let mut seen = BTreeSet::new();
        for verdict in &self.evidence_verdicts {
            let observed = self
                .evidence
                .iter()
                .find(|row| {
                    row.identity == verdict.verdict.identity
                        && row.finalized_height == verdict.finalized_height
                })
                .ok_or(Reject::State)?;
            if verdict.finalized_height != self.height
                || verdict.finalized_height <= archive.last_height()
                || !seen.insert(observed.identity)
            {
                return Err(Reject::State);
            }
            self.validate_observed_evidence(observed)?;
            self.validate_verdict(&verdict.verdict, observed)?;
            if (archive.first(observed.identity)?.is_some())
                != (verdict.verdict.disposition == EvidenceDisposition::DuplicateAlreadyRecorded)
            {
                return Err(Reject::State);
            }
            self.fold_serious_event(verdict, &mut candidates)?;
        }
        let selected: BTreeMap<_, _> = candidates
            .into_iter()
            .map(|(id, (_, _, event))| (id, event))
            .collect();
        if selected != self.serious_events {
            return Err(Reject::State);
        }
        archive.install_checked_candidates(scope, archived_candidates)?;
        Ok(())
    }
}
