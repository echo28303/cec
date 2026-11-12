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
        self.key_excluded_at(consensus, self.height)
    }
    pub(super) fn excluded_at(&self, validator: Id, height: u64) -> bool {
        self.serious_events
            .get(&validator)
            .is_some_and(|event| event.finalized_height <= height)
    }
    pub(super) fn key_excluded_at(&self, consensus: Id, height: u64) -> bool {
        self.serious_events.values().any(|event| {
            event.finalized_height <= height
                && (event.historical_consensus == consensus
                    || (self.config.rotation_history() || self.config.authority_continuity())
                        && self.used_consensus_keys().get(&consensus) == Some(&event.validator))
        })
    }
    pub(super) fn exclude_tombstones(&self, powers: &mut Vec<Power>, height: u64) {
        powers.retain(|power| {
            !self.excluded_at(power.pool, height)
                && !self.key_excluded_at(power.consensus, height)
                && !self.retired_for_selection(power.pool, height)
                && !self.disabled_for_selection(power.pool, height)
        });
        self.rotate_selection(powers, height);
    }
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
            if self
                .evidence_verdicts
                .iter()
                .any(|old| old.verdict.identity == verdict.identity)
            {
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
                if old != &event {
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
                .evidence_verdicts
                .iter()
                .find(|row| {
                    row.verdict.identity == verdict.identity
                        && row.verdict.disposition != DuplicateAlreadyRecorded
                })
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
            .blocks
            .get(&verdict.reference_height)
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
        let mut candidates = BTreeMap::<Id, (u64, (u64, u8, Id, Id), SeriousEventReference)>::new();
        for row in &self.evidence_verdicts {
            let v = &row.verdict;
            if v.disposition != EvidenceDisposition::VerifiedTimely || v.engine_expired {
                continue;
            }
            let category = v.category.ok_or(Reject::State)?;
            let block = self
                .blocks
                .get(&row.finalized_height)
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
        }
        Ok(candidates
            .into_iter()
            .map(|(id, (_, _, event))| (id, event))
            .collect())
    }
    pub(super) fn validate_serious_evidence(&self) -> Result<()> {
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
}
