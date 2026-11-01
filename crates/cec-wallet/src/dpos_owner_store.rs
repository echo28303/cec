//! Claim-private rows live in the sole encrypted wallet and ordinary PNDR archive.
use super::*;
use cec_nam::dpos::{Claim, Statement, Witness};
const PLAN: &[u8] = b"p/dpos-plan/";
const CLAIM: &[u8] = b"p/dpos-claim/";
const CANDIDATE: &[u8] = b"p/dpos-candidate/";
const STATUS: &[u8] = b"dpos-status/";
const LOCK: &[u8] = b"dpos-lock/";
const ADOPT: &[u8] = b"dpos-adopt/";
pub(crate) const MAX_PLANS: usize = 32;

#[derive(Clone, Serialize, Deserialize)]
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
#[derive(Clone, Serialize, Deserialize)]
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
fn adoption_source(s: &Statement) -> Id {
    s.commission_selection.map_or(s.entitlement, |selection| {
        selection.source(s.binding, s.outputs[0].1.pool)
    })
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
    pub(crate) fn dpos_claim_locked(&mut self, nf: &Id) -> Result<bool> {
        Ok(self
            .engine
            .read(current_key(LOCK, nf)?.as_bytes())?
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
        if self.optional::<PlanData>(&key(PLAN, &plan.id))?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.dpos_plans()?.len() >= MAX_PLANS {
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
        if statement.action == cec_nam::dpos::Action::Adopt
            && self
                .engine
                .read(current_key(ADOPT, &adoption_source(statement))?.as_bytes())?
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
        if statement.action == cec_nam::dpos::Action::Adopt {
            batch.current(current_key(ADOPT, &adoption_source(statement))?, &plan.id)?;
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
    ) -> Result<()> {
        let status = self.dpos_status(&plan.id)?;
        if status.tx != Some(tx) {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(old) = status.confirmed {
            return if old == inclusion {
                Ok(())
            } else {
                Err(WalletError::History)
            };
        }
        let statement = plan.public()?;
        let mut batch = self.batch();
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
        for plan in self.dpos_plans()? {
            let witness = plan.witness(secret)?;
            let s = &witness.statement;
            let status = self.dpos_status(&plan.id)?;
            for nf in &s.nullifiers {
                let lock: Id = self
                    .optional(current_key(LOCK, &nf.bytes())?.as_bytes())?
                    .ok_or(WalletError::Artifact)?;
                if lock != plan.id {
                    return Err(WalletError::Artifact);
                }
            }
            if s.action == cec_nam::dpos::Action::Adopt {
                let owner: Id = self
                    .optional(current_key(ADOPT, &adoption_source(s))?.as_bytes())?
                    .ok_or(WalletError::Artifact)?;
                if owner != plan.id {
                    return Err(WalletError::Artifact);
                }
            }
            if let Some(candidate) = self.dpos_candidate(&plan.id)? {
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
