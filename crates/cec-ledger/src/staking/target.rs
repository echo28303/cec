//! Finalized-request selection, separated from effective asset conversion.
use super::*;
use cec_nam::dpos::{Q, split_metadata};
use scheduler::{Request, RequestMode};

#[derive(Clone, PartialEq, Eq)]
pub struct TargetSelection {
    pub height: u64,
    pub operation_index: u32,
    pub quote_backing: Units,
    pub quote_supply: Shares,
    pub original_units: Shares,
    pub target_atoms: u64,
    pub retained_units: Shares,
    pub withdrawn_units: Shares,
    pub source: Id,
    pub original: Metadata,
}

/// Checked S06-T01 integer selector. This is a quote, never payout authority.
pub fn select_target_units(quote: Pool, units: Units, target_atoms: u64) -> Result<(Units, Units)> {
    let (retained, withdrawn) = select_private_target(
        quote.backing,
        quote.supply.into(),
        units.into(),
        target_atoms,
    )?;
    Ok((retained.units()?, withdrawn.units()?))
}

pub(super) fn select_private_target(
    backing: Units,
    supply: Shares,
    units: Shares,
    target_atoms: u64,
) -> Result<(Shares, Shares)> {
    if units == Shares::ZERO || units > supply {
        return Err(Reject::Bounds);
    }
    let target = Units::from_atoms(target_atoms)?;
    if target_atoms == 0 {
        return Ok((Shares::ZERO, units));
    }
    let current = Shares::from(backing).proportional(units, supply)?.0;
    if backing == Units::ZERO || current <= target {
        return Ok((units, Shares::ZERO));
    }
    // target<current<=backing, hence the wide result is <=supply.
    let (floor, remainder) = supply.proportional(target.into(), backing.into())?;
    let retained = floor.checked_add(Shares::new(u128::from(remainder)))?;
    if retained >= units {
        return Ok((units, Shares::ZERO));
    }
    Ok((retained, units.checked_sub(retained)?))
}

impl TargetSelection {
    pub(super) fn pending(&self) -> Result<Metadata> {
        let mut pending = if self.withdrawn_units == Units::ZERO {
            // No encoded zero Reserved note is ever created. This internal
            // economic placeholder is skipped by every exit phase.
            let mut m = self.original.clone();
            m.units = Shares::ZERO;
            m.exposures.clear();
            m
        } else if self.retained_units == Units::ZERO {
            self.original.clone()
        } else {
            split_metadata(&self.original, self.retained_units)?
                .pop()
                .ok_or(Reject::State)?
        };
        pending.class = Class::Reserved;
        pending.reservation = self.source;
        Ok(pending)
    }
    pub(super) fn owner_lock(&self) -> Metadata {
        let mut m = self.original.clone();
        m.class = Class::TargetReserved;
        m.reservation = self.source;
        m
    }
    pub(super) fn validate_quote(&self, backing: Units, supply: Shares) -> Result<()> {
        if self.source == [0; 32]
            || self.original.class != Class::Active
            || self.original.units != self.original_units
            || self.quote_backing != backing
            || self.quote_supply != supply
            || select_private_target(backing, supply, self.original_units, self.target_atoms)?
                != (self.retained_units, self.withdrawn_units)
        {
            return Err(Reject::State);
        }
        if self.retained_units != Units::ZERO && self.withdrawn_units != Units::ZERO {
            split_metadata(&self.original, self.retained_units)?;
        }
        self.owner_lock().encode()?;
        Ok(())
    }
}
impl State {
    pub fn requested_target_metadata(
        &self,
        input: &Metadata,
        target_atoms: u64,
        request: Id,
    ) -> Result<Vec<Metadata>> {
        let selected = self.select_target(input, target_atoms, request, 0)?;
        Ok(vec![selected.owner_lock()])
    }
    pub(super) fn select_target(
        &self,
        input: &Metadata,
        target_atoms: u64,
        request: Id,
        operation_index: u32,
    ) -> Result<TargetSelection> {
        if !self.config.target_withdrawal() || input.class != Class::Active || request == [0; 32] {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        let (backing, supply) = if self.config.pr01_h() {
            (self.owned_assets(input)?, input.units)
        } else {
            let p = self.account(input.pool)?.pool;
            (p.backing, p.supply.into())
        };
        let (retained_units, withdrawn_units) =
            select_private_target(backing, supply, input.units, target_atoms)?;
        let selected = TargetSelection {
            height: self.height,
            operation_index,
            quote_backing: backing,
            quote_supply: supply,
            original_units: input.units,
            target_atoms,
            retained_units,
            withdrawn_units,
            source: request,
            original: input.clone(),
        };
        selected.validate_quote(backing, supply)?;
        self.check_target_horizon_at(self.height, retained_units, withdrawn_units)?;
        if withdrawn_units != Units::ZERO {
            self.requested_metadata(input, withdrawn_units, request)?;
        }
        Ok(selected)
    }
    pub(super) fn check_target_horizon_at(
        &self,
        height: u64,
        retained: impl Into<Shares>,
        withdrawn: impl Into<Shares>,
    ) -> Result<()> {
        let retained = retained.into();
        let withdrawn = withdrawn.into();
        let terminal = self
            .config
            .initial_height
            .checked_add(self.lifetime_native_height() - 1)
            .ok_or(Reject::Bounds)?;
        let snapshot_after = |h: u64| -> Result<u64> {
            let offset = h.checked_sub(self.config.initial_height).unwrap_or(0);
            self.config
                .initial_height
                .checked_add(
                    (offset / self.config.epoch_blocks() + 1)
                        .checked_mul(self.config.epoch_blocks())
                        .ok_or(Reject::Bounds)?,
                )
                .and_then(|h| h.checked_sub(1))
                .ok_or(Reject::Bounds)
        };
        let snapshot = if withdrawn == Units::ZERO {
            // Return ownership, then admit the Active successor's ordinary
            // future request. No phantom exit or native output is reserved.
            snapshot_after(height.checked_add(2).ok_or(Reject::Bounds)?)?
        } else {
            let first = snapshot_after(height)?;
            if retained == Units::ZERO {
                first
            } else {
                first
                    .checked_add(self.config.epoch_blocks())
                    .ok_or(Reject::Bounds)?
            }
        };
        // E=H+2, then realization, Settle, Redeem and ordinary spend. A
        // retained segment is a provisioning boundary, not a terminal economic
        // height. Its owning block/writer gates still require authenticated
        // successor selection and current completion/storage headroom.
        let completion = snapshot.checked_add(6).ok_or(Reject::Bounds)?;
        if !self.config.retained_history() && completion > terminal {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    pub fn target_selection_checked(&self, id: Id) -> Result<Option<TargetSelection>> {
        Ok(self.request_record(id)?.and_then(|r| match r.mode {
            RequestMode::Target(s) => Some(s),
            _ => None,
        }))
    }
    pub fn target_request_statement_checked(&self, id: Id) -> Result<Option<Id>> {
        Ok(self.request_record(id)?.and_then(|r| {
            if matches!(r.mode, RequestMode::Target(_)) {
                Some(r.statement)
            } else {
                None
            }
        }))
    }
    pub fn target_selection(&self, request: Id) -> Option<&TargetSelection> {
        assert!(
            !self.config.retained_frontier(),
            "use checked target selection"
        );
        match &self.requests.get(&request)?.mode {
            RequestMode::Target(s) => Some(s),
            RequestMode::Fixed | RequestMode::Reserve { .. } | RequestMode::Move(_) => None,
        }
    }
    pub fn target_request_statement(&self, request: Id) -> Option<Id> {
        self.target_selection(request)?;
        Some(self.requests.get(&request)?.statement)
    }
    pub fn historical_target_selection(&self, request: Id) -> Result<TargetSelection> {
        self.validate_durable_for_read()?;
        self.target_selection_checked(request)?
            .ok_or(Reject::Context)
    }
    pub fn realized_target_metadata(&self, input: &Metadata) -> Result<Vec<Metadata>> {
        let r = self.target_record(input)?;
        if r.realized {
            return Err(Reject::Conflict);
        }
        self.target_outputs(&r, self.height)
    }
    pub fn historical_realized_target_metadata(
        &self,
        input: &Metadata,
        height: u64,
    ) -> Result<Vec<Metadata>> {
        self.validate_durable_for_read()?;
        if !self.history_record(height)?.is_some() {
            return Err(Reject::Context);
        }
        self.target_outputs(&self.target_record(input)?, height)
    }
    fn target_record(&self, input: &Metadata) -> Result<Request> {
        if input.class != Class::TargetReserved {
            return Err(Reject::Authorization);
        }
        let r = self
            .request_record(input.reservation)?
            .ok_or(Reject::Context)?;
        let RequestMode::Target(s) = &r.mode else {
            return Err(Reject::Context);
        };
        if s.owner_lock() != *input {
            return Err(Reject::Context);
        }
        Ok(r)
    }
    fn target_outputs(&self, r: &Request, height: u64) -> Result<Vec<Metadata>> {
        let RequestMode::Target(s) = &r.mode else {
            return Err(Reject::Context);
        };
        if height <= s.height {
            return Err(Reject::Authorization);
        }
        let mut out = Vec::new();
        if s.retained_units != Units::ZERO {
            let mut retained = if s.withdrawn_units == Units::ZERO {
                s.original.clone()
            } else {
                split_metadata(&s.original, s.retained_units)?.remove(0)
            };
            retained.target_lineage = s.source;
            out.push(retained);
        }
        if s.withdrawn_units != Units::ZERO {
            let result = r.result.as_ref().ok_or(Reject::Authorization)?;
            if result.effective_height > height {
                return Err(Reject::Authorization);
            }
            out.push(result.metadata.clone());
        }
        Ok(out)
    }
}
