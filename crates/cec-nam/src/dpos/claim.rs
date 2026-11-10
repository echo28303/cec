//! Canonical bounded claim data and private witness construction.
//! These objects authenticate no chain history or economic transition themselves.
use super::{
    Reject, Result,
    proof::Artifacts,
    units::{Q, Shares, Units},
};
use crate::{
    Id, digest,
    genesis_partition::Role,
    note::{self, FieldBytes},
    proof::Membership,
};
use ff::Field;
use pasta_curves::Fp;
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};
pub const MAX_HISTORIES: usize = 2;
pub const MAX_CLAIMS: usize = 4096;
/// One private claim may name an entire retained commission prefix. The ledger
/// statically joins its lifetime block limit to this same 4096-record ceiling;
/// single genesis/funding/move issuances remain <=MAX. Private splitting only
/// partitions these quantities; Mature merging remains asset bounded.
pub const MAX_CLAIM_SHARES: u128 = MAX_CLAIMS as u128 * super::units::MAX as u128;
/// Two histories plus the two independent authenticated lineage IDs.
pub const MAX_METADATA_BYTES: usize = 113 + 72 * MAX_HISTORIES + 32 * 2;
pub const MAX_CLAIM_BYTES: usize = 102 + MAX_METADATA_BYTES;
/// Largest shape: RequestMove, one input and two outputs, all full metadata.
pub const MAX_STATEMENT_BYTES: usize =
    208 + 32 + 3 * (2 + MAX_METADATA_BYTES) + 2 * 32 + 3 * 32 + 32;
pub const EXIT_SECONDS: u64 = 604800;
pub(crate) const CLAIM_TAG: u64 = 0x49324311;
pub(crate) const NF_TAG: u64 = 0x49324312;
pub(crate) const ENTRY_OWNER_TAG: u64 = 0x49324313;
pub(crate) fn entry_owner_tag(owner: FieldBytes, rho: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(note::hash([
        Fp::from(ENTRY_OWNER_TAG),
        owner.field(),
        rho.field(),
    ]))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Pending = 1,
    Committed = 2,
    Active = 3,
    Exit = 4,
    Mature = 5,
    Resolved = 6,
    Reserved = 7,
    /// Owned captured commission asset quanta, carrying no voting power.
    BondedReserve = 8,
    /// Temporarily locked full source units for a finalized target selection.
    TargetReserved = 9,
    /// Full captured Reserve assets locked to one withdrawal request.
    ReserveReserved = 10,
    /// Source share units reserved for one direct move.
    MoveReserved = 11,
    /// Owned native asset quanta pending conversion at the effective boundary.
    PendingEntry = 12,
    /// Never-bonded owned asset quanta, refundable without staking maturity.
    EntryResidual = 13,
}
impl Class {
    pub fn is_reserved(self) -> bool {
        matches!(
            self,
            Self::Reserved
                | Self::TargetReserved
                | Self::ReserveReserved
                | Self::MoveReserved
                | Self::PendingEntry
        )
    }
    pub fn is_shares(self) -> bool {
        matches!(self, Self::Pending | Self::Committed | Self::Active)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exposure {
    pub history: Id,
    pub basis: Shares,
    pub accounted: Units,
    pub paid: Units,
    pub debt: Units,
}
impl Exposure {
    pub fn new(history: Id, basis: impl Into<Shares>) -> Self {
        Self {
            history,
            basis: basis.into(),
            accounted: Units::ZERO,
            paid: Units::ZERO,
            debt: Units::ZERO,
        }
    }
}
/// Shares and share Reserved classes use share units. ReserveReserved uses
/// fixed captured asset quanta. Reserved claims bind one accepted request;
/// TargetReserved retains the entire source ownership. Exit uses asset quanta.
/// Mature contains only the same
/// owner's freely mergeable carry strictly below one native atom.
#[derive(Clone, PartialEq, Eq)]
pub struct Metadata {
    pub pool: Id,
    pub role: Role,
    pub class: Class,
    pub units: Shares,
    pub effective_height: u64,
    pub maturity_seconds: u128,
    pub reservation: Id,
    /// Authenticated target remainder provenance. Closed S07 Exit/Resolved
    /// claims use their accepted exit request here to identify exact held value;
    /// the request retains the predecessor's original target lineage.
    pub target_lineage: Id,
    /// Stable PR01-H lot key linking the retained source obligation. The
    /// authenticated common-state root binds its separate immutable economic body;
    /// this key never incorporates the quote, final power vector or E clock.
    pub move_lineage: Id,
    pub exposures: Vec<Exposure>,
}
impl Metadata {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.pool == [0; 32]
            || self.effective_height == 0
            || self.units.get() > MAX_CLAIM_SHARES
            || self.exposures.len() > MAX_HISTORIES
            || ((self.class.is_shares() || self.class.is_reserved())
                && (self.units == Units::ZERO || self.maturity_seconds != 0))
            || (self.class.is_reserved() != (self.reservation != [0; 32]))
            || (matches!(self.class, Class::Exit | Class::Resolved) && self.maturity_seconds == 0)
            || (matches!(self.class, Class::BondedReserve | Class::ReserveReserved)
                && (self.units == Units::ZERO
                    || self.maturity_seconds != 0
                    || self.role != Role::SelfBond
                    || self.target_lineage != [0; 32]
                    || self.move_lineage != [0; 32]))
            || (self.class == Class::Mature
                && (self.units.get() >= u128::from(Q)
                    || self.maturity_seconds != 0
                    || !self.exposures.is_empty()))
            || self.maturity_seconds > u128::from(u64::MAX) + u128::from(EXIT_SECONDS)
        {
            return Err(Reject::Bounds);
        }
        if matches!(self.class, Class::PendingEntry | Class::EntryResidual)
            && (self.units == Units::ZERO
                || self.maturity_seconds != 0
                || self.target_lineage != [0; 32]
                || self.move_lineage != [0; 32]
                || self.exposures.len() != 1
                || self.exposures[0].basis != self.units
                || (self.class == Class::PendingEntry
                    && self.exposures[0].history != self.reservation))
        {
            return Err(Reject::Bounds);
        }
        if !matches!(
            self.class,
            Class::Pending
                | Class::Committed
                | Class::Active
                | Class::Reserved
                | Class::TargetReserved
                | Class::MoveReserved
        ) {
            self.units.units()?;
        }
        let mut b = b"DPCM\x07\x00".to_vec();
        b[5] = u8::from(self.target_lineage != [0; 32])
            | (u8::from(self.move_lineage != [0; 32]) << 1);
        b.extend(self.pool);
        b.push(match self.role {
            Role::SelfBond => 1,
            Role::Delegation => 2,
        });
        b.push(self.class as u8);
        b.extend(self.units.encode());
        b.extend(self.effective_height.to_le_bytes());
        b.extend(self.maturity_seconds.to_le_bytes());
        b.extend(self.reservation);
        b.push(self.exposures.len() as u8);
        let mut previous = None;
        for e in &self.exposures {
            if e.history == [0; 32]
                || e.basis == Units::ZERO
                || e.basis.get() > MAX_CLAIM_SHARES
                || previous.is_some_and(|p| p >= e.history)
                || (self.class != Class::Resolved
                    && (e.accounted != Units::ZERO
                        || e.paid != Units::ZERO
                        || e.debt != Units::ZERO))
            {
                return Err(Reject::Encoding);
            }
            previous = Some(e.history);
            b.extend(e.history);
            b.extend(e.basis.encode());
            b.extend(e.accounted.encode());
            b.extend(e.paid.encode());
            b.extend(e.debt.encode());
        }
        if self.target_lineage != [0; 32] {
            b.extend(self.target_lineage);
        }
        if self.move_lineage != [0; 32] {
            b.extend(self.move_lineage);
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 113 || b.len() > MAX_METADATA_BYTES || &b[..5] != b"DPCM\x07" || b[5] > 3 {
            return Err(Reject::Encoding);
        }
        let count = b[112] as usize;
        if count > MAX_HISTORIES || b.len() != 113 + 72 * count + 32 * b[5].count_ones() as usize {
            return Err(Reject::Encoding);
        }
        let exposures = b[113..113 + 72 * count]
            .chunks_exact(72)
            .map(|e| {
                Ok(Exposure {
                    history: e[..32].try_into().unwrap(),
                    basis: Shares::decode(&e[32..48])?,
                    accounted: Units::decode(&e[48..56])?,
                    paid: Units::decode(&e[56..64])?,
                    debt: Units::decode(&e[64..72])?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let value = Self {
            pool: b[6..38].try_into().unwrap(),
            role: match b[38] {
                1 => Role::SelfBond,
                2 => Role::Delegation,
                _ => return Err(Reject::Encoding),
            },
            class: match b[39] {
                1 => Class::Pending,
                2 => Class::Committed,
                3 => Class::Active,
                4 => Class::Exit,
                5 => Class::Mature,
                6 => Class::Resolved,
                7 => Class::Reserved,
                8 => Class::BondedReserve,
                9 => Class::TargetReserved,
                10 => Class::ReserveReserved,
                11 => Class::MoveReserved,
                12 => Class::PendingEntry,
                13 => Class::EntryResidual,
                _ => return Err(Reject::Encoding),
            },
            units: Shares::decode(&b[40..56])?,
            effective_height: u64::from_le_bytes(b[56..64].try_into().unwrap()),
            maturity_seconds: u128::from_le_bytes(b[64..80].try_into().unwrap()),
            reservation: b[80..112].try_into().unwrap(),
            target_lineage: if b[5] & 1 != 0 {
                b[113 + 72 * count..145 + 72 * count].try_into().unwrap()
            } else {
                [0; 32]
            },
            move_lineage: if b[5] & 2 != 0 {
                b[b.len() - 32..].try_into().unwrap()
            } else {
                [0; 32]
            },
            exposures,
        };
        if value.encode()? != b {
            return Err(Reject::Encoding);
        }
        Ok(value)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/claim-public-facts/v1",
            &[&self.encode()?],
        ))
    }
    /// Terminal append budget: each additional history, full exit request,
    /// realization, approved liability resolution, redemption, and eventual
    /// mature-carry merge.
    /// Mature merges free two/use one reserve.
    pub fn reserved_slots(&self) -> u32 {
        if self.class == Class::PendingEntry {
            11
        } else if self.class == Class::EntryResidual {
            2
        } else if self.class.is_shares() {
            (MAX_HISTORIES - self.exposures.len()) as u32 + 5
        } else if self.class == Class::MoveReserved {
            // Two realization appends, a destination Active with one local
            // history (six slots), and an optional source residual (three).
            // Source liability lives once in the linked immutable move result.
            11
        } else if self.class == Class::TargetReserved {
            // Two realization appends plus the retained Active future rights
            // and the Exit/Settle/Redeem/carry chain.
            (MAX_HISTORIES - self.exposures.len()) as u32 + 10
        } else if self.class == Class::BondedReserve {
            5
        } else if matches!(self.class, Class::Reserved | Class::ReserveReserved) {
            4
        } else if self.class == Class::Exit {
            3
        } else if self.class == Class::Resolved {
            2
        } else {
            1
        }
    }
}
#[derive(Clone)]
pub struct Claim {
    pub(crate) owner: FieldBytes,
    pub(crate) origin: Id,
    pub(crate) rho: FieldBytes,
    pub metadata: Metadata,
}
impl Claim {
    pub fn commitment(&self, binding: Id, profile: Id) -> Result<FieldBytes> {
        if self.owner.is_zero() || self.rho.is_zero() || self.origin == [0; 32] {
            return Err(Reject::Authorization);
        }
        let values = [
            note::asset_limbs(binding).to_vec(),
            note::asset_limbs(profile).to_vec(),
            note::asset_limbs(self.origin).to_vec(),
            note::asset_limbs(self.metadata.identity()?).to_vec(),
            vec![self.owner.field(), self.rho.field()],
        ]
        .concat();
        Ok(FieldBytes::from_field(
            values
                .into_iter()
                .fold(Fp::from(CLAIM_TAG), |h, x| note::hash([h, x])),
        ))
    }
    pub fn nullifier(&self, binding: Id, profile: Id, secret: Fp) -> Result<FieldBytes> {
        if note::owner(secret).map_err(|_| Reject::Authorization)? != self.owner.field() {
            return Err(Reject::Authorization);
        }
        Ok(FieldBytes::from_field(note::hash([
            Fp::from(NF_TAG),
            secret,
            self.commitment(binding, profile)?.field(),
        ])))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Adopt = 1,
    Split = 2,
    AttachSelectedHistory = 3,
    Exit = 4,
    Redeem = 5,
    Merge = 6,
    Settle = 7,
    RequestExit = 8,
    RealizeExit = 9,
    /// Owner association checked after this block's funded rewards by the common reducer.
    AdoptCommission = 10,
    /// ALL_CURRENT_AT_EXECUTION: authorize the live reserve source, not a quote.
    CaptureReserve = 11,
    /// Realize one immutable captured result into a nonspendable owned claim.
    RealizeReserve = 12,
    /// Authorize this exact retained native-atom target at finalized execution.
    RequestTarget = 13,
    /// Realize the immutable target selection into Active and/or Exit rights.
    RealizeTarget = 14,
    /// Withdraw the entire accepted captured Reserve in asset quanta.
    RequestReserve = 15,
    /// Reserve exact source shares for an authenticated destination.
    RequestMove = 16,
    /// Materialize the immutable move result without repricing.
    RealizeMove = 17,
    /// Debit exact liquid CEC principal and retain its same-owner pending right.
    Deposit = 18,
    /// Materialize the accepted activation result without repricing.
    RealizeEntry = 19,
    /// Return never-bonded principal without a staking maturity delay.
    RefundEntry = 20,
}
impl Action {
    pub fn owner_association(self) -> bool {
        matches!(
            self,
            Self::Adopt
                | Self::AdoptCommission
                | Self::CaptureReserve
                | Self::RealizeReserve
                | Self::Deposit
        )
    }
}
/// A live Reserve generation. Rewards never advance this predecessor; every
/// committed live consumer does. SHARE prefixes use their separate selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReserveSelection {
    pub pool: Id,
    pub predecessor: u64,
}
impl ReserveSelection {
    pub fn source(self, binding: Id) -> Id {
        digest(
            b"CEC/DPoS/commission-reserve-source/v1",
            &[&binding, &self.pool, &self.predecessor.to_le_bytes()],
        )
    }
}
/// A bounded selector into authenticated cumulative SHARE accrual. The reducer
/// checks the live predecessor and reconstructs all selected economics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommissionSelection {
    pub predecessor: u64,
    pub through_height: u64,
}
impl CommissionSelection {
    /// Overlapping cutoffs from one predecessor are one signing obligation.
    pub fn source(self, binding: Id, pool: Id) -> Id {
        digest(
            b"CEC/DPoS/commission-share-source/v1",
            &[&binding, &pool, &[1], &self.predecessor.to_le_bytes()],
        )
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    /// Full authenticated ordinary NAM context identity, bound in this same proof.
    pub nam_context: Id,
    /// Ordinary accepted native note-tree anchor, separate from the claim root.
    pub native_root: FieldBytes,
    pub binding: Id,
    pub profile: Id,
    /// Authenticated retained claim-state anchor; changes only with claim state.
    /// Live consumption/economic authority is checked independently by the reducer.
    pub checkpoint: Id,
    pub action: Action,
    pub entitlement: Id,
    pub commission_selection: Option<CommissionSelection>,
    pub reserve_selection: Option<ReserveSelection>,
    /// Present exactly for RequestTarget; zero means full exit, never a default.
    pub target_atoms: Option<u64>,
    /// Present exactly for RequestMove; the reserved output authenticates units.
    pub move_destination: Option<Id>,
    /// Genesis association owner; for Deposit, a fresh owner tag blinded by
    /// the pending claim rho. Deposit never publishes its stable private owner.
    pub genesis_owner: FieldBytes,
    pub root: FieldBytes,
    pub nullifiers: Vec<FieldBytes>,
    pub inputs: Vec<Metadata>,
    pub outputs: Vec<(FieldBytes, Metadata)>,
    pub payout_atoms: u64,
    /// Ordinary native note commitment, proved to the same private claim owner.
    pub payout_commitment: Option<FieldBytes>,
}
impl Statement {
    pub(crate) fn fields(&self) -> Result<Vec<Fp>> {
        if [
            self.binding,
            self.profile,
            self.checkpoint,
            self.nam_context,
        ]
        .contains(&[0; 32])
        {
            return Err(Reject::Context);
        }
        if self.native_root.is_zero() {
            return Err(Reject::Context);
        }
        if self.commission_selection.is_some_and(|s| {
            !matches!(self.action, Action::Adopt | Action::AdoptCommission)
                || s.predecessor >= s.through_height
                || self.outputs.len() != 1
                || self.outputs[0].1.role != Role::SelfBond
                || self.outputs[0].1.class != Class::Active
        }) {
            return Err(Reject::Encoding);
        }
        if (self.action == Action::RequestTarget) != self.target_atoms.is_some() {
            return Err(Reject::Encoding);
        }
        if (self.action == Action::RequestMove) != self.move_destination.is_some()
            || self.move_destination.is_some_and(|destination| {
                destination == [0; 32]
                    || self.inputs.len() != 1
                    || destination == self.inputs[0].pool
            })
        {
            return Err(Reject::Encoding);
        }
        let reserve_output = self.outputs.len() == 1
            && self.outputs[0].1.role == Role::SelfBond
            && self.outputs[0].1.class == Class::BondedReserve
            && self.outputs[0].1.units != Units::ZERO;
        match self.action {
            Action::CaptureReserve => {
                let selection = self.reserve_selection.ok_or(Reject::Encoding)?;
                if selection.pool == [0; 32]
                    || selection.predecessor == u64::MAX
                    || self.entitlement != selection.source(self.binding)
                    || self.commission_selection.is_some()
                {
                    return Err(Reject::Encoding);
                }
            }
            Action::RealizeReserve => {
                if !reserve_output || self.reserve_selection.is_some() {
                    return Err(Reject::Encoding);
                }
            }
            Action::Adopt | Action::AdoptCommission => {
                if self.reserve_selection.is_some_and(|selection| {
                    !reserve_output
                        || selection.pool != self.outputs[0].1.pool
                        || selection.predecessor == u64::MAX
                        || self.commission_selection.is_some()
                }) {
                    return Err(Reject::Encoding);
                }
            }
            _ if self.reserve_selection.is_some() => return Err(Reject::Encoding),
            _ => (),
        }
        let shape = (self.inputs.len(), self.outputs.len());
        let valid = match self.action {
            Action::Adopt | Action::AdoptCommission | Action::RealizeReserve | Action::Deposit => {
                shape == (0, 1)
            }
            Action::CaptureReserve => shape == (0, 0),
            Action::Split => shape == (1, 2),
            Action::AttachSelectedHistory | Action::RequestExit => {
                matches!(shape, (1, 1) | (1, 2))
            }
            Action::Exit
            | Action::Redeem
            | Action::Settle
            | Action::RealizeExit
            | Action::RequestReserve
            | Action::RefundEntry => shape == (1, 1),
            Action::Merge => shape == (2, 1),
            Action::RequestTarget => shape == (1, 1),
            Action::RealizeTarget
            | Action::RequestMove
            | Action::RealizeMove
            | Action::RealizeEntry => {
                matches!(shape, (1, 1) | (1, 2))
            }
        };
        if !valid
            || self.nullifiers.len() != shape.0
            || self.payout_atoms > crate::supply::TOTAL_CEC as u64
            || ((self.payout_atoms > 0) != self.payout_commitment.is_some())
            || self.payout_commitment.is_some_and(|cm| cm.is_zero())
            || (self.payout_atoms > 0
                && !matches!(
                    self.action,
                    Action::Redeem | Action::Merge | Action::RefundEntry
                ))
        {
            return Err(Reject::Encoding);
        }
        if self.action == Action::Deposit {
            let metadata = &self.outputs[0].1;
            if metadata.class != Class::PendingEntry
                || metadata.reservation != self.entitlement
                || metadata.units.get() % u128::from(Q) != 0
                || self.principal_atoms()? == 0
            {
                return Err(Reject::Encoding);
            }
        }
        let mut fields = [
            note::asset_limbs(self.binding).to_vec(),
            note::asset_limbs(self.profile).to_vec(),
            note::asset_limbs(self.checkpoint).to_vec(),
            vec![Fp::from(self.action as u64), Fp::from(self.payout_atoms)],
        ]
        .concat();
        if self.action.owner_association() {
            if self.entitlement == [0; 32]
                || self.genesis_owner.is_zero()
                || !self.root.is_zero()
                || self.payout_atoms != 0
            {
                return Err(Reject::Encoding);
            }
            fields.extend(note::asset_limbs(self.entitlement));
            fields.push(self.genesis_owner.field());
        } else {
            if self.entitlement != [0; 32]
                || !self.genesis_owner.is_zero()
                || self.root.is_zero()
                || self.nullifiers.iter().any(|n| n.is_zero())
                || self
                    .nullifiers
                    .iter()
                    .map(|n| n.bytes())
                    .collect::<BTreeSet<_>>()
                    .len()
                    != shape.0
            {
                return Err(Reject::Encoding);
            }
            fields.push(self.root.field());
            for (n, m) in self.nullifiers.iter().zip(&self.inputs) {
                fields.push(n.field());
                fields.extend(note::asset_limbs(m.identity()?));
            }
        }
        for (cm, m) in &self.outputs {
            if cm.is_zero() {
                return Err(Reject::Bounds);
            }
            fields.push(cm.field());
            fields.extend(note::asset_limbs(m.identity()?));
        }
        fields.push(
            self.payout_commitment
                .unwrap_or(FieldBytes::from_field(Fp::ZERO))
                .field(),
        );
        fields.push(self.native_root.field());
        fields.extend(note::asset_limbs(self.nam_context));
        let selection = self.commission_selection.unwrap_or(CommissionSelection {
            predecessor: 0,
            through_height: 0,
        });
        fields.push(Fp::from(selection.predecessor));
        fields.push(Fp::from(selection.through_height));
        let reserve = self.reserve_selection.unwrap_or(ReserveSelection {
            pool: [0; 32],
            predecessor: 0,
        });
        fields.extend(note::asset_limbs(reserve.pool));
        fields.push(Fp::from(reserve.predecessor));
        // A separate constrained 64-bit public instance; the action distinguishes
        // an authorized zero target from the inactive zero on ordinary actions.
        fields.push(Fp::from(self.target_atoms.unwrap_or(0)));
        fields.extend(note::asset_limbs(self.move_destination.unwrap_or([0; 32])));
        fields.push(Fp::from(u64::from(self.deposit_public_owner())));
        Ok(fields)
    }
    pub fn deposit_public_owner(&self) -> bool {
        self.action == Action::Deposit
            && self
                .outputs
                .first()
                .is_some_and(|(_, metadata)| metadata.role == Role::SelfBond)
    }
    /// Exact native principal removed from liquid notes; fee is independent.
    pub fn principal_atoms(&self) -> Result<u64> {
        if self.action != Action::Deposit {
            return Ok(0);
        }
        let metadata = &self.outputs.first().ok_or(Reject::Encoding)?.1;
        if metadata.class != Class::PendingEntry || metadata.units.get() % u128::from(Q) != 0 {
            return Err(Reject::Encoding);
        }
        Ok(metadata.units.units()?.get() / Q)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.fields()?;
        let mut b = b"DPCS\x09\x00".to_vec();
        b.extend(self.binding);
        b.extend(self.profile);
        b.extend(self.checkpoint);
        b.push(self.action as u8);
        b.extend(self.payout_atoms.to_le_bytes());
        b.extend(self.entitlement);
        b.extend(self.genesis_owner.bytes());
        b.extend(self.root.bytes());
        b.push(self.outputs.len() as u8);
        for n in &self.nullifiers {
            b.extend(n.bytes());
        }
        for m in self
            .inputs
            .iter()
            .chain(self.outputs.iter().map(|(_, m)| m))
        {
            let bytes = m.encode()?;
            b.extend((bytes.len() as u16).to_le_bytes());
            b.extend(bytes);
        }
        for (cm, _) in &self.outputs {
            b.extend(cm.bytes());
        }
        b.extend(
            self.payout_commitment
                .unwrap_or(FieldBytes::from_field(Fp::ZERO))
                .bytes(),
        );
        b.extend(self.native_root.bytes());
        b.extend(self.nam_context);
        if matches!(self.action, Action::Adopt | Action::AdoptCommission) {
            b.push(u8::from(self.commission_selection.is_some()));
            if let Some(selection) = self.commission_selection {
                b.extend(selection.predecessor.to_le_bytes());
                b.extend(selection.through_height.to_le_bytes());
            }
        }
        if matches!(
            self.action,
            Action::Adopt | Action::AdoptCommission | Action::CaptureReserve
        ) {
            b.push(u8::from(self.reserve_selection.is_some()));
            if let Some(selection) = self.reserve_selection {
                b.extend(selection.pool);
                b.extend(selection.predecessor.to_le_bytes());
            }
        }
        if let Some(target) = self.target_atoms {
            b.extend(target.to_le_bytes());
        }
        if let Some(destination) = self.move_destination {
            b.extend(destination);
        }
        if b.len() > MAX_STATEMENT_BYTES {
            return Err(Reject::Bounds);
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 304 || b.len() > MAX_STATEMENT_BYTES || &b[..6] != b"DPCS\x09\x00" {
            return Err(Reject::Encoding);
        }
        let action = match b[102] {
            1 => Action::Adopt,
            10 => Action::AdoptCommission,
            11 => Action::CaptureReserve,
            12 => Action::RealizeReserve,
            13 => Action::RequestTarget,
            14 => Action::RealizeTarget,
            15 => Action::RequestReserve,
            16 => Action::RequestMove,
            17 => Action::RealizeMove,
            18 => Action::Deposit,
            19 => Action::RealizeEntry,
            20 => Action::RefundEntry,
            2 => Action::Split,
            3 => Action::AttachSelectedHistory,
            4 => Action::Exit,
            5 => Action::Redeem,
            6 => Action::Merge,
            7 => Action::Settle,
            8 => Action::RequestExit,
            9 => Action::RealizeExit,
            _ => return Err(Reject::Encoding),
        };
        let ni = if action.owner_association() {
            0
        } else if action == Action::Merge {
            2
        } else {
            1
        };
        let no = b[207] as usize;
        if no > 2 || (no == 0 && action != Action::CaptureReserve) {
            return Err(Reject::Encoding);
        }
        let mut offset = 208;
        let mut nullifiers = vec![];
        let field = |start: usize| {
            FieldBytes::new(
                b.get(start..start + 32)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            )
            .map_err(|_| Reject::Encoding)
        };
        for _ in 0..ni {
            nullifiers.push(field(offset)?);
            offset += 32;
        }
        let mut metadata = vec![];
        for _ in 0..ni + no {
            let len = u16::from_le_bytes(
                b.get(offset..offset + 2)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            offset += 2;
            if len > MAX_METADATA_BYTES {
                return Err(Reject::Bounds);
            }
            metadata.push(Metadata::decode(
                b.get(offset..offset + len).ok_or(Reject::Encoding)?,
            )?);
            offset += len;
        }
        let outputs_meta = metadata.split_off(ni);
        let mut outputs = vec![];
        for m in outputs_meta {
            outputs.push((field(offset)?, m));
            offset += 32;
        }
        let payout = field(offset)?;
        offset += 32;
        let native_root = field(offset)?;
        offset += 32;
        let nam_context = b
            .get(offset..offset + 32)
            .ok_or(Reject::Encoding)?
            .try_into()
            .unwrap();
        offset += 32;
        let commission_selection = if matches!(action, Action::Adopt | Action::AdoptCommission) {
            let tag = *b.get(offset).ok_or(Reject::Encoding)?;
            offset += 1;
            match tag {
                0 => None,
                1 => {
                    let predecessor = u64::from_le_bytes(
                        b.get(offset..offset + 8)
                            .ok_or(Reject::Encoding)?
                            .try_into()
                            .unwrap(),
                    );
                    let through_height = u64::from_le_bytes(
                        b.get(offset + 8..offset + 16)
                            .ok_or(Reject::Encoding)?
                            .try_into()
                            .unwrap(),
                    );
                    offset += 16;
                    Some(CommissionSelection {
                        predecessor,
                        through_height,
                    })
                }
                _ => return Err(Reject::Encoding),
            }
        } else {
            None
        };
        let reserve_selection = if matches!(
            action,
            Action::Adopt | Action::AdoptCommission | Action::CaptureReserve
        ) {
            let tag = *b.get(offset).ok_or(Reject::Encoding)?;
            offset += 1;
            match tag {
                0 => None,
                1 => {
                    let pool = b
                        .get(offset..offset + 32)
                        .ok_or(Reject::Encoding)?
                        .try_into()
                        .unwrap();
                    let predecessor = u64::from_le_bytes(
                        b.get(offset + 32..offset + 40)
                            .ok_or(Reject::Encoding)?
                            .try_into()
                            .unwrap(),
                    );
                    offset += 40;
                    Some(ReserveSelection { pool, predecessor })
                }
                _ => return Err(Reject::Encoding),
            }
        } else {
            None
        };
        let target_atoms = if action == Action::RequestTarget {
            let value = u64::from_le_bytes(
                b.get(offset..offset + 8)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .unwrap(),
            );
            offset += 8;
            Some(value)
        } else {
            None
        };
        let move_destination = if action == Action::RequestMove {
            let destination = b
                .get(offset..offset + 32)
                .ok_or(Reject::Encoding)?
                .try_into()
                .unwrap();
            offset += 32;
            Some(destination)
        } else {
            None
        };
        if offset != b.len() {
            return Err(Reject::Encoding);
        }
        let statement = Self {
            nam_context,
            native_root,
            binding: b[6..38].try_into().unwrap(),
            profile: b[38..70].try_into().unwrap(),
            checkpoint: b[70..102].try_into().unwrap(),
            action,
            payout_atoms: u64::from_le_bytes(b[103..111].try_into().unwrap()),
            payout_commitment: (!payout.is_zero()).then_some(payout),
            entitlement: b[111..143].try_into().unwrap(),
            commission_selection,
            reserve_selection,
            target_atoms,
            move_destination,
            genesis_owner: field(143)?,
            root: field(175)?,
            nullifiers,
            inputs: metadata,
            outputs,
        };
        if statement.encode()? != b {
            return Err(Reject::Encoding);
        }
        Ok(statement)
    }
}
#[derive(Clone)]
pub struct Evidence {
    pub statement: Statement,
    pub proof: Vec<u8>,
}
#[derive(Clone)]
pub struct Witness {
    pub(crate) secret: Fp,
    pub(crate) inputs: Vec<Claim>,
    pub(crate) memberships: Vec<Membership>,
    pub(crate) outputs: Vec<Claim>,
    pub(crate) payout: Option<note::Opening>,
    pub statement: Statement,
}

impl Claim {
    /// Fresh association data, not entitlement, inclusion or spending authority.
    pub fn new(secret: Fp, origin: Id, metadata: Metadata) -> Result<Self> {
        use rand::{rand_core::UnwrapErr, rngs::SysRng};
        let owner = FieldBytes::from_field(note::owner(secret).map_err(|_| Reject::Authorization)?);
        let mut rho = Fp::random(&mut UnwrapErr(SysRng));
        while rho == Fp::ZERO {
            rho = Fp::random(&mut UnwrapErr(SysRng));
        }
        let claim = Self {
            owner,
            origin,
            rho: FieldBytes::from_field(rho),
            metadata,
        };
        claim.validate()?;
        Ok(claim)
    }
    fn validate(&self) -> Result<()> {
        if self.owner.is_zero() || self.rho.is_zero() || self.origin == [0; 32] {
            return Err(Reject::Authorization);
        }
        self.metadata.encode()?;
        Ok(())
    }
    pub fn owner(&self) -> FieldBytes {
        self.owner
    }
    pub fn origin(&self) -> Id {
        self.origin
    }
    /// Contains private owner association and rho. Encrypt before persistence or delivery.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut b = Zeroizing::new(b"DPCC\x01\x00".to_vec());
        b.extend(self.owner.bytes());
        b.extend(self.origin);
        b.extend(self.rho.bytes());
        b.extend(self.metadata.encode()?);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if !(207..=MAX_CLAIM_BYTES).contains(&b.len()) || &b[..6] != b"DPCC\x01\x00" {
            return Err(Reject::Encoding);
        }
        let field = |bytes: &[u8]| {
            FieldBytes::new(bytes.try_into().map_err(|_| Reject::Encoding)?)
                .map_err(|_| Reject::Encoding)
        };
        let claim = Self {
            owner: field(&b[6..38])?,
            origin: b[38..70].try_into().unwrap(),
            rho: field(&b[70..102])?,
            metadata: Metadata::decode(&b[102..])?,
        };
        claim.validate()?;
        Ok(claim)
    }
}
impl Drop for Claim {
    fn drop(&mut self) {
        self.owner.zeroize();
        self.origin.zeroize();
        self.rho.zeroize();
    }
}

impl Evidence {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.proof.is_empty() || self.proof.len() > 65536 {
            return Err(Reject::Encoding);
        }
        let statement = self.statement.encode()?;
        let mut b = b"DPCE\x01\x00".to_vec();
        b.extend((statement.len() as u16).to_le_bytes());
        b.extend(statement);
        b.extend((self.proof.len() as u32).to_le_bytes());
        b.extend(&self.proof);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 12 || b.len() > 65536 + MAX_STATEMENT_BYTES + 12 || &b[..6] != b"DPCE\x01\x00"
        {
            return Err(Reject::Encoding);
        }
        let n = u16::from_le_bytes(b[6..8].try_into().unwrap()) as usize;
        if n > MAX_STATEMENT_BYTES || 8 + n + 4 > b.len() {
            return Err(Reject::Encoding);
        }
        let statement = Statement::decode(&b[8..8 + n])?;
        let len = u32::from_le_bytes(b[8 + n..12 + n].try_into().unwrap()) as usize;
        if len == 0 || len > 65536 || 12 + n + len != b.len() {
            return Err(Reject::Encoding);
        }
        Ok(Self {
            statement,
            proof: b[12 + n..].to_vec(),
        })
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"CEC/DPoS/evidence/v1", &[&self.encode()?]))
    }
}

impl Witness {
    pub fn adoption(
        binding: Id,
        checkpoint: Id,
        entitlement: Id,
        secret: Fp,
        metadata: Metadata,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        let profile = Artifacts::profile();
        let claim = Claim::new(secret, entitlement, metadata)?;
        let statement = Statement {
            nam_context,
            native_root,
            binding,
            profile,
            checkpoint,
            action: Action::Adopt,
            entitlement,
            commission_selection: None,
            reserve_selection: None,
            target_atoms: None,
            move_destination: None,
            genesis_owner: claim.owner,
            root: FieldBytes::from_field(Fp::ZERO),
            nullifiers: vec![],
            inputs: vec![],
            outputs: vec![(claim.commitment(binding, profile)?, claim.metadata.clone())],
            payout_atoms: 0,
            payout_commitment: None,
        };
        statement.fields()?;
        Ok(Self {
            secret,
            inputs: vec![],
            memberships: vec![],
            outputs: vec![claim],
            payout: None,
            statement,
        })
    }
    /// Fresh funded pending entitlement. Funding and fee proof is joined by NAM.
    #[allow(clippy::too_many_arguments)]
    pub fn deposit(
        binding: Id,
        checkpoint: Id,
        source: Id,
        secret: Fp,
        metadata: Metadata,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        let mut witness = Self::adoption(
            binding,
            checkpoint,
            source,
            secret,
            metadata,
            nam_context,
            native_root,
        )?;
        witness.statement.action = Action::Deposit;
        witness.statement.genesis_owner = if witness.statement.deposit_public_owner() {
            witness.outputs[0].owner
        } else {
            entry_owner_tag(witness.outputs[0].owner, witness.outputs[0].rho)
        };
        witness.statement.fields()?;
        Ok(witness)
    }
    /// Post-reward projection; only the common finalized reducer grants economic adoption.
    #[allow(clippy::too_many_arguments)]
    pub fn commission_adoption(
        binding: Id,
        checkpoint: Id,
        entitlement: Id,
        secret: Fp,
        metadata: Metadata,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        let mut witness = Self::adoption(
            binding,
            checkpoint,
            entitlement,
            secret,
            metadata,
            nam_context,
            native_root,
        )?;
        witness.statement.action = Action::AdoptCommission;
        witness.statement.fields()?;
        Ok(witness)
    }
    /// Authorize all then-current live Reserve at eventual pre-reward execution.
    /// No amount, result identity, completion height or claim opening is quoted.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_capture(
        binding: Id,
        checkpoint: Id,
        selection: ReserveSelection,
        secret: Fp,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        let statement = Statement {
            nam_context,
            native_root,
            binding,
            profile: Artifacts::profile(),
            checkpoint,
            action: Action::CaptureReserve,
            entitlement: selection.source(binding),
            commission_selection: None,
            reserve_selection: Some(selection),
            target_atoms: None,
            move_destination: None,
            genesis_owner: FieldBytes::from_field(
                note::owner(secret).map_err(|_| Reject::Authorization)?,
            ),
            root: FieldBytes::from_field(Fp::ZERO),
            nullifiers: vec![],
            inputs: vec![],
            outputs: vec![],
            payout_atoms: 0,
            payout_commitment: None,
        };
        statement.fields()?;
        Ok(Self {
            secret,
            inputs: vec![],
            memberships: vec![],
            outputs: vec![],
            payout: None,
            statement,
        })
    }
    /// Owner association to the exact immutable result and bonded metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_realization(
        binding: Id,
        checkpoint: Id,
        result: Id,
        secret: Fp,
        metadata: Metadata,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        let mut witness = Self::adoption(
            binding,
            checkpoint,
            result,
            secret,
            metadata,
            nam_context,
            native_root,
        )?;
        witness.statement.action = Action::RealizeReserve;
        witness.statement.fields()?;
        Ok(witness)
    }
    /// Bind a live Reserve generation to a direct Reserve adoption.
    pub fn with_reserve_selection(mut self, selection: ReserveSelection) -> Result<Self> {
        self.statement.reserve_selection = Some(selection);
        self.statement.fields()?;
        Ok(self)
    }
    /// Bind a finalized-prefix selector in the same owner association proof.
    pub fn with_commission_selection(mut self, selection: CommissionSelection) -> Result<Self> {
        self.statement.commission_selection = Some(selection);
        self.statement.fields()?;
        Ok(self)
    }
    /// Supply actual retained claims and paths. Economic outputs and the claim-state
    /// anchor remain subject to independent live ledger checks after proof verification.
    #[allow(clippy::too_many_arguments)]
    pub fn continuation(
        binding: Id,
        checkpoint: Id,
        root: FieldBytes,
        inputs: &[Claim],
        memberships: Vec<Membership>,
        secret: Fp,
        outputs: Vec<Metadata>,
        action: Action,
        payout: Option<note::Opening>,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        Self::continuation_with_intent(
            binding,
            checkpoint,
            root,
            inputs,
            memberships,
            secret,
            outputs,
            action,
            payout,
            nam_context,
            native_root,
            None,
            None,
        )
    }
    /// Authorize one exact public target while consuming the original Active claim.
    /// Economic selection is deferred to the finalized common ledger operation.
    #[allow(clippy::too_many_arguments)]
    pub fn target_request(
        binding: Id,
        checkpoint: Id,
        root: FieldBytes,
        inputs: &[Claim],
        memberships: Vec<Membership>,
        secret: Fp,
        output: Metadata,
        target_atoms: u64,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        Self::continuation_with_intent(
            binding,
            checkpoint,
            root,
            inputs,
            memberships,
            secret,
            vec![output],
            Action::RequestTarget,
            None,
            nam_context,
            native_root,
            Some(target_atoms),
            None,
        )
    }
    /// Authorize exact reserved source units and one destination with the original nullifier.
    #[allow(clippy::too_many_arguments)]
    pub fn move_request(
        binding: Id,
        checkpoint: Id,
        root: FieldBytes,
        inputs: &[Claim],
        memberships: Vec<Membership>,
        secret: Fp,
        outputs: Vec<Metadata>,
        destination: Id,
        nam_context: Id,
        native_root: FieldBytes,
    ) -> Result<Self> {
        Self::continuation_with_intent(
            binding,
            checkpoint,
            root,
            inputs,
            memberships,
            secret,
            outputs,
            Action::RequestMove,
            None,
            nam_context,
            native_root,
            None,
            Some(destination),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn continuation_with_intent(
        binding: Id,
        checkpoint: Id,
        root: FieldBytes,
        inputs: &[Claim],
        memberships: Vec<Membership>,
        secret: Fp,
        outputs: Vec<Metadata>,
        action: Action,
        payout: Option<note::Opening>,
        nam_context: Id,
        native_root: FieldBytes,
        target_atoms: Option<u64>,
        move_destination: Option<Id>,
    ) -> Result<Self> {
        if inputs.is_empty()
            || inputs.len() > 2
            || memberships.len() != inputs.len()
            || action.owner_association()
        {
            return Err(Reject::Encoding);
        }
        let profile = Artifacts::profile();
        let owner = FieldBytes::from_field(note::owner(secret).map_err(|_| Reject::Authorization)?);
        let mut nullifiers = Vec::with_capacity(inputs.len());
        for (claim, path) in inputs.iter().zip(&memberships) {
            let cm = claim.commitment(binding, profile)?;
            if path.root(cm) != root {
                return Err(Reject::Context);
            }
            nullifiers.push(claim.nullifier(binding, profile, secret)?);
        }
        let (payout_atoms, payout_commitment) = if let Some(note) = &payout {
            if note.asset != note::NATIVE || note.owner != owner {
                return Err(Reject::Authorization);
            }
            (
                note.amount,
                Some(note.commitment().map_err(|_| Reject::Encoding)?),
            )
        } else {
            (0, None)
        };
        let produced = outputs
            .into_iter()
            .map(|metadata| Claim::new(secret, inputs[0].origin, metadata))
            .collect::<Result<Vec<_>>>()?;
        let statement = Statement {
            nam_context,
            native_root,
            binding,
            profile,
            checkpoint,
            action,
            entitlement: [0; 32],
            commission_selection: None,
            reserve_selection: None,
            target_atoms,
            move_destination,
            genesis_owner: FieldBytes::from_field(Fp::ZERO),
            root,
            nullifiers,
            inputs: inputs.iter().map(|c| c.metadata.clone()).collect(),
            outputs: produced
                .iter()
                .map(|c| Ok((c.commitment(binding, profile)?, c.metadata.clone())))
                .collect::<Result<_>>()?,
            payout_atoms,
            payout_commitment,
        };
        statement.fields()?;
        Ok(Self {
            secret,
            inputs: inputs.to_vec(),
            memberships,
            outputs: produced,
            payout,
            statement,
        })
    }
    pub fn input_claims(&self) -> &[Claim] {
        &self.inputs
    }
    pub fn input_memberships(&self) -> &[Membership] {
        &self.memberships
    }
    pub fn output_claims(&self) -> &[Claim] {
        &self.outputs
    }
    pub fn payout_opening(&self) -> Option<&note::Opening> {
        self.payout.as_ref()
    }
}
impl Drop for Witness {
    fn drop(&mut self) {
        self.secret = Fp::ZERO;
    }
}

/// Exact proportional split preserves each exposure in its historical basis.
/// It selects no native request or settlement authority.
pub fn split_metadata(input: &Metadata, left: impl Into<Shares>) -> Result<Vec<Metadata>> {
    let left = left.into();
    if !input.class.is_shares() || left == Units::ZERO || left >= input.units {
        return Err(Reject::Bounds);
    }
    let mut a = input.clone();
    let mut b = input.clone();
    a.units = left;
    b.units = input.units.checked_sub(left)?;
    for ((old, x), y) in input
        .exposures
        .iter()
        .zip(&mut a.exposures)
        .zip(&mut b.exposures)
    {
        x.basis = old.basis.exact_split(left, input.units)?;
        y.basis = old.basis.checked_sub(x.basis)?;
    }
    a.encode()?;
    b.encode()?;
    Ok(vec![a, b])
}

impl Witness {
    /// Reconstruct the exact private randomized plan retained before proof dispatch.
    /// This validates association data; it never conveys verified claim authority.
    pub fn retained(
        statement: Statement,
        secret: Fp,
        inputs: Vec<Claim>,
        memberships: Vec<Membership>,
        outputs: Vec<Claim>,
        payout: Option<note::Opening>,
    ) -> Result<Self> {
        statement.fields()?;
        if statement.profile != Artifacts::profile()
            || inputs.len() != statement.inputs.len()
            || memberships.len() != inputs.len()
            || outputs.len() != statement.outputs.len()
        {
            return Err(Reject::Context);
        }
        let owner = FieldBytes::from_field(note::owner(secret).map_err(|_| Reject::Authorization)?);
        let mut rhos = BTreeSet::new();
        for (index, (input, path)) in inputs.iter().zip(&memberships).enumerate() {
            if input.owner != owner
                || input.metadata != statement.inputs[index]
                || input.nullifier(statement.binding, statement.profile, secret)?
                    != statement.nullifiers[index]
                || path.root(input.commitment(statement.binding, statement.profile)?)
                    != statement.root
            {
                return Err(Reject::Authorization);
            }
            rhos.insert(input.rho.bytes());
        }
        for (index, output) in outputs.iter().enumerate() {
            let origin = inputs
                .first()
                .map_or(statement.entitlement, |claim| claim.origin);
            if output.owner != owner
                || output.origin != origin
                || output.metadata != statement.outputs[index].1
                || output.commitment(statement.binding, statement.profile)?
                    != statement.outputs[index].0
                || !rhos.insert(output.rho.bytes())
            {
                return Err(Reject::Authorization);
            }
        }
        let association =
            if statement.action == Action::Deposit && !statement.deposit_public_owner() {
                let output = outputs.first().ok_or(Reject::Authorization)?;
                entry_owner_tag(owner, output.rho)
            } else {
                owner
            };
        if statement.action.owner_association() && statement.genesis_owner != association {
            return Err(Reject::Authorization);
        }
        match &payout {
            Some(opening)
                if opening.asset == note::NATIVE
                    && opening.owner == owner
                    && opening.amount == statement.payout_atoms
                    && Some(opening.commitment().map_err(|_| Reject::Encoding)?)
                        == statement.payout_commitment =>
            {
                ()
            }
            None if statement.payout_atoms == 0 && statement.payout_commitment.is_none() => (),
            _ => return Err(Reject::Authorization),
        }
        Ok(Self {
            secret,
            inputs,
            memberships,
            outputs,
            payout,
            statement,
        })
    }
}
