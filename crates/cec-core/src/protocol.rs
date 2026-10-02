//! Pure fast-path transition model. It does not perform native verification,
//! disk I/O, or signing. The application must validate exact payment bytes with
//! the native adapter, plan on a clone, persist the plan, then expose its intent.
use crate::{
    Error, Id, Result,
    certificate::{Roster, VerifiedCertificate},
    wire::{Context, Phase},
};
use im::{OrdMap, OrdSet};
use std::collections::BTreeSet;

pub const NATIVE_TREE_CAPACITY: u64 = 1 << 32;

pub fn reserve_budget(genesis_leaves: u64, validators: usize) -> Result<u64> {
    if validators == 0 {
        return Err(Error::InvalidRoster);
    }
    let available = NATIVE_TREE_CAPACITY
        .checked_sub(genesis_leaves)
        .ok_or(Error::CapacityExhausted)?;
    Ok((available / 2) / u64::try_from(validators).map_err(|_| Error::InvalidRoster)?)
}

/// Public effects extracted from a payment whose native validity the caller
/// has already established. This type is not a cryptographic verification token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentFacts {
    pub tx: Id,
    pub nullifiers: [Id; 2],
}
impl PaymentFacts {
    fn check(&self) -> Result<()> {
        if self.nullifiers[0] == self.nullifiers[1] {
            Err(Error::DuplicateNullifier)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NewIntent,
    ExistingIntent,
    AlreadyCheckpointed,
    /// Persist halt and contradiction evidence; emit no signature. This is an
    /// applied state transition, not an error that may be discarded on a clone.
    SafetyHalt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointOutcome {
    Applied,
    /// Committed effects apply deterministically; only local signing halts.
    AppliedSigningHalted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalState {
    context: Context,
    roster_keys: Vec<Id>,
    budget: u64,
    reserve_count: u64,
    reserve_history: OrdMap<Id, Id>,
    reserved: OrdSet<Id>,
    published: OrdSet<Id>,
    certified_owner: OrdMap<Id, Id>,
    checkpoint_spends: OrdMap<Id, Id>,
    checkpoint_tx: OrdSet<Id>,
    facts: OrdMap<Id, PaymentFacts>,
    halted: bool,
}

impl LocalState {
    pub fn new(context: Context, genesis_leaves: u64, roster: &Roster) -> Result<Self> {
        Ok(Self {
            context,
            roster_keys: roster.keys().collect(),
            budget: reserve_budget(genesis_leaves, roster.len())?,
            reserve_count: 0,
            reserve_history: OrdMap::new(),
            reserved: OrdSet::new(),
            published: OrdSet::new(),
            certified_owner: OrdMap::new(),
            checkpoint_spends: OrdMap::new(),
            checkpoint_tx: OrdSet::new(),
            facts: OrdMap::new(),
            halted: false,
        })
    }
    pub fn reserve_history(&self) -> &OrdMap<Id, Id> {
        &self.reserve_history
    }
    pub fn certified_owner(&self) -> &OrdMap<Id, Id> {
        &self.certified_owner
    }
    pub fn checkpoint_spends(&self) -> &OrdMap<Id, Id> {
        &self.checkpoint_spends
    }
    pub fn reserve_count(&self) -> u64 {
        self.reserve_count
    }
    pub fn budget(&self) -> u64 {
        self.budget
    }
    pub fn halted(&self) -> bool {
        self.halted
    }
    fn common(&self, payment: PaymentFacts) -> Result<()> {
        if self.halted {
            return Err(Error::SafetyHalt);
        }
        payment.check()?;
        if self
            .facts
            .get(&payment.tx)
            .is_some_and(|old| *old != payment)
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
    pub fn reserve(&mut self, payment: PaymentFacts) -> Result<Outcome> {
        self.common(payment)?;
        if self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        if self.reserved.contains(&payment.tx) {
            return Ok(Outcome::ExistingIntent);
        }
        if self.reserve_count >= self.budget {
            return Err(Error::CapacityExhausted);
        }
        for nf in payment.nullifiers {
            if self
                .checkpoint_spends
                .get(&nf)
                .is_some_and(|old| *old != payment.tx)
            {
                return Err(Error::AlreadyCheckpointed);
            }
            if self
                .certified_owner
                .get(&nf)
                .is_some_and(|old| *old != payment.tx)
            {
                return Err(Error::CertifiedConflict);
            }
            if self
                .reserve_history
                .get(&nf)
                .is_some_and(|old| *old != payment.tx)
            {
                return Err(Error::ReservationConflict);
            }
        }
        let next = self
            .reserve_count
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
        for nf in payment.nullifiers {
            self.reserve_history.insert(nf, payment.tx);
        }
        self.facts.insert(payment.tx, payment);
        self.reserved.insert(payment.tx);
        self.reserve_count = next;
        Ok(Outcome::NewIntent)
    }

    pub fn publish(&mut self, payment: PaymentFacts, rc: &VerifiedCertificate) -> Result<Outcome> {
        self.common(payment)?;
        if rc.context() != self.context
            || rc.phase() != Phase::Reserve
            || rc.tx_id() != payment.tx
            || rc.roster_keys() != self.roster_keys
        {
            return Err(Error::InvalidCertificate);
        }
        for nf in payment.nullifiers {
            if self
                .certified_owner
                .get(&nf)
                .is_some_and(|old| *old != payment.tx)
                || self
                    .checkpoint_spends
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx)
            {
                // The durable adapter must retain both contradictory artifacts
                // and this halt before returning; never choose by arrival order.
                self.halted = true;
                return Ok(Outcome::SafetyHalt);
            }
        }
        for nf in payment.nullifiers {
            self.certified_owner.insert(nf, payment.tx);
        }
        self.facts.insert(payment.tx, payment);
        if !self.published.contains(&payment.tx) {
            self.published.insert(payment.tx);
            Ok(Outcome::NewIntent)
        } else {
            Ok(Outcome::ExistingIntent)
        }
    }

    /// Called only after independent deterministic checkpoint/receipt validation.
    /// Partial local reservations are irrelevant. It never rewrites old votes.
    pub fn checkpoint(&mut self, payments: &[PaymentFacts]) -> Result<CheckpointOutcome> {
        // Validate all effects before changing any committed state.
        let mut pending = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut halt = self.halted;
        for payment in payments {
            payment.check()?;
            if !ids.insert(payment.tx) || self.checkpoint_tx.contains(&payment.tx) {
                return Err(Error::AlreadyCheckpointed);
            }
            if self
                .facts
                .get(&payment.tx)
                .is_some_and(|old| old != payment)
            {
                return Err(Error::InvalidState);
            }
            for nf in payment.nullifiers {
                if self.checkpoint_spends.contains_key(&nf) || !pending.insert(nf) {
                    return Err(Error::AlreadyCheckpointed);
                }
                if self
                    .certified_owner
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx)
                {
                    halt = true;
                }
            }
        }
        for payment in payments {
            for nf in payment.nullifiers {
                self.checkpoint_spends.insert(nf, payment.tx);
                // A contradictory old certificate remains available to the
                // durable evidence layer; it cannot invalidate committed bytes.
                self.certified_owner.entry(nf).or_insert(payment.tx);
            }
            self.checkpoint_tx.insert(payment.tx);
            self.facts.insert(payment.tx, *payment);
        }
        self.halted = halt;
        Ok(if halt {
            CheckpointOutcome::AppliedSigningHalted
        } else {
            CheckpointOutcome::Applied
        })
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn id(kind: u8, index: u64) -> Id {
        let mut value = [0; 32];
        value[0] = kind;
        value[1..9].copy_from_slice(&index.to_be_bytes());
        value
    }
    fn payment(index: u64) -> PaymentFacts {
        PaymentFacts {
            tx: id(1, index),
            nullifiers: [id(2, 2 * index), id(2, 2 * index + 1)],
        }
    }
    #[test]
    fn retained_local_snapshots_share_history_and_copy_bounded_entries_on_reserve() {
        let roster =
            Roster::from_keys(&[SigningKey::from_bytes(&[19; 32]).verifying_key().to_bytes()])
                .unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        for history in [128u64, 1_024, 8_192] {
            let mut parent = LocalState::new(context, 0, &roster).unwrap();
            for index in 0..history {
                parent.reserve(payment(index)).unwrap();
            }
            let mut next = parent.clone();
            assert!(next.reserve_history.ptr_eq(&parent.reserve_history));
            assert!(next.reserved.ptr_eq(&parent.reserved));
            assert!(next.published.ptr_eq(&parent.published));
            assert!(next.certified_owner.ptr_eq(&parent.certified_owner));
            assert!(next.checkpoint_spends.ptr_eq(&parent.checkpoint_spends));
            assert!(next.checkpoint_tx.ptr_eq(&parent.checkpoint_tx));
            assert!(next.facts.ptr_eq(&parent.facts));
            next.reserve(payment(history)).unwrap();
            // Count the actual retained entry addresses relocated by path copy.
            // This explicitly scans in a test; the live mutation does not scan.
            let relocated_owners = parent
                .reserve_history
                .iter()
                .filter(|(key, value)| {
                    !std::ptr::eq(*value, next.reserve_history.get(*key).unwrap())
                })
                .count();
            let relocated_facts = parent
                .facts
                .iter()
                .filter(|(key, value)| !std::ptr::eq(*value, next.facts.get(*key).unwrap()))
                .count();
            println!(
                "P1_LOCAL_SHARING history={history} owner_entries_relocated={relocated_owners} fact_entries_relocated={relocated_facts}"
            );
            assert!(
                relocated_owners <= 256,
                "reserve cloned growing owner history"
            );
            assert!(
                relocated_facts <= 256,
                "reserve cloned growing facts history"
            );
            assert!(next.certified_owner.ptr_eq(&parent.certified_owner));
            assert!(next.checkpoint_spends.ptr_eq(&parent.checkpoint_spends));
            assert_eq!(parent.reserve_count(), history);
            assert_eq!(parent.reserve_history.len(), 2 * history as usize);
            assert_eq!(next.reserve_count(), history + 1);
            assert_eq!(parent.reserve_history.get(&id(2, 2 * history)), None);
        }
    }
}
