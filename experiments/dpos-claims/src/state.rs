//! Explicit trusted synthetic state. This is not an authenticated consensus certificate.
//! Sender statements never appoint roots, economic facts, registry mappings or keys.
use super::*;
use cec_nam::proof::NoteTree;
use circuit::{Claim, Native};
use std::collections::BTreeSet;
#[derive(Clone)]
pub struct OwnedClaim {
    pub(crate) opening: Claim,
}
pub struct FundingWitness(pub(crate) Funding);
pub struct ContinuationWitness(pub(crate) Continuation);
#[derive(Clone, PartialEq, Eq)]
pub struct FixtureState {
    binding: Binding,
    native_root: Fp,
    authority_root: Fp,
    authority_mapping: Option<crate::registry::FinancialMapping>,
    registry_snapshot: Option<Id>,
    claim_root: Option<Fp>,
    funded: Option<Fp>,
    self_bond: Option<bool>,
    epoch: u32,
    native_spent: BTreeSet<Id>,
    claim_spent: BTreeSet<Id>,
    outputs: Vec<Id>,
    escrow: u64,
    fees: u64,
    reward_funding: u64,
    commission: u64,
}
/// Independent selected fixture records, not sender parameters. Activation at12,
/// historical checkpoint20; gross reward6 at21, commission1/3 and backed net4.
/// Integer600 old backing has no other claim; no later entrants or penalties.
const FUND_HEIGHT: u32 = 10;
const ACTIVATE_HEIGHT: u32 = 12;
const HISTORY: u32 = 20;
const REWARD_HEIGHT: u32 = 21;
const NOW: u32 = 22;
const HISTORY_TIME: u32 = 1000;
const NOW_TIME: u32 = 1002;
const PRINCIPAL: u64 = 600;
const GROSS: u64 = 6;
const COMMISSION: u64 = 2;
const EXIT: u64 = 100;
fn tree(commitments: &[Fp]) -> NoteTree {
    NoteTree::new(
        &commitments
            .iter()
            .map(|x| FieldBytes::from_field(*x))
            .collect::<Vec<_>>(),
    )
    .unwrap()
}
fn authority(binding: &Binding, owner: Fp) -> (Fp, [Fp; 2], Fp) {
    // Explicit synthetic fixture provisioning reuses the exact checked mapping
    // encoder; only the registry constructor establishes administration provenance.
    let mapping = crate::registry::FinancialMapping::new(
        binding.pool,
        FieldBytes::from_field(owner),
        FieldBytes::from_field(Fp::from(79)),
    )
    .expect("nonzero synthetic authority");
    let (salt, siblings) = mapping.witness();
    (
        mapping.root().field(),
        siblings.map(FieldBytes::field),
        salt.field(),
    )
}

impl FixtureState {
    /// Caller supplies a synthetic NAM root obtained independently of sender proof.
    /// This constructor trusts its fixture context and registration authority. It is
    /// deliberately named fixture; production must authenticate them before use.
    pub fn new(binding: Binding, native_root: FieldBytes, financial_owner: FieldBytes) -> Self {
        let (authority_root, _, _) = authority(&binding, financial_owner.field());
        Self {
            binding,
            native_root: native_root.field(),
            authority_root,
            authority_mapping: None,
            registry_snapshot: None,
            claim_root: None,
            funded: None,
            self_bond: None,
            epoch: FUND_HEIGHT,
            native_spent: BTreeSet::new(),
            claim_spent: BTreeSet::new(),
            outputs: vec![],
            escrow: 0,
            fees: 0,
            reward_funding: 0,
            commission: 0,
        }
    }
    /// Component fixture with authority selected solely by a checked registry.
    /// Native membership root is independently supplied by the NAM-state caller;
    /// this is not native admission, finalized state, or a production ledger.
    pub fn from_registry(
        registry: &crate::registry::Registry,
        binding: Binding,
        native_root: FieldBytes,
    ) -> Result<Self> {
        if binding.network != registry.network()
            || binding.identity() != registry.context()
            || binding.profile != Artifacts::profile()
            || native_root.is_zero()
        {
            return Err(Reject::Context);
        }
        if !registry.get(&binding.pool)?.accepts_delegation() {
            return Err(Reject::State);
        }
        let mapping = registry.financial_mapping(&binding.pool)?;
        let mut state = Self::new(binding, native_root, mapping.owner());
        state.authority_root = mapping.root().field();
        state.authority_mapping = Some(mapping);
        state.registry_snapshot = Some(registry.root());
        Ok(state)
    }
    pub fn prepare_funding(
        &self,
        opening: Opening,
        secret: Fp,
        path: Membership,
        fee: u64,
        self_bond: bool,
    ) -> Result<(FundingWitness, OwnedClaim, Opening)> {
        if self.epoch != FUND_HEIGHT
            || self.funded.is_some()
            || opening.asset != note::NATIVE
            || opening.amount != 1000
            || path.root(opening.commitment().map_err(|_| Reject::Bounds)?)
                != FieldBytes::from_field(self.native_root)
        {
            return Err(Reject::State);
        }
        let owner = note::owner(secret).map_err(|_| Reject::Authorization)?;
        if opening.owner.field() != owner {
            return Err(Reject::Authorization);
        }
        if self_bond
            && self
                .authority_mapping
                .as_ref()
                .is_some_and(|m| m.owner().field() != owner)
        {
            return Err(Reject::Authorization);
        }
        let change_amount = opening
            .amount
            .checked_sub(PRINCIPAL)
            .and_then(|x| x.checked_sub(fee))
            .filter(|x| *x > 0)
            .ok_or(Reject::Bounds)?;
        let change = Opening::new(note::NATIVE, change_amount, FieldBytes::from_field(owner))
            .map_err(|_| Reject::Bounds)?;
        let claim = Claim([
            owner,
            Fp::ZERO,
            Fp::from(PRINCIPAL),
            Fp::ONE,
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
            Fp::ZERO,
            Fp::from(FUND_HEIGHT as u64),
            Fp::from(self_bond as u64),
            random(),
        ]);
        let (authority_salt, authority_siblings) = match &self.authority_mapping {
            Some(mapping) => {
                let (salt, siblings) = mapping.witness();
                (salt.field(), siblings.map(FieldBytes::field))
            }
            None => {
                let (_, siblings, salt) = authority(&self.binding, owner);
                (salt, siblings)
            }
        };
        let nf = opening
            .nullifier(secret)
            .map_err(|_| Reject::Authorization)?
            .field();
        let mut public = self.binding.public(self.epoch);
        public.extend([
            self.native_root,
            nf,
            change.commitment().map_err(|_| Reject::Bounds)?.field(),
            claim.cm(&self.binding),
            Fp::from(PRINCIPAL),
            Fp::from(fee),
            Fp::from(FUND_HEIGHT as u64),
            Fp::from(self_bond as u64),
            self.authority_root,
        ]);
        Ok((
            FundingWitness(Funding {
                public,
                input: Native::from_opening(&opening),
                secret,
                path,
                change: Native::from_opening(&change),
                claim: claim.clone(),
                authority_salt,
                authority_siblings,
                authority_position: 0,
                unknown: false,
            }),
            OwnedClaim { opening: claim },
            change,
        ))
    }
    /// Deterministic authority-selected records; there is no caller rate/history API.
    /// In S03 these must come from authenticated ledger and historical records.
    pub fn activate_and_reward(&mut self) -> Result<()> {
        if self.epoch != FUND_HEIGHT
            || self.funded.is_none()
            || self.escrow != PRINCIPAL
            || self.claim_root.is_none()
        {
            return Err(Reject::State);
        }
        if !(FUND_HEIGHT < ACTIVATE_HEIGHT
            && ACTIVATE_HEIGHT < HISTORY
            && HISTORY < REWARD_HEIGHT
            && REWARD_HEIGHT < NOW)
            || GROSS / 3 != COMMISSION
            || GROSS % 3 != 0
        {
            return Err(Reject::State);
        }
        // gross6 is independently backed synthetic external reward funding;
        // commission2 stays separately owned, old beneficiary owns604, total606.
        self.reward_funding = GROSS;
        self.commission = COMMISSION;
        self.escrow += GROSS;
        self.epoch = NOW;
        Ok(())
    }
    fn split_descriptor(&self) -> Result<Vec<Fp>> {
        if self.epoch != NOW
            || self.reward_funding != GROSS
            || self.commission != COMMISSION
            || self.escrow != PRINCIPAL + GROSS
        {
            return Err(Reject::State);
        }
        let net = GROSS.checked_sub(COMMISSION).ok_or(Reject::Bounds)?;
        let numerator = PRINCIPAL + net;
        let gcd = gcd(numerator, PRINCIPAL);
        let gn = numerator / gcd;
        let gd = PRINCIPAL / gcd;
        Ok([
            PRINCIPAL,
            EXIT,
            PRINCIPAL,
            GROSS,
            COMMISSION,
            net,
            gn,
            gd,
            HISTORY as u64,
            HISTORY_TIME as u64,
            NOW as u64,
            NOW_TIME as u64,
            NOW_TIME as u64 + WINDOW,
            FUND_HEIGHT as u64,
            self.self_bond.ok_or(Reject::State)? as u64,
        ]
        .into_iter()
        .map(Fp::from)
        .collect())
    }
    pub fn prepare_continuation(
        &self,
        claim: &OwnedClaim,
        secret: Fp,
    ) -> Result<(ContinuationWitness, OwnedClaim, OwnedClaim)> {
        let descriptor = self.split_descriptor()?;
        let cm = claim.opening.cm(&self.binding);
        if Some(cm) != self.funded
            || note::owner(secret).map_err(|_| Reject::Authorization)? != claim.opening.0[0]
        {
            return Err(Reject::Authorization);
        }
        let member = tree(&[cm, Fp::from(9123), Fp::from(9124), Fp::from(9125)])
            .membership(0)
            .unwrap();
        let retained = Claim([
            claim.opening.0[0],
            Fp::ONE,
            Fp::from(1510),
            Fp::from(3),
            Fp::from(500),
            Fp::from(HISTORY as u64),
            Fp::from(HISTORY_TIME as u64),
            Fp::ZERO,
            Fp::ZERO,
            Fp::from(FUND_HEIGHT as u64),
            claim.opening.0[10],
            random(),
        ]);
        let exiting = Claim([
            claim.opening.0[0],
            Fp::from(2),
            Fp::from(302),
            Fp::from(3),
            Fp::from(100),
            Fp::from(HISTORY as u64),
            Fp::from(HISTORY_TIME as u64),
            Fp::from(NOW_TIME as u64 + WINDOW),
            Fp::from(NOW_TIME as u64 + WINDOW),
            Fp::from(FUND_HEIGHT as u64),
            claim.opening.0[10],
            random(),
        ]);
        let mut public = self.binding.public(self.epoch);
        public.extend([
            self.claim_root.ok_or(Reject::State)?,
            note::hash([Fp::from(CLAIM_NF_TAG), secret, cm]),
            retained.cm(&self.binding),
            exiting.cm(&self.binding),
        ]);
        public.extend(descriptor);
        Ok((
            ContinuationWitness(Continuation {
                public,
                secret,
                input: claim.opening.clone(),
                path: member,
                retained: retained.clone(),
                exiting: exiting.clone(),
                unknown: false,
            }),
            OwnedClaim { opening: retained },
            OwnedClaim { opening: exiting },
        ))
    }
    pub fn admit(&mut self, a: &Artifacts, e: &Evidence) -> Result<()> {
        if self.registry_snapshot.is_some() {
            return Err(Reject::State);
        }
        a.verify(e)?;
        self.admit_statement(&e.statement)
    }
    /// A registry-backed fixture cannot use synthetic admission. Recheck the
    /// selected immutable snapshot and current new-funding status at admission,
    /// including when a producer prepared its proof before retirement.
    pub fn admit_from_registry(
        &mut self,
        registry: &crate::registry::Registry,
        a: &Artifacts,
        e: &Evidence,
    ) -> Result<()> {
        if self.registry_snapshot != Some(registry.root())
            || registry.context() != self.binding.identity()
            || registry.network() != self.binding.network
            || (e.statement.action == Action::Fund
                && !registry.get(&self.binding.pool)?.accepts_delegation())
        {
            return Err(Reject::Context);
        }
        a.verify(e)?;
        self.admit_statement(&e.statement)
    }
    pub(crate) fn admit_statement(&mut self, statement: &Statement) -> Result<()> {
        let p = &statement.values;
        if p[..7] != self.binding.public(self.epoch) {
            return Err(Reject::Context);
        }
        if p[8] == Fp::ZERO || p[9] == Fp::ZERO || p[10] == Fp::ZERO || p[9] == p[10] {
            return Err(Reject::Bounds);
        }
        match statement.action {
            Action::Fund => {
                if self.native_spent.contains(&p[8].to_repr()) {
                    return Err(Reject::Conflict);
                }
                if self.funded.is_some()
                    || p[7] != self.native_root
                    || p[11] != Fp::from(PRINCIPAL)
                    || p[13] != Fp::from(FUND_HEIGHT as u64)
                    || p[15] != self.authority_root
                {
                    return Err(Reject::State);
                }
                let fee = as_u64(p[12]).ok_or(Reject::Bounds)?;
                if fee >= 400 || ![Fp::ZERO, Fp::ONE].contains(&p[14]) {
                    return Err(Reject::Bounds);
                }
                // All fallible checks precede effects; this is memory atomicity only.
                let claim_root = tree(&[p[10], Fp::from(9123), Fp::from(9124), Fp::from(9125)])
                    .root()
                    .field();
                self.native_spent.insert(p[8].to_repr());
                self.outputs.extend([p[9].to_repr(), p[10].to_repr()]);
                self.funded = Some(p[10]);
                self.self_bond = Some(p[14] == Fp::ONE);
                self.claim_root = Some(claim_root);
                self.escrow = PRINCIPAL;
                self.fees = fee;
            }
            Action::SplitExit => {
                if self.claim_spent.contains(&p[8].to_repr()) {
                    return Err(Reject::Conflict);
                }
                if Some(p[7]) != self.claim_root || p[11..] != self.split_descriptor()? {
                    return Err(Reject::State);
                }
                self.claim_spent.insert(p[8].to_repr());
                self.outputs.extend([p[9].to_repr(), p[10].to_repr()]);
            }
        }
        Ok(())
    }
    /// Fixture adapter for an independently verified ordinary NAM spend. Identity
    /// is in the SAME exclusion set; this is not an ordinary-transfer verifier.
    pub fn record_verified_ordinary_conflict(&mut self, nf: FieldBytes) -> Result<()> {
        if nf.is_zero() || self.native_spent.contains(&nf.bytes()) {
            return Err(Reject::Conflict);
        }
        self.native_spent.insert(nf.bytes());
        Ok(())
    }
}
fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}
fn as_u64(v: Fp) -> Option<u64> {
    let b = v.to_repr();
    if b[8..].iter().any(|b| *b != 0) {
        None
    } else {
        Some(u64::from_le_bytes(b[..8].try_into().unwrap()))
    }
}
pub(crate) fn empty_circuits(profile: Id) -> (Funding, Continuation) {
    let b = Binding::synthetic(profile);
    let own = FieldBytes::from_field(note::owner(Fp::from(7)).unwrap());
    let opening = Opening {
        asset: note::NATIVE,
        amount: 1000,
        owner: own,
        rho: FieldBytes::from_field(Fp::from(81)),
    };
    let t = NoteTree::new(&[opening.commitment().unwrap()]).unwrap();
    let mut s = FixtureState::new(b, t.root(), own);
    let (f, claim, _) = s
        .prepare_funding(opening, Fp::from(7), t.membership(0).unwrap(), 7, true)
        .unwrap();
    s.funded = Some(f.0.public[10]);
    s.self_bond = Some(true);
    s.claim_root = Some(
        tree(&[
            f.0.public[10],
            Fp::from(9123),
            Fp::from(9124),
            Fp::from(9125),
        ])
        .root()
        .field(),
    );
    s.escrow = 600;
    s.activate_and_reward().unwrap();
    let (c, _, _) = s.prepare_continuation(&claim, Fp::from(7)).unwrap();
    (f.0, c.0)
}
