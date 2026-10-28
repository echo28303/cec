//! Authenticated candidate preparation. No balance, engine scheduler or jail-evidence verifier.
//! Component limits are explicit test policy, not approved mainnet parameters.
use crate::{AUTH_TAG, AUTH_TREE_TAG, FieldBytes, Id, Reject, Result, digest, note};
use cec_nam::{
    genesis::{Genesis, Trust},
    genesis_partition as gp,
};
use ed25519_dalek::Signature;
use ff::Field;
use pasta_curves::Fp;
use std::collections::{BTreeMap, BTreeSet};

/// Pinned CometBFT v0.38.26 MaxTotalVotingPower = i64::MAX / 8.
pub const ENGINE_MAX_TOTAL_POWER: u128 = (i64::MAX / 8) as u128;
pub const MAX_METADATA: usize = 256;
pub const MAX_CANDIDATES: usize = 4096;
pub const MAX_SEQUENCE: u32 = 1024;
pub const COMMISSION_SCALE: u32 = 1_000_000;

pub(crate) fn verify(key: Id, message: &[u8], signature: [u8; 64]) -> Result<()> {
    cec_nam::supply::key(key)
        .map_err(|_| Reject::Authorization)?
        .verify_strict(message, &Signature::from_bytes(&signature))
        .map_err(|_| Reject::Authorization)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn sk(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn pk(n: u8) -> Id {
        sk(n).verifying_key().to_bytes()
    }
    fn registry() -> Registry {
        Registry::new([1; 32], [2; 32], pk(250), 10).unwrap()
    }
    fn request(n: u8) -> Request {
        let pool = stable_id([1; 32], pk(n));
        Request {
            network: [1; 32],
            context: [2; 32],
            pool,
            operator: pk(n),
            consensus_algorithm: 1,
            consensus: pk(n + 100),
            financial: FinancialMapping::new(
                pool,
                FieldBytes::from_field(note::owner(Fp::from(u64::from(n) + 1)).unwrap()),
                FieldBytes::from_field(Fp::from(u64::from(n) + 99)),
            )
            .unwrap(),
            initial_commission: 100_000,
            commission: 100_000,
            maximum_commission: 100_000,
            self_bond_minimum: 10,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        }
    }
    fn signed(r: Request, admin: u8, consensus: u8) -> SignedRequest {
        let admin_signature = sk(admin).sign(&r.admin_message().unwrap()).to_bytes();
        let consensus_pop = sk(consensus).sign(&r.pop_message().unwrap()).to_bytes();
        SignedRequest {
            request: r,
            admin_signature,
            consensus_pop,
        }
    }
    fn assert_refused_unchanged(registry: &mut Registry, candidate: &SignedRequest) {
        let old = registry.clone();
        assert!(registry.apply(candidate).is_err());
        assert!(*registry == old);
    }
    #[test]
    fn authenticated_registration_roles_revisions_and_lifecycle() {
        let mut reg = registry();
        let r = request(1);
        let s = signed(r.clone(), 1, 101);
        reg.apply(&s).unwrap();
        let root = reg.root();
        reg.apply(&s).unwrap();
        assert_eq!(reg.root(), root);
        let record = reg.get(&r.pool).unwrap();
        assert!(!record.eligible(
            Funded {
                self_bond: 9,
                delegation: 1000
            },
            10
        ));
        assert!(record.eligible(
            Funded {
                self_bond: 10,
                delegation: 0
            },
            10
        ));
        assert!(record.metadata.is_empty()); // no home IP required
        let mut changed = r.clone();
        changed.sequence = 1;
        changed.metadata = "bounded public metadata".to_owned();
        changed.commission = 80_000;
        changed.maximum_commission = 90_000;
        changed.self_bond_minimum = 11;
        assert_refused_unchanged(&mut reg, &signed(changed.clone(), 2, 101)); // other admin
        assert_refused_unchanged(&mut reg, &signed(changed.clone(), 101, 101)); // consensus-only
        let mut bad = signed(changed.clone(), 1, 101);
        bad.consensus_pop = bad.admin_signature;
        assert_refused_unchanged(&mut reg, &bad); // domains are distinct
        for field in 0..6 {
            let mut tampered = signed(changed.clone(), 1, 101);
            match field {
                0 => tampered.request.context[0] ^= 1,
                1 => tampered.request.operator = pk(2),
                2 => tampered.request.pool[0] ^= 1,
                3 => tampered.request.sequence += 1,
                4 => tampered.request.metadata.push('!'),
                5 => {
                    tampered.request.financial = FinancialMapping::new(
                        r.pool,
                        FieldBytes::from_field(Fp::from(199)),
                        FieldBytes::from_field(Fp::from(23)),
                    )
                    .unwrap()
                }
                _ => unreachable!(),
            }
            assert_refused_unchanged(&mut reg, &tampered);
        }
        reg.apply(&signed(changed.clone(), 1, 101)).unwrap();
        assert_refused_unchanged(&mut reg, &s); // stale
        let mut conflict = changed.clone();
        conflict.metadata.push('x');
        assert_refused_unchanged(&mut reg, &signed(conflict, 1, 101));
        for kind in 0..5 {
            let mut bad = changed.clone();
            bad.sequence = 2;
            match kind {
                0 => bad.initial_commission += 1,
                1 => bad.maximum_commission = 95_000,
                2 => bad.self_bond_minimum = 10,
                3 => {
                    bad.financial = FinancialMapping::new(
                        r.pool,
                        FieldBytes::from_field(Fp::from(200)),
                        FieldBytes::from_field(Fp::from(23)),
                    )
                    .unwrap()
                }
                4 => bad.commission = 85_000,
                _ => unreachable!(),
            }
            assert_refused_unchanged(&mut reg, &signed(bad, 1, 101));
        }
        // A new consensus key requires current operator authorization AND its PoP;
        // the old key remains reserved permanently.
        changed.sequence = 2;
        changed.consensus = pk(180);
        reg.apply(&signed(changed.clone(), 1, 180)).unwrap();
        let mut reuse = changed.clone();
        reuse.sequence = 3;
        reuse.consensus = pk(101);
        assert_refused_unchanged(&mut reg, &signed(reuse, 1, 101));
        let mut other = request(2);
        other.consensus = pk(101);
        assert_refused_unchanged(&mut reg, &signed(other, 2, 101));
        let mut jail = Lifecycle {
            network: [1; 32],
            context: [2; 32],
            pool: r.pool,
            sequence: 1,
            tombstone: false,
            signature: [0; 64],
        };
        jail.signature = sk(1).sign(&jail.message()).to_bytes();
        let old = reg.clone();
        assert!(reg.lifecycle(&jail).is_err());
        assert!(reg == old);
        jail.signature = sk(250).sign(&jail.message()).to_bytes();
        reg.lifecycle(&jail).unwrap();
        changed.sequence = 3;
        changed.paused = true;
        reg.apply(&signed(changed.clone(), 1, 180)).unwrap();
        changed.sequence = 4;
        changed.paused = false;
        reg.apply(&signed(changed.clone(), 1, 180)).unwrap();
        assert!(reg.get(&r.pool).unwrap().jailed);
        assert!(!reg.get(&r.pool).unwrap().eligible(
            Funded {
                self_bond: 999,
                delegation: 999
            },
            10
        ));
        jail.sequence = 2;
        jail.tombstone = true;
        jail.signature = sk(250).sign(&jail.message()).to_bytes();
        reg.lifecycle(&jail).unwrap();
        changed.sequence = 5;
        assert_refused_unchanged(&mut reg, &signed(changed.clone(), 1, 180));
        assert!(!reg.get(&r.pool).unwrap().accepts_delegation());
        let mut retire = request(3);
        reg.apply(&signed(retire.clone(), 3, 103)).unwrap();
        retire.sequence = 1;
        retire.retired = true;
        reg.apply(&signed(retire.clone(), 3, 103)).unwrap();
        assert!(!reg.get(&retire.pool).unwrap().accepts_delegation());
        retire.sequence = 2;
        retire.retired = false;
        assert_refused_unchanged(&mut reg, &signed(retire, 3, 103));
        println!(
            "S03_REGISTRY_PASS strict admin+PoP; context/economics/root/domain/sequence refusals; jail and retirement permanence; commission restoration NOT_SELECTED"
        );
    }
    #[test]
    fn bounded_mapping_and_initial_top32() {
        let mut reg = registry();
        let mut funding = BTreeMap::new();
        for n in 1..=34 {
            let r = request(n);
            let pool = r.pool;
            reg.apply(&signed(r, n, n + 100)).unwrap();
            funding.insert(
                pool,
                Funded {
                    self_bond: if n == 34 { 9 } else { 10 },
                    delegation: 100,
                },
            );
        }
        let selected = reg.select_initial(&funding).unwrap();
        assert_eq!(selected.len(), 32);
        let mut expected = funding
            .iter()
            .filter(|(_, v)| v.self_bond >= 10)
            .map(|(p, _)| *p)
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(
            selected.iter().map(|x| x.pool).collect::<Vec<_>>(),
            expected[..32]
        );
        assert!(selected.iter().all(|x| x.power == 110));
        assert!(reg.select_initial(&BTreeMap::new()).is_err());
        let mut overflow = funding.clone();
        overflow.insert(
            expected[0],
            Funded {
                self_bond: u128::MAX,
                delegation: 1,
            },
        );
        assert!(reg.select_initial(&overflow).is_err());
        for kind in 0..5 {
            let mut r = request(80);
            match kind {
                0 => r.metadata = "x".repeat(MAX_METADATA + 1),
                1 => r.sequence = MAX_SEQUENCE + 1,
                2 => r.consensus_algorithm = 2,
                3 => r.consensus = [0; 32],
                4 => {
                    r.financial.siblings[0] = FieldBytes::from_field(Fp::from(1));
                }
                _ => unreachable!(),
            }
            let mut s = SignedRequest {
                request: r,
                admin_signature: [0; 64],
                consensus_pop: [0; 64],
            };
            if let (Ok(a), Ok(p)) = (s.request.admin_message(), s.request.pop_message()) {
                s.admin_signature = sk(80).sign(&a).to_bytes();
                s.consensus_pop = sk(180).sign(&p).to_bytes();
            }
            assert_refused_unchanged(&mut reg, &s);
        }
        let r = request(81);
        let bytes = r.bytes().unwrap();
        assert!(!bytes.windows(32).any(|x| x == r.financial.owner.bytes()));
        assert!(!bytes.windows(32).any(|x| x == r.financial.salt.bytes()));
        let mut weak = [0; 32];
        weak[0] = 1;
        assert!(Registry::new([1; 32], [2; 32], weak, 10).is_err());
        assert!(Registry::new([1; 32], [2; 32], pk(250), 0).is_err());
        let mut low = request(82);
        low.self_bond_minimum = 1;
        let pool = low.pool;
        reg.apply(&signed(low, 82, 182)).unwrap();
        assert!(!reg.get(&pool).unwrap().eligible(
            Funded {
                self_bond: 9,
                delegation: 1_000_000
            },
            10
        ));
        println!(
            "S03_SELECTION_PASS33 eligible+underfloor; exact positive power; stable ties top32; overflow/empty/weak/unsupported/padding refused; owner opening absent from public registry bytes"
        );
    }

    fn exact(backing: u64, supply: u64, operator: u64) -> ExactStake {
        use crate::i2_value::{Pool, Units};
        ExactStake::new(
            Pool::new(Units::new(backing).unwrap(), Units::new(supply).unwrap()).unwrap(),
            Units::new(operator).unwrap(),
            Units::new(supply - operator).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn s04_i4_exact_minimum_full_bounds_and_single_projection() {
        use crate::i2_value::{MAX, Pool, Q, Units};
        let cap = cec_nam::supply::TOTAL_CEC as u64;
        assert_eq!(
            u128::from(MAX) * u128::from(MAX),
            16777216000000000000000000000000000000
        );
        assert!(u128::from(MAX) * u128::from(MAX) < (1_u128 << 124));
        assert!(u128::from(MAX) * u128::from(Q) < (1_u128 << 74));
        for (backing, eligible) in [(10 * Q - 1, false), (10 * Q, true), (10 * Q + 1, true)] {
            assert_eq!(exact(backing, Q, Q).meets_minimum(10), Ok(eligible));
        }
        // Operator value is exactly M +/- 1/Q even with delegated ownership.
        for (backing, eligible) in [(20 * Q - 2, false), (20 * Q, true), (20 * Q + 2, true)] {
            assert_eq!(exact(backing, 2 * Q, Q).meets_minimum(10), Ok(eligible));
        }
        let grown = exact(
            4_000_000_000_001 * Q,
            4_000_000_000_000 * Q,
            3_000_000_000_000 * Q,
        );
        assert_eq!(grown.power(), 4_000_000_000_001);
        assert_eq!(grown.meets_minimum(3_000_000_000_000), Ok(true));
        assert_eq!(grown.meets_minimum(3_000_000_000_001), Ok(false));
        // Repartitioning units never changes total power. No separate role floor.
        assert_eq!(
            grown.power(),
            exact(grown.backing().get(), MAX, MAX / 2).power()
        );
        for minimum in [1, cap] {
            assert_eq!(exact(MAX, MAX, MAX).meets_minimum(minimum), Ok(true));
        }
        for minimum in [cap + 1, u64::MAX] {
            assert_eq!(exact(MAX, MAX, MAX).meets_minimum(minimum), Ok(false));
        }
        assert_eq!(exact(MAX, MAX, MAX - 1).meets_minimum(cap), Ok(false));
        assert_eq!(exact(MAX, 1, 1).meets_minimum(cap), Ok(true));
        assert_eq!(exact(0, 0, 0).meets_minimum(1), Ok(false));
        assert_eq!(exact(0, MAX, MAX).meets_minimum(1), Ok(false));
        assert_eq!(exact(1, MAX, MAX).meets_minimum(1), Ok(false));
        assert_eq!(exact(Q, MAX, MAX).meets_minimum(1), Ok(true));
        let malformed = Pool {
            backing: Units::new(1).unwrap(),
            supply: Units::ZERO,
        };
        assert_eq!(
            ExactStake::new(malformed, Units::ZERO, Units::ZERO),
            Err(Reject::Bounds)
        );
        let full = Pool::new(Units::new(MAX).unwrap(), Units::new(MAX).unwrap()).unwrap();
        assert_eq!(
            ExactStake::new(full, Units::new(MAX).unwrap(), Units::new(1).unwrap()),
            Err(Reject::Bounds)
        );
        assert_eq!(
            ExactStake::new(full, Units::new(MAX - 1).unwrap(), Units::ZERO),
            Err(Reject::Bounds)
        );
        assert_eq!(Units::decode(&(MAX + 1).to_le_bytes()), Err(Reject::Bounds));
        assert_eq!(
            Funded {
                self_bond: u128::MAX,
                delegation: 1
            }
            .exact(),
            Err(Reject::Bounds)
        );
        assert_eq!(
            Funded {
                self_bond: u128::from(cap),
                delegation: 1
            }
            .exact(),
            Err(Reject::Bounds)
        );
    }

    #[test]
    fn s04_i4_rank_exact_backing_before_power_and_exact_ties() {
        use crate::i2_value::{MAX, Q};
        let mut reg = registry();
        let mut funding = BTreeMap::new();
        for n in 1..=33 {
            let r = request(n);
            let pool = r.pool;
            reg.apply(&signed(r, n, n + 100)).unwrap();
            funding.insert(pool, exact(10 * Q + 1, Q, Q));
        }
        let ids = funding.keys().copied().collect::<Vec<_>>();
        let high = ids[32];
        let incumbents = BTreeSet::from([ids[31]]);
        let before = reg.clone();
        funding.insert(high, exact(11 * Q - 1, Q, Q));
        let selected = reg
            .select_exact_with_incumbents(&funding, &incumbents)
            .unwrap();
        assert_eq!(selected.len(), 32);
        assert_eq!(
            selected[0],
            Selected {
                pool: high,
                power: 10
            }
        );
        assert_eq!(selected[1].pool, ids[31]);
        assert!(selected.iter().all(|s| s.power == 10));
        assert!(!selected.iter().any(|s| s.pool == ids[30]));
        let exact_sum: u128 = selected
            .iter()
            .map(|s| u128::from(funding[&s.pool].backing().get()))
            .sum();
        let powers: u128 = selected.iter().map(|s| s.power).sum();
        assert!(exact_sum - powers * u128::from(Q) < 32 * u128::from(Q));
        let reversed = funding.iter().rev().map(|(p, v)| (*p, *v)).collect();
        assert_eq!(
            reg.select_exact_with_incumbents(&reversed, &incumbents)
                .unwrap(),
            selected
        );
        assert!(reg == before);
        funding.insert(high, exact(10 * Q + 1, Q, Q));
        let ties = reg
            .select_exact_with_incumbents(&funding, &incumbents)
            .unwrap();
        assert_eq!(ties[0].pool, ids[31]);
        assert_eq!(ties[1].pool, ids[0]);
        assert!(!ties.iter().any(|s| s.pool == high));
        let stable = reg
            .select_exact_with_incumbents(&funding, &BTreeSet::new())
            .unwrap();
        assert_eq!(stable.iter().map(|s| s.pool).collect::<Vec<_>>(), ids[..32]);
        // All supplied backing is bounded, even an ineligible/excluded record.
        reg.records.get_mut(&high).unwrap().paused = true;
        let before = reg.clone();
        let overflow = BTreeMap::from([(ids[0], exact(MAX, MAX, MAX)), (high, exact(1, 1, 1))]);
        assert_eq!(
            reg.select_exact_with_incumbents(&overflow, &incumbents),
            Err(Reject::Bounds)
        );
        assert!(reg == before);
    }

    #[test]
    fn s04_i4_minimum_and_status_refusals_leave_registry_unchanged() {
        use crate::i2_value::{MAX, Q};
        let mut reg = registry();
        let mut r = request(1);
        r.self_bond_minimum = 11;
        let pool = r.pool;
        reg.apply(&signed(r, 1, 101)).unwrap();
        assert_eq!(
            reg.select_exact_with_incumbents(
                &BTreeMap::from([(pool, exact(MAX, MAX, MAX))]),
                &BTreeSet::new()
            ),
            Ok(vec![Selected {
                pool,
                power: cec_nam::supply::TOTAL_CEC
            }])
        );
        for (backing, selected) in [(11 * Q - 1, false), (11 * Q, true), (11 * Q + 1, true)] {
            let before = reg.clone();
            let result = reg.select_exact_with_incumbents(
                &BTreeMap::from([(pool, exact(backing, Q, Q))]),
                &BTreeSet::new(),
            );
            assert_eq!(result.is_ok(), selected);
            assert!(reg == before);
        }
        for status in 0..4 {
            let mut excluded = reg.clone();
            let record = excluded.records.get_mut(&pool).unwrap();
            match status {
                0 => record.paused = true,
                1 => record.retired = true,
                2 => record.jailed = true,
                _ => record.tombstoned = true,
            }
            let before = excluded.clone();
            assert_eq!(
                excluded.select_exact_with_incumbents(
                    &BTreeMap::from([(pool, exact(MAX, MAX, MAX))]),
                    &BTreeSet::new()
                ),
                Err(Reject::State)
            );
            assert!(excluded == before);
        }
        reg.records.get_mut(&pool).unwrap().self_bond_minimum = u64::MAX;
        assert_eq!(
            reg.select_exact_with_incumbents(
                &BTreeMap::from([(pool, exact(MAX, MAX, MAX))]),
                &BTreeSet::new()
            ),
            Err(Reject::State)
        );
    }

    #[test]
    fn s04_i4_fixed_units_residual_backing_monotone() {
        use crate::i2_value::{MAX, Pool, Units};
        for supply in [1, 2, 3, 17, MAX] {
            for removed in [1, supply / 2 + 1, supply] {
                let mut previous = 0;
                for backing in [0, 1, 2, 3, 17, MAX - 1, MAX] {
                    let p = Pool::new(Units::new(backing).unwrap(), Units::new(supply).unwrap())
                        .unwrap();
                    let (left, exit) = p.exit(Units::new(removed).unwrap()).unwrap();
                    let numerator = u128::from(backing) * u128::from(supply - removed);
                    let denominator = u128::from(supply);
                    let ceil = numerator / denominator + u128::from(numerator % denominator != 0);
                    assert_eq!(u128::from(left.backing.get()), ceil);
                    assert!(left.backing.get() >= previous);
                    assert_eq!(left.backing.checked_add(exit), Ok(p.backing));
                    previous = left.backing.get();
                }
            }
        }
    }
}

/// Pool-specific private opening of the public financial-authority commitment.
/// This is a public owner-hash plus salt, never the NAM spending secret. Neither
/// opening is exported by canonical public registry bytes or Debug formatting.
#[derive(Clone, PartialEq, Eq)]
pub struct FinancialMapping {
    pool: Id,
    owner: FieldBytes,
    salt: FieldBytes,
    root: FieldBytes,
    siblings: [FieldBytes; 2],
}
impl FinancialMapping {
    pub fn new(pool: Id, owner: FieldBytes, salt: FieldBytes) -> Result<Self> {
        if pool == [0; 32] || owner.is_zero() || salt.is_zero() {
            return Err(Reject::Authorization);
        }
        let p = note::asset_limbs(pool);
        let leaf = crate::circuit::tagged(AUTH_TAG, &[p[0], p[1], owner.field(), salt.field()]);
        // Exactly S02's non-authority padding domains, with one permitted owner.
        let sibling = note::hash([Fp::from(AUTH_TREE_TAG), Fp::from(99)]);
        let other = note::hash([Fp::from(AUTH_TREE_TAG), Fp::ZERO, Fp::from(8), Fp::from(9)]);
        let parent = note::hash([Fp::from(AUTH_TREE_TAG), Fp::ZERO, leaf, sibling]);
        let root = note::hash([Fp::from(AUTH_TREE_TAG), Fp::ONE, parent, other]);
        Ok(Self {
            pool,
            owner,
            salt,
            root: FieldBytes::from_field(root),
            siblings: [
                FieldBytes::from_field(sibling),
                FieldBytes::from_field(other),
            ],
        })
    }
    pub fn root(&self) -> FieldBytes {
        self.root
    }
    pub(crate) fn owner(&self) -> FieldBytes {
        self.owner
    }
    pub(crate) fn witness(&self) -> (FieldBytes, [FieldBytes; 2]) {
        (self.salt, self.siblings)
    }
    fn validate(&self) -> Result<()> {
        if Self::new(self.pool, self.owner, self.salt)? != *self {
            return Err(Reject::Authorization);
        }
        Ok(())
    }
}

pub fn stable_id(network: Id, initial_operator: Id) -> Id {
    digest(
        b"CEC/DPoS/S03/stable-pool/v1",
        &[&network, &initial_operator],
    )
}

#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub network: Id,
    pub context: Id,
    pub pool: Id,
    pub operator: Id,
    /// Only Ed25519 (algorithm byte 1) is implemented.
    pub consensus_algorithm: u8,
    pub consensus: Id,
    pub financial: FinancialMapping,
    pub initial_commission: u32,
    pub commission: u32,
    pub maximum_commission: u32,
    pub self_bond_minimum: u64,
    pub metadata: String,
    pub sequence: u32,
    pub paused: bool,
    pub retired: bool,
}
impl Request {
    pub fn bytes(&self) -> Result<Vec<u8>> {
        self.financial.validate()?;
        if self.metadata.len() > MAX_METADATA
            || self.sequence > MAX_SEQUENCE
            || self.consensus_algorithm != 1
            || self.financial.pool != self.pool
            || self.self_bond_minimum == 0
            || self.initial_commission > COMMISSION_SCALE
            || self.commission > self.maximum_commission
            || self.maximum_commission > self.initial_commission
        {
            return Err(Reject::Bounds);
        }
        let mut b = b"CEC-DPoS-Registration\x01".to_vec();
        for x in [
            self.network,
            self.context,
            self.pool,
            self.operator,
            self.consensus,
        ] {
            b.extend(x);
        }
        b.push(self.consensus_algorithm);
        b.extend(self.financial.root.bytes());
        for x in [
            self.initial_commission,
            self.commission,
            self.maximum_commission,
            self.sequence,
        ] {
            b.extend(x.to_le_bytes());
        }
        b.extend(self.self_bond_minimum.to_le_bytes());
        b.extend((self.metadata.len() as u16).to_le_bytes());
        b.extend(self.metadata.as_bytes());
        b.extend([self.paused as u8, self.retired as u8]);
        Ok(b)
    }
    pub fn admin_message(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/S03/operator-administration/v1",
            &[&self.bytes()?],
        ))
    }
    pub fn pop_message(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/S03/consensus-key-possession/NOT-A-VOTE/v1",
            &[&self.bytes()?],
        ))
    }
}
#[derive(Clone)]
pub struct SignedRequest {
    pub request: Request,
    pub admin_signature: [u8; 64],
    pub consensus_pop: [u8; 64],
}
#[derive(Clone, PartialEq, Eq)]
enum FinancialAuthority {
    /// Retained S03/S02 fixture authority; never synthesized for I1 pools.
    Prototype(FinancialMapping),
    /// Exact public I1 owner and full 256-bit canonical commitment.
    Genesis { owner: FieldBytes, commitment: Id },
}
impl FinancialAuthority {
    fn owner(&self) -> FieldBytes {
        match self {
            Self::Prototype(mapping) => mapping.owner(),
            Self::Genesis { owner, .. } => *owner,
        }
    }
    fn mapping(&self) -> Result<FinancialMapping> {
        match self {
            Self::Prototype(mapping) => Ok(mapping.clone()),
            Self::Genesis { .. } => Err(Reject::Authorization),
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub pool: Id,
    pub operator: Id,
    pub consensus: Id,
    pub initial_commission: u32,
    pub commission: u32,
    pub maximum_commission: u32,
    pub self_bond_minimum: u64,
    pub metadata: String,
    pub sequence: u32,
    pub paused: bool,
    pub retired: bool,
    pub jailed: bool,
    pub tombstoned: bool,
    financial: FinancialAuthority,
    accepted: Id,
    lifecycle_sequence: u32,
}
impl Record {
    pub fn financial_root(&self) -> Result<FieldBytes> {
        Ok(self.financial.mapping()?.root())
    }
    pub(crate) fn financial_owner(&self) -> FieldBytes {
        self.financial.owner()
    }
    pub fn accepts_delegation(&self) -> bool {
        !self.retired && !self.tombstoned
    }
    pub fn eligible(&self, funded: Funded, protocol_floor: u64) -> bool {
        funded
            .exact()
            .and_then(|stake| self.eligible_exact(stake, protocol_floor))
            .unwrap_or(false)
    }
    fn eligible_exact(&self, stake: ExactStake, protocol_floor: u64) -> Result<bool> {
        Ok(!self.paused
            && !self.retired
            && !self.jailed
            && !self.tombstoned
            && protocol_floor > 0
            && stake.meets_minimum(self.self_bond_minimum.max(protocol_floor))?)
    }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Funded {
    pub self_bond: u128,
    pub delegation: u128,
}
impl Funded {
    /// S03/genesis whole-atom inputs enter the same exact selector. The joined
    /// accountant supplies its actual B/S and role units directly instead.
    pub(crate) fn exact(self) -> Result<ExactStake> {
        use crate::i2_value::{Pool, Units};
        let operator =
            Units::from_atoms(u64::try_from(self.self_bond).map_err(|_| Reject::Bounds)?)?;
        let delegated =
            Units::from_atoms(u64::try_from(self.delegation).map_err(|_| Reject::Bounds)?)?;
        let total = operator.checked_add(delegated)?;
        ExactStake::new(Pool::new(total, total)?, operator, delegated)
    }
}

/// Read-only exact selection input. Private fields ensure the selector cannot
/// receive a caller's rounded role values or an unchecked ownership attribution.
/// This is a view of the accountant's pool, never another monetary balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactStake {
    pool: crate::i2_value::Pool,
    operator: crate::i2_value::Units,
}
impl ExactStake {
    pub fn new(
        pool: crate::i2_value::Pool,
        operator: crate::i2_value::Units,
        delegated: crate::i2_value::Units,
    ) -> Result<Self> {
        crate::i2_value::Pool::new(pool.backing, pool.supply)?;
        if operator.checked_add(delegated)? != pool.supply {
            return Err(Reject::Bounds);
        }
        Ok(Self { pool, operator })
    }
    pub fn backing(self) -> crate::i2_value::Units {
        self.pool.backing
    }
    pub fn meets_minimum(self, minimum: u64) -> Result<bool> {
        use crate::i2_value::{Q, Units};
        // M above CAP is unattainable; reject eligibility before M*Q*S.
        // B,U,S <= MAX=CAP*Q <2^62, so both remaining products <2^124.
        if self.pool.supply == Units::ZERO
            || self.pool.backing == Units::ZERO
            || u128::from(minimum) > cec_nam::supply::TOTAL_CEC
        {
            return Ok(false);
        }
        let attributed = u128::from(self.pool.backing.get())
            .checked_mul(u128::from(self.operator.get()))
            .ok_or(Reject::Bounds)?;
        let required = u128::from(minimum)
            .checked_mul(u128::from(Q))
            .and_then(|v| v.checked_mul(u128::from(self.pool.supply.get())))
            .ok_or(Reject::Bounds)?;
        Ok(attributed >= required)
    }
    pub fn power(self) -> u128 {
        u128::from(self.pool.backing.get() / crate::i2_value::Q)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selected {
    pub pool: Id,
    pub power: u128,
}

/// Independently selected lifecycle authority, never a candidate-admin request.
/// Jail evidence verification and authorized unjailing remain outside this slice;
/// only monotonically adding jail/tombstone is supported here.
#[derive(Clone)]
pub struct Lifecycle {
    pub network: Id,
    pub context: Id,
    pub pool: Id,
    pub sequence: u32,
    pub tombstone: bool,
    pub signature: [u8; 64],
}
impl Lifecycle {
    pub fn message(&self) -> Id {
        digest(
            b"CEC/DPoS/S03/authenticated-lifecycle/v1",
            &[
                &self.network,
                &self.context,
                &self.pool,
                &self.sequence.to_le_bytes(),
                &[self.tombstone as u8],
            ],
        )
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Registry {
    network: Id,
    context: Id,
    lifecycle_key: Id,
    protocol_floor: u64,
    records: BTreeMap<Id, Record>,
    used_consensus: BTreeSet<Id>,
}
impl Registry {
    pub fn new(network: Id, context: Id, lifecycle_key: Id, protocol_floor: u64) -> Result<Self> {
        if network == [0; 32] || context == [0; 32] {
            return Err(Reject::Context);
        }
        cec_nam::supply::key(lifecycle_key).map_err(|_| Reject::Authorization)?;
        if protocol_floor == 0 {
            return Err(Reject::Bounds);
        }
        Ok(Self {
            network,
            context,
            lifecycle_key,
            protocol_floor,
            records: BTreeMap::new(),
            used_consensus: BTreeSet::new(),
        })
    }
    /// Import only independently authenticated I1 facts. The retained Plan is
    /// matched to the already authenticated partition's plan identity so its
    /// protocol floor and finalizer are not fresh caller-appointed authority.
    /// No initializer, signature verifier, owner artifacts or S03 mapping is
    /// recreated. Later native lifecycle evidence is outside this constructor.
    pub(crate) fn from_authenticated_genesis(
        genesis: &Genesis,
        trusted: &Trust,
        plan: &gp::Plan,
        context: Id,
    ) -> Result<Self> {
        if genesis.artifact_identity() != trusted.artifact
            || genesis.context().proof != trusted.proof
            || genesis.context().policy != trusted.policy
            || !genesis.partition().is_dpos()
        {
            return Err(Reject::Context);
        }
        const PREFIX: &[u8] = b"NAM-GENESIS-RIGHTS1";
        let state = genesis.partition().state_bytes();
        let offset = PREFIX.len() + 1;
        let encoded = plan.encode().map_err(|_| Reject::Encoding)?;
        let plan_id = cec_nam::digest(b"NAM/DPoS/genesis-plan/v1", &[&encoded]);
        if state.get(..PREFIX.len()) != Some(PREFIX)
            || state.get(PREFIX.len()) != Some(&1)
            || state.get(offset..offset + 32) != Some(plan_id.as_slice())
            || plan.config.network != genesis.allocations().bootstrap().network
        {
            return Err(Reject::Context);
        }
        let mut registry = Self::new(
            plan.config.network,
            context,
            plan.config.finalizer,
            plan.config.protocol_self_bond_minimum,
        )?;
        let mut funded = BTreeMap::new();
        let mut expected = Vec::new();
        for pool in genesis.partition().pools() {
            let r = &pool.registration;
            let commitment = gp::financial_commitment(r.pool, r.financial_owner);
            let accepted = digest(
                b"CEC/DPoS/I3/accepted-I1-registration/v1",
                &[&trusted.artifact, &plan_id, &r.pool, &commitment],
            );
            let record = Record {
                pool: r.pool,
                operator: r.operator,
                consensus: r.consensus,
                initial_commission: r.initial_commission,
                commission: r.commission,
                maximum_commission: r.maximum_commission,
                self_bond_minimum: r.self_bond_minimum,
                metadata: r.metadata.clone(),
                sequence: r.sequence,
                paused: r.paused,
                retired: r.retired,
                jailed: false,
                tombstoned: false,
                financial: FinancialAuthority::Genesis {
                    owner: r.financial_owner,
                    commitment,
                },
                accepted,
                lifecycle_sequence: 0,
            };
            if registry.records.insert(r.pool, record).is_some()
                || !registry.used_consensus.insert(r.consensus)
            {
                return Err(Reject::Conflict);
            }
            funded.insert(
                r.pool,
                Funded {
                    self_bond: pool.self_bond,
                    delegation: pool.delegation,
                },
            );
            if pool.selected {
                expected.push(Selected {
                    pool: r.pool,
                    power: pool.power,
                });
            }
        }
        expected.sort_by(|a, b| b.power.cmp(&a.power).then_with(|| a.pool.cmp(&b.pool)));
        if registry.select_initial(&funded)? != expected {
            return Err(Reject::Context);
        }
        Ok(registry)
    }
    pub fn context(&self) -> Id {
        self.context
    }
    pub fn network(&self) -> Id {
        self.network
    }
    pub fn get(&self, pool: &Id) -> Result<&Record> {
        self.records.get(pool).ok_or(Reject::State)
    }
    pub(crate) fn financial_mapping(&self, pool: &Id) -> Result<FinancialMapping> {
        self.get(pool)?.financial.mapping()
    }
    pub fn apply(&mut self, signed: &SignedRequest) -> Result<()> {
        // I1 registrations use their maintained authorization domains. Import
        // grants selection over that fixed cohort, not S03 administration.
        if self
            .records
            .values()
            .any(|r| matches!(&r.financial, FinancialAuthority::Genesis { .. }))
        {
            return Err(Reject::Authorization);
        }
        let r = &signed.request;
        let bytes = r.bytes()?;
        if r.network != self.network
            || r.context != self.context
            || r.pool != stable_id(self.network, r.operator)
        {
            return Err(Reject::Context);
        }
        if r.operator == r.consensus
            || r.operator == self.lifecycle_key
            || r.consensus == self.lifecycle_key
        {
            return Err(Reject::Authorization);
        }
        verify(r.operator, &r.admin_message()?, signed.admin_signature)?;
        verify(r.consensus, &r.pop_message()?, signed.consensus_pop)?;
        let accepted = digest(b"CEC/DPoS/S03/accepted-registration/v1", &[&bytes]);
        if let Some(old) = self.records.get(&r.pool) {
            if r.sequence == old.sequence {
                return if accepted == old.accepted {
                    Ok(())
                } else {
                    Err(Reject::Conflict)
                };
            }
            if r.sequence <= old.sequence || r.sequence > MAX_SEQUENCE {
                return Err(Reject::Conflict);
            }
            if old.retired || old.tombstoned {
                return Err(Reject::State);
            }
            if r.operator != old.operator
                || r.initial_commission != old.initial_commission
                || r.self_bond_minimum < old.self_bond_minimum
                || FinancialAuthority::Prototype(r.financial.clone()) != old.financial
                || r.maximum_commission > old.maximum_commission
            {
                return Err(Reject::Authorization);
            }
            // Restoration after a decrease is NOT_SELECTED; no new permission or
            // claimed permanent lifetime-ratchet policy is introduced by S03.
            if r.commission > old.commission {
                return Err(Reject::State);
            }
            if r.consensus != old.consensus && self.used_consensus.contains(&r.consensus) {
                return Err(Reject::Conflict);
            }
        } else {
            if self.records.len() >= MAX_CANDIDATES
                || r.sequence != 0
                || r.initial_commission != r.commission
                || r.initial_commission != r.maximum_commission
                || r.retired
                || self.used_consensus.contains(&r.consensus)
            {
                return Err(Reject::Conflict);
            }
            if self.used_consensus.contains(&r.operator) {
                return Err(Reject::Authorization);
            }
        }
        if self.records.values().any(|old| old.operator == r.consensus) {
            return Err(Reject::Authorization);
        }
        let (jailed, tombstoned, lifecycle_sequence) = self
            .records
            .get(&r.pool)
            .map(|x| (x.jailed, x.tombstoned, x.lifecycle_sequence))
            .unwrap_or((false, false, 0));
        let record = Record {
            pool: r.pool,
            operator: r.operator,
            consensus: r.consensus,
            initial_commission: r.initial_commission,
            commission: r.commission,
            maximum_commission: r.maximum_commission,
            self_bond_minimum: r.self_bond_minimum,
            metadata: r.metadata.clone(),
            sequence: r.sequence,
            paused: r.paused,
            retired: r.retired,
            jailed,
            tombstoned,
            financial: FinancialAuthority::Prototype(r.financial.clone()),
            accepted,
            lifecycle_sequence,
        };
        self.used_consensus.insert(r.consensus);
        self.records.insert(r.pool, record);
        Ok(())
    }
    pub fn lifecycle(&mut self, event: &Lifecycle) -> Result<()> {
        if self
            .records
            .values()
            .any(|r| matches!(&r.financial, FinancialAuthority::Genesis { .. }))
        {
            return Err(Reject::Authorization);
        }
        if event.network != self.network || event.context != self.context {
            return Err(Reject::Context);
        }
        verify(self.lifecycle_key, &event.message(), event.signature)?;
        let old = self.get(&event.pool)?;
        if event.sequence <= old.lifecycle_sequence || event.sequence > MAX_SEQUENCE {
            return Err(Reject::Conflict);
        }
        let record = self.records.get_mut(&event.pool).ok_or(Reject::State)?;
        record.jailed = true;
        record.tombstoned |= event.tombstone;
        record.lifecycle_sequence = event.sequence;
        Ok(())
    }
    /// Caller must supply checked, already-effective backing from its authenticated
    /// plan/ledger boundary. This pure arithmetic helper cannot create funding.
    pub fn select_initial(&self, funded: &BTreeMap<Id, Funded>) -> Result<Vec<Selected>> {
        self.select_with_incumbents(funded, &BTreeSet::new())
    }
    /// Shared exact comparator. The caller derives incumbents from effective
    /// authority at the calculation height, never a pending or desired roster.
    /// Backing is selected component DATA here, not proof of native money.
    pub fn select_with_incumbents(
        &self,
        funded: &BTreeMap<Id, Funded>,
        incumbents: &BTreeSet<Id>,
    ) -> Result<Vec<Selected>> {
        let exact = funded
            .iter()
            .map(|(pool, value)| Ok((*pool, value.exact()?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        self.select_exact_with_incumbents(&exact, incumbents)
    }
    /// S04-P01: rank exact B, then project floor(B/Q) once per selected pool.
    /// Role attribution affects only the exact operator-minimum predicate.
    pub fn select_exact_with_incumbents(
        &self,
        funded: &BTreeMap<Id, ExactStake>,
        incumbents: &BTreeSet<Id>,
    ) -> Result<Vec<Selected>> {
        let mut selected = vec![];
        let mut backed = crate::i2_value::Units::ZERO;
        for (pool, value) in funded {
            let record = self.get(pool)?;
            // Check all supplied backing, including excluded/unselected pools.
            backed = backed.checked_add(value.backing())?;
            if record.eligible_exact(*value, self.protocol_floor)? {
                selected.push((*pool, *value));
            }
        }
        selected.sort_by(|a, b| {
            b.1.backing()
                .cmp(&a.1.backing())
                .then_with(|| incumbents.contains(&b.0).cmp(&incumbents.contains(&a.0)))
                .then_with(|| a.0.cmp(&b.0))
        });
        selected.truncate(32);
        let selected = selected
            .into_iter()
            .map(|(pool, stake)| {
                let power = stake.power();
                if power == 0 || power > i64::MAX as u128 {
                    return Err(Reject::Bounds);
                }
                Ok(Selected { pool, power })
            })
            .collect::<Result<Vec<_>>>()?;
        let total = selected.iter().try_fold(0u128, |total, entry| {
            total.checked_add(entry.power).ok_or(Reject::Bounds)
        })?;
        if selected.is_empty() || total == 0 {
            return Err(Reject::State);
        }
        if total > ENGINE_MAX_TOTAL_POWER {
            return Err(Reject::Bounds);
        }
        Ok(selected)
    }
    /// Commitment to current checked records AND retired key history. Reconstructing
    /// a registry from a producer-selected digest is intentionally not an API.
    pub fn root(&self) -> Id {
        let mut b = vec![];
        b.extend(self.network);
        b.extend(self.context);
        b.extend(self.lifecycle_key);
        b.extend(self.protocol_floor.to_le_bytes());
        b.extend((self.records.len() as u32).to_le_bytes());
        for r in self.records.values() {
            b.extend(r.pool);
            b.extend(r.accepted);
            b.extend([r.jailed as u8, r.tombstoned as u8]);
            b.extend(r.lifecycle_sequence.to_le_bytes());
        }
        b.extend((self.used_consensus.len() as u32).to_le_bytes());
        for key in &self.used_consensus {
            b.extend(key);
        }
        digest(b"CEC/DPoS/S03/checked-registry/v1", &[&b])
    }
}
