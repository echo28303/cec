//! Canonical configuration/authority records used by the registry reducer.
//! Supply policies are owner-selected lifetime caps or issuer-managed issuance. Nothing
//! here registers an asset, issues value, or grants mint authority.
use crate::{Id, Reader, Reject, Result, digest};
use ed25519_dalek::VerifyingKey;

pub const MAX_PRECISION: u8 = 9;
pub const MAX_ALLOCATIONS: usize = 65_536;
pub const GENESIS_CEC: u128 = 200_000_000_000_000;
pub const FUTURE_CEC: u128 = 800_000_000_000_000;
pub const TOTAL_CEC: u128 = 1_000_000_000_000_000;
pub const REWARD_CEC: u128 = 4_000_000;
pub const ELIGIBLE_BLOCKS: u64 = 200_000_000;

pub fn key(bytes: Id) -> Result<VerifyingKey> {
    let k = VerifyingKey::from_bytes(&bytes).map_err(|_| Reject::Encoding)?;
    if k.is_weak() || k.to_edwards().compress().to_bytes() != bytes {
        return Err(Reject::Authorization);
    }
    Ok(k)
}
pub fn atoms(whole: u128, precision: u8) -> Result<u128> {
    if precision > MAX_PRECISION {
        return Err(Reject::Bounds);
    }
    whole
        .checked_mul(10u128.pow(u32::from(precision)))
        .ok_or(Reject::Overflow)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bootstrap {
    pub network: Id,
    pub native_precision: u8,
    pub admission_key: Id,
}
impl Bootstrap {
    pub fn encode(&self) -> Result<Vec<u8>> {
        key(self.admission_key)?;
        atoms(TOTAL_CEC, self.native_precision)?;
        let mut out = b"NAMB1".to_vec();
        out.extend(self.network);
        out.push(self.native_precision);
        out.extend(self.admission_key);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.array::<5>()? != *b"NAMB1" {
            return Err(Reject::Encoding);
        }
        let b = Self {
            network: r.array()?,
            native_precision: r.byte()?,
            admission_key: r.array()?,
        };
        r.end()?;
        b.encode()?;
        Ok(b)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(b"NAM/bootstrap", &[&self.encode()?]))
    }
}
/// Selected once by development-team admission, immutable through issuer rotation.
/// IssuerManaged has no policy mint cap; all counters still use checked u128.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplyPolicy {
    LifetimeCap(u128),
    IssuerManaged,
}
impl SupplyPolicy {
    pub fn validate(self) -> Result<()> {
        if self == Self::LifetimeCap(0) {
            Err(Reject::Bounds)
        } else {
            Ok(())
        }
    }
    pub(crate) fn put(self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        match self {
            Self::LifetimeCap(cap) => {
                out.push(1);
                out.extend(cap.to_le_bytes());
            }
            Self::IssuerManaged => out.push(2),
        }
        Ok(())
    }
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let p = match r.byte()? {
            1 => Self::LifetimeCap(r.u128()?),
            2 => Self::IssuerManaged,
            _ => return Err(Reject::Encoding),
        };
        p.validate()?;
        Ok(p)
    }
}
/// Current token record shared by operations and the registry reducer.
/// CEC is a separate protocol-supply record and cannot inhabit TokenRecord.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    pub asset: Id,
    pub precision: u8,
    pub issuer: Id,
    pub policy: SupplyPolicy,
    pub lifetime_issued: u128,
    pub burned: u128,
    pub authority_nonce: u64,
}
impl TokenRecord {
    pub fn validate(&self) -> Result<()> {
        if self.asset == [0; 32]
            || self.precision > MAX_PRECISION
            || self.burned > self.lifetime_issued
        {
            return Err(Reject::Bounds);
        }
        self.policy.validate()?;
        if matches!(self.policy,SupplyPolicy::LifetimeCap(cap) if self.lifetime_issued>cap) {
            return Err(Reject::Bounds);
        }
        key(self.issuer)?;
        Ok(())
    }
    /// Some(headroom) for a lifetime cap; None means no issuer-managed policy cap.
    /// Burning never restores a lifetime quota. This conveys no mint authority.
    pub fn remaining(&self) -> Result<Option<u128>> {
        self.validate()?;
        Ok(match self.policy {
            SupplyPolicy::LifetimeCap(cap) => Some(cap - self.lifetime_issued),
            SupplyPolicy::IssuerManaged => None,
        })
    }
    /// Both policies retain finite, exact arithmetic; overflow never resets history.
    pub fn check_mint_amount(&self, amount: u128) -> Result<()> {
        if amount == 0 {
            return Err(Reject::Bounds);
        }
        if self.remaining()?.is_some_and(|left| amount > left) {
            return Err(Reject::Bounds);
        }
        self.lifetime_issued
            .checked_add(amount)
            .ok_or(Reject::Overflow)?;
        Ok(())
    }
    pub fn outstanding(&self) -> Result<u128> {
        self.validate()?;
        Ok(self.lifetime_issued - self.burned)
    }
    pub fn next_nonce(&self) -> Result<u64> {
        self.authority_nonce.checked_add(1).ok_or(Reject::Overflow)
    }
}
/// Explicit public allocation declarations; rho and proof construction are S04.
/// One record is one bounded note, never an implicit payment-splitting policy.
#[derive(Clone, PartialEq, Eq)]
pub struct Allocation {
    pub ordinal: u32,
    pub asset: Id,
    pub owner: crate::note::FieldBytes,
    pub amount: u64,
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    #[test]
    fn finite_native_supply_and_token_cap() {
        for d in 0..=9 {
            let genesis = atoms(GENESIS_CEC, d).unwrap();
            let future = atoms(FUTURE_CEC, d).unwrap();
            assert_eq!(genesis + future, atoms(TOTAL_CEC, d).unwrap());
            assert_eq!(
                atoms(REWARD_CEC, d).unwrap() * ELIGIBLE_BLOCKS as u128,
                future
            );
        }
        assert!(atoms(TOTAL_CEC, 10).is_err());
        assert!(atoms(u128::MAX, 1).is_err());
        let mut r = TokenRecord {
            asset: [1; 32],
            precision: 9,
            issuer: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
            policy: SupplyPolicy::LifetimeCap(1000),
            lifetime_issued: 700,
            burned: 200,
            authority_nonce: 4,
        };
        assert_eq!(r.remaining(), Ok(Some(300)));
        assert_eq!(r.outstanding(), Ok(500));
        r.issuer = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        r.authority_nonce = 5;
        assert_eq!(r.remaining(), Ok(Some(300)));
        r.lifetime_issued = 1001;
        assert!(r.validate().is_err());
    }
    #[test]
    fn bootstrap_identity_and_codec() {
        let b = Bootstrap {
            network: [1; 32],
            native_precision: 8,
            admission_key: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
        };
        let bytes = b.encode().unwrap();
        assert_eq!(Bootstrap::decode(&bytes), Ok(b.clone()));
        let id = b.identity().unwrap();
        let mut b2 = b.clone();
        b2.network[0] ^= 1;
        assert_ne!(id, b2.identity().unwrap());
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(Bootstrap::decode(&bad).is_err());
    }
}

impl TokenRecord {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = b"NAMR1".to_vec();
        out.extend(self.asset);
        out.push(self.precision);
        out.extend(self.issuer);
        self.policy.put(&mut out)?;
        out.extend(self.lifetime_issued.to_le_bytes());
        out.extend(self.burned.to_le_bytes());
        out.extend(self.authority_nonce.to_le_bytes());
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.array::<5>()? != *b"NAMR1" {
            return Err(Reject::Encoding);
        }
        let record = Self {
            asset: r.array()?,
            precision: r.byte()?,
            issuer: r.array()?,
            policy: SupplyPolicy::read(&mut r)?,
            lifetime_issued: r.u128()?,
            burned: r.u128()?,
            authority_nonce: r.u64()?,
        };
        r.end()?;
        record.validate()?;
        Ok(record)
    }
}
/// Canonical public genesis declaration bytes, before note construction. Groups
/// are asset-ID ordered; per-asset note ordinals are contiguous from zero.
pub fn encode_allocations(allocations: &[Allocation]) -> Result<Vec<u8>> {
    if allocations.len() > MAX_ALLOCATIONS {
        return Err(Reject::Bounds);
    }
    let mut out = b"NAMA1".to_vec();
    out.extend((allocations.len() as u32).to_le_bytes());
    let mut previous: Option<&Allocation> = None;
    for a in allocations {
        if a.amount == 0 || a.owner.is_zero() {
            return Err(Reject::Shape);
        }
        let expected = match previous {
            None => 0,
            Some(p) if p.asset == a.asset => p.ordinal.checked_add(1).ok_or(Reject::Overflow)?,
            Some(p) if p.asset < a.asset => 0,
            _ => return Err(Reject::Shape),
        };
        if a.ordinal != expected {
            return Err(Reject::Shape);
        }
        out.extend(a.ordinal.to_le_bytes());
        out.extend(a.asset);
        out.extend(a.owner.bytes());
        out.extend(a.amount.to_le_bytes());
        previous = Some(a);
    }
    Ok(out)
}
pub fn decode_allocations(bytes: &[u8]) -> Result<Vec<Allocation>> {
    if bytes.len() > 9 + MAX_ALLOCATIONS * 76 {
        return Err(Reject::Bounds);
    }
    let mut r = Reader::new(bytes);
    if r.array::<5>()? != *b"NAMA1" {
        return Err(Reject::Encoding);
    }
    let n = r.u32()? as usize;
    if n > MAX_ALLOCATIONS || bytes.len() != 9 + n * 76 {
        return Err(Reject::Bounds);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(Allocation {
            ordinal: r.u32()?,
            asset: r.array()?,
            owner: crate::note::FieldBytes::new(r.array()?)?,
            amount: r.u64()?,
        });
    }
    r.end()?;
    encode_allocations(&out)?;
    Ok(out)
}
#[cfg(test)]
mod codec_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    #[test]
    fn registry_and_allocation_current_codecs() {
        let r = TokenRecord {
            asset: [255; 32],
            precision: 9,
            issuer: SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
            policy: SupplyPolicy::LifetimeCap(u128::MAX),
            lifetime_issued: 700,
            burned: 200,
            authority_nonce: 4,
        };
        let bytes = r.encode().unwrap();
        assert_eq!(TokenRecord::decode(&bytes), Ok(r.clone()));
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(TokenRecord::decode(&bad).is_err());
        let a = vec![Allocation {
            ordinal: 0,
            asset: [0; 32],
            owner: crate::note::FieldBytes::from_field(pasta_curves::Fp::from(7)),
            amount: 100,
        }];
        let bytes = encode_allocations(&a).unwrap();
        assert!(decode_allocations(&bytes).unwrap() == a);
        let mut bad = bytes.clone();
        bad[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_allocations(&bad).is_err());
        let mut bad = bytes.clone();
        bad.extend([0]);
        assert!(decode_allocations(&bad).is_err());
        assert!(decode_allocations(b"old-genesis").is_err());
        for d in 0..=MAX_PRECISION {
            let total = atoms(GENESIS_CEC, d).unwrap();
            let notes = total.div_ceil(u64::MAX as u128);
            assert!(notes <= MAX_ALLOCATIONS as u128);
            assert!(atoms(REWARD_CEC, d).unwrap() <= u64::MAX as u128);
        }
        assert!(
            (GENESIS_CEC * 10u128.pow(10)).div_ceil(u64::MAX as u128) > MAX_ALLOCATIONS as u128
        );
    }
}

/// Canonical native supply snapshot, shared by S03 state and S05/S08 integration.
/// Future authorization is never part of issued/spendable value before rewards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSupply {
    pub precision: u8,
    pub genesis_issued: u128,
    pub future_issued: u128,
    pub burned: u128,
    pub eligible_rewards: u64,
}
impl NativeSupply {
    /// One common finalized eligible block, including an empty block. This is
    /// arithmetic only; the caller owns authenticated native height/idempotence.
    pub(crate) fn finalize_subsidy(&mut self) -> Result<u64> {
        self.validate()?;
        if self.eligible_rewards == ELIGIBLE_BLOCKS {
            return Ok(0);
        }
        let reward = atoms(REWARD_CEC, self.precision)?;
        let payout = u64::try_from(reward).map_err(|_| Reject::Overflow)?;
        let mut next = self.clone();
        next.eligible_rewards = next
            .eligible_rewards
            .checked_add(1)
            .ok_or(Reject::Overflow)?;
        next.future_issued = next
            .future_issued
            .checked_add(reward)
            .ok_or(Reject::Overflow)?;
        next.validate()?;
        *self = next;
        Ok(payout)
    }
    pub fn validate(&self) -> Result<()> {
        let expected_genesis = atoms(GENESIS_CEC, self.precision)?;
        let reward = atoms(REWARD_CEC, self.precision)?;
        if self.eligible_rewards > ELIGIBLE_BLOCKS
            || self.genesis_issued != expected_genesis
            || self.future_issued
                != reward
                    .checked_mul(self.eligible_rewards as u128)
                    .ok_or(Reject::Overflow)?
        {
            return Err(Reject::Bounds);
        }
        let issued = self
            .genesis_issued
            .checked_add(self.future_issued)
            .ok_or(Reject::Overflow)?;
        if issued > atoms(TOTAL_CEC, self.precision)? || self.burned > issued {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = b"NAMS1".to_vec();
        out.push(self.precision);
        out.extend(self.genesis_issued.to_le_bytes());
        out.extend(self.future_issued.to_le_bytes());
        out.extend(self.burned.to_le_bytes());
        out.extend(self.eligible_rewards.to_le_bytes());
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.array::<5>()? != *b"NAMS1" {
            return Err(Reject::Encoding);
        }
        let s = Self {
            precision: r.byte()?,
            genesis_issued: r.u128()?,
            future_issued: r.u128()?,
            burned: r.u128()?,
            eligible_rewards: r.u64()?,
        };
        r.end()?;
        s.validate()?;
        Ok(s)
    }
    pub fn outstanding(&self) -> Result<u128> {
        self.validate()?;
        Ok(self.genesis_issued + self.future_issued - self.burned)
    }
}
#[cfg(test)]
mod native_tests {
    use super::*;
    #[test]
    fn future_authority_is_not_spendable_genesis() {
        let mut s = NativeSupply {
            precision: 9,
            genesis_issued: atoms(GENESIS_CEC, 9).unwrap(),
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        assert_eq!(s.outstanding(), Ok(s.genesis_issued));
        assert_eq!(NativeSupply::decode(&s.encode().unwrap()), Ok(s.clone()));
        s.future_issued = atoms(FUTURE_CEC, 9).unwrap();
        assert!(s.validate().is_err());
        s.eligible_rewards = ELIGIBLE_BLOCKS;
        assert_eq!(s.outstanding(), atoms(TOTAL_CEC, 9));
        s.eligible_rewards += 1;
        assert!(s.validate().is_err());
        s.eligible_rewards = 0;
        s.future_issued = 0;
        s.burned = s.genesis_issued + 1;
        assert!(s.validate().is_err());
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;
    #[test]
    fn canonical_nonweak_authority_keys() {
        // ZIP215 decompression accepts noncanonical representatives. Authority IDs do
        // not: two encodings of one group element must not become distinct issuers.
        let noncanonical = (0u8..19)
            .find_map(|n| {
                let mut b = [255; 32];
                b[0] = 0xed + n;
                b[31] = 0x7f;
                let k = VerifyingKey::from_bytes(&b).ok()?;
                (!k.is_weak() && k.to_edwards().compress().to_bytes() != b).then_some(b)
            })
            .expect("noncanonical nonweak ZIP215 fixture");
        assert_eq!(key(noncanonical), Err(Reject::Authorization));
        let mut identity = [0; 32];
        identity[0] = 1;
        assert_eq!(key(identity), Err(Reject::Authorization));
    }
}

/// Bounded canonical registry declarations, not an authenticated registry or
/// ledger constructor. Native comes first; tokens are strictly asset-ID ordered.
pub const MAX_TOKENS: usize = 4096;
pub fn encode_registry(native: &NativeSupply, tokens: &[TokenRecord]) -> Result<Vec<u8>> {
    if tokens.len() > MAX_TOKENS {
        return Err(Reject::Bounds);
    }
    let mut out = b"NAMG1".to_vec();
    out.extend(native.encode()?);
    out.extend((tokens.len() as u16).to_le_bytes());
    let mut previous = None;
    for t in tokens {
        if previous.is_some_and(|p| p >= t.asset) {
            return Err(Reject::Shape);
        }
        previous = Some(t.asset);
        let bytes = t.encode()?;
        out.extend((bytes.len() as u16).to_le_bytes());
        out.extend(bytes);
    }
    Ok(out)
}
pub fn decode_registry(bytes: &[u8]) -> Result<(NativeSupply, Vec<TokenRecord>)> {
    if bytes.len() > 5 + 62 + 2 + MAX_TOKENS * (2 + 127) {
        return Err(Reject::Bounds);
    }
    let mut r = Reader::new(bytes);
    if r.array::<5>()? != *b"NAMG1" {
        return Err(Reject::Encoding);
    }
    let native = NativeSupply::decode(&r.array::<62>()?)?;
    let count = r.u16()? as usize;
    if count > MAX_TOKENS {
        return Err(Reject::Bounds);
    }
    let mut tokens = Vec::with_capacity(count);
    for _ in 0..count {
        let len = r.u16()? as usize;
        let t = match len {
            111 => TokenRecord::decode(&r.array::<111>()?)?,
            127 => TokenRecord::decode(&r.array::<127>()?)?,
            _ => return Err(Reject::Bounds),
        };
        tokens.push(t);
    }
    r.end()?;
    encode_registry(&native, &tokens)?;
    Ok((native, tokens))
}
/// Check public declarations and their exact sums. registry::AllocationState uses
/// this after matching trusted configuration. S04 constructs commitments; S05
/// authenticates complete initialization.
pub fn check_genesis_declarations(
    bootstrap: &Bootstrap,
    native: &NativeSupply,
    tokens: &[TokenRecord],
    allocations: &[Allocation],
) -> Result<()> {
    bootstrap.encode()?;
    encode_registry(native, tokens)?;
    encode_allocations(allocations)?;
    if native.precision != bootstrap.native_precision
        || native.future_issued != 0
        || native.eligible_rewards != 0
        || native.burned != 0
    {
        return Err(Reject::Bounds);
    }
    let mut totals = std::collections::BTreeMap::new();
    for a in allocations {
        let total = totals.entry(a.asset).or_insert(0u128);
        *total = total
            .checked_add(a.amount as u128)
            .ok_or(Reject::Overflow)?;
    }
    if totals.remove(&[0; 32]).unwrap_or(0) != native.genesis_issued {
        return Err(Reject::Bounds);
    }
    for t in tokens {
        if t.burned != 0
            || t.authority_nonce != 0
            || totals.remove(&t.asset).unwrap_or(0) != t.lifetime_issued
        {
            return Err(Reject::Bounds);
        }
    }
    if !totals.is_empty() {
        return Err(Reject::Authorization);
    }
    Ok(())
}

#[cfg(test)]
mod selected_policy_tests {
    use super::*;
    use crate::operation::{Body, Candidate, Context, Kind};
    use ed25519_dalek::{Signer, SigningKey};
    fn token() -> TokenRecord {
        TokenRecord {
            asset: [1; 32],
            precision: 9,
            issuer: SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
            policy: SupplyPolicy::LifetimeCap(100),
            lifetime_issued: 80,
            burned: 20,
            authority_nonce: 3,
        }
    }
    #[test]
    fn capped_and_issuer_managed_rights_are_distinct() {
        let mut t = token();
        assert_eq!(t.remaining(), Ok(Some(20)));
        assert_eq!(t.outstanding(), Ok(60));
        assert_eq!(t.check_mint_amount(20), Ok(()));
        assert!(t.check_mint_amount(21).is_err());
        t.policy = SupplyPolicy::IssuerManaged;
        assert_eq!(t.remaining(), Ok(None));
        assert_eq!(t.check_mint_amount(1000), Ok(()));
        let bytes = t.encode().unwrap();
        assert_eq!(TokenRecord::decode(&bytes), Ok(t.clone()));
        let mut bad = bytes.clone();
        bad[70] = 3;
        assert!(TokenRecord::decode(&bad).is_err());
        t.issuer = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        t.authority_nonce += 1;
        assert_eq!(t.remaining(), Ok(None));
        assert_eq!(t.outstanding(), Ok(60));
        t.lifetime_issued = u128::MAX;
        assert_eq!(t.check_mint_amount(1), Err(Reject::Overflow));
        t.asset = [0; 32];
        assert!(t.validate().is_err());
    }
    #[test]
    fn admission_signature_binds_selected_supply_rights() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let context = Context {
            bootstrap: [1; 32],
            genesis: [2; 32],
            proof: [3; 32],
            policy: [4; 32],
        };
        let mut c = Candidate {
            body: Body {
                admission: crate::operation::AdmissionPolicy::HistoricalNam2,
                context: context.clone(),
                root: crate::note::FieldBytes::from_field(pasta_curves::Fp::from(0)),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::Register {
                    asset: [1; 32],
                    precision: 9,
                    policy: SupplyPolicy::IssuerManaged,
                    issuer: key.verifying_key().to_bytes(),
                    nonce: 0,
                },
            },
            proof: vec![],
            signature: Some([0; 64]),
        };
        c.signature = Some(key.sign(&c.authorization_message().unwrap()).to_bytes());
        assert_eq!(
            c.check_registration(&context, key.verifying_key().to_bytes()),
            Ok(())
        );
        assert!(Candidate::decode(&c.encode().unwrap()).unwrap() == c);
        if let Kind::Register { policy, .. } = &mut c.body.kind {
            *policy = SupplyPolicy::LifetimeCap(100);
        }
        assert!(
            c.check_registration(&context, key.verifying_key().to_bytes())
                .is_err()
        );
    }
    #[test]
    fn registry_and_genesis_declaration_sums_without_state_generation() {
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        let b = Bootstrap {
            network: [1; 32],
            native_precision: 0,
            admission_key: key,
        };
        let n = NativeSupply {
            precision: 0,
            genesis_issued: GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let mut t = token();
        t.burned = 0;
        t.authority_nonce = 0;
        t.policy = SupplyPolicy::IssuerManaged;
        let owner = crate::note::FieldBytes::from_field(pasta_curves::Fp::from(9));
        let a = vec![
            Allocation {
                ordinal: 0,
                asset: [0; 32],
                owner,
                amount: GENESIS_CEC as u64,
            },
            Allocation {
                ordinal: 0,
                asset: t.asset,
                owner,
                amount: 80,
            },
        ];
        let bytes = encode_registry(&n, &[t.clone()]).unwrap();
        assert_eq!(decode_registry(&bytes), Ok((n.clone(), vec![t.clone()])));
        assert_eq!(check_genesis_declarations(&b, &n, &[t.clone()], &a), Ok(()));
        let mut bad = a.clone();
        bad[1].amount = 81;
        assert!(check_genesis_declarations(&b, &n, &[t.clone()], &bad).is_err());
        bad = a.clone();
        bad[1].asset = [2; 32];
        assert!(check_genesis_declarations(&b, &n, &[t.clone()], &bad).is_err());
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(decode_registry(&bad).is_err());
        for cut in [0, 5, 66, 68, bytes.len() - 1] {
            assert!(decode_registry(&bytes[..cut]).is_err());
        }
        assert!(encode_registry(&n, &[t.clone(), t]).is_err());
    }
}

#[cfg(test)]
mod finalized_subsidy_tests {
    use super::*;
    fn initial(precision: u8) -> NativeSupply {
        NativeSupply {
            precision,
            genesis_issued: atoms(GENESIS_CEC, precision).unwrap(),
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        }
    }
    #[test]
    fn exact_finalized_subsidy_precision_cap_and_exhaustion() {
        for precision in 0..=MAX_PRECISION {
            let mut supply = initial(precision);
            let reward = atoms(REWARD_CEC, precision).unwrap();
            assert_eq!(supply.finalize_subsidy(), Ok(reward as u64));
            assert_eq!(supply.eligible_rewards, 1);
            assert_eq!(supply.future_issued, reward);
            supply.eligible_rewards = ELIGIBLE_BLOCKS - 1;
            supply.future_issued = reward * u128::from(ELIGIBLE_BLOCKS - 1);
            assert_eq!(supply.finalize_subsidy(), Ok(reward as u64));
            assert_eq!(supply.future_issued, atoms(FUTURE_CEC, precision).unwrap());
            let exhausted = supply.clone();
            assert_eq!(supply.finalize_subsidy(), Ok(0));
            assert_eq!(supply, exhausted);
            supply.burned = reward;
            let exhausted = supply.clone();
            assert_eq!(supply.finalize_subsidy(), Ok(0));
            assert_eq!(supply, exhausted);
        }
    }
    #[test]
    fn malformed_or_overflowing_history_refuses_without_mutation() {
        for corruption in 0..5 {
            let mut supply = initial(0);
            match corruption {
                0 => supply.eligible_rewards = u64::MAX,
                1 => supply.future_issued = u128::MAX,
                2 => supply.genesis_issued = u128::MAX,
                3 => supply.burned = supply.genesis_issued + 1,
                _ => supply.precision = MAX_PRECISION + 1,
            }
            let before = supply.clone();
            assert!(supply.finalize_subsidy().is_err());
            assert_eq!(supply, before);
        }
    }
}
