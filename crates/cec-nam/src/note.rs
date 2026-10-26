//! Current NAM note arithmetic and private opening codec. No proof or ledger authority.
use crate::{Id, Reject, Result};
use ff::{Field, PrimeField};
use halo2_poseidon::{self as primitives, ConstantLength, P128Pow5T3};
use pasta_curves::Fp;
use zeroize::{Zeroize, Zeroizing};

pub type AssetId = Id;
pub const NATIVE: AssetId = [0; 32];
pub const INPUTS: usize = 3;
pub const OUTPUTS: usize = 7;
pub const DEPTH: usize = 32;
pub const OPENING_LEN: usize = 104;
pub const OWNER_TAG: u64 = 0x4e414d01;
pub const NOTE_TAG: u64 = 0x4e414d02;
pub const NF_TAG: u64 = 0x4e414d03;
pub const TREE_TAG: u64 = 0x4e414d04;

/// Checked little-endian canonical Pasta Fp representation. Never modular reduction.
/// No Debug implementation: the same representation also carries private owner/rho.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FieldBytes(Id);
impl FieldBytes {
    pub fn new(bytes: Id) -> Result<Self> {
        Option::<Fp>::from(Fp::from_repr(bytes)).ok_or(Reject::Encoding)?;
        Ok(Self(bytes))
    }
    pub fn from_field(value: Fp) -> Self {
        Self(value.to_repr())
    }
    pub fn bytes(self) -> Id {
        self.0
    }
    pub fn field(self) -> Fp {
        // The only constructors check or originate in Fp; the bytes are private.
        Option::<Fp>::from(Fp::from_repr(self.0)).expect("checked canonical Fp")
    }
    pub fn is_zero(self) -> bool {
        self.0 == [0; 32]
    }
}
impl Zeroize for FieldBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Native helper promoted unchanged from S01; the circuit's gadget is separate.
pub fn hash<const L: usize>(message: [Fp; L]) -> Fp {
    primitives::Hash::<Fp, P128Pow5T3, ConstantLength<L>, 3, 2>::init().hash(message)
}
/// Exact relation helper; unlike owner(), this also supports inactive circuit witnesses.
pub fn owner_hash(secret: Fp) -> Fp {
    hash([Fp::from(OWNER_TAG), secret])
}
pub fn owner(secret: Fp) -> Result<Fp> {
    if secret == Fp::ZERO {
        return Err(Reject::Authorization);
    }
    Ok(owner_hash(secret))
}
/// Full 256-bit identity as two independently range-constrained 128-bit limbs.
pub fn asset_limbs(asset: AssetId) -> [Fp; 2] {
    std::array::from_fn(|i| {
        let mut repr = [0; 32];
        repr[..16].copy_from_slice(&asset[i * 16..(i + 1) * 16]);
        Option::<Fp>::from(Fp::from_repr(repr)).expect("128-bit limb is below Fp modulus")
    })
}
pub fn note_hash(asset: [Fp; 2], amount: Fp, owner: Fp, rho: Fp) -> Fp {
    hash([Fp::from(NOTE_TAG), asset[0], asset[1], amount, owner, rho])
}
pub fn nullifier_hash(secret: Fp, commitment: Fp) -> Fp {
    hash([Fp::from(NF_TAG), secret, commitment])
}
pub fn tree_hash(level: usize, left: Fp, right: Fp) -> Fp {
    hash([Fp::from(TREE_TAG), Fp::from(level as u64), left, right])
}

/// A real positive note; inactive proof slots have no private Opening representation.
/// Drop clears owned bytes; upstream field temporaries/compiler copies are not covered.
#[derive(Clone, PartialEq, Eq)]
pub struct Opening {
    pub asset: AssetId,
    pub amount: u64,
    pub owner: FieldBytes,
    pub rho: FieldBytes,
}
impl Opening {
    /// Fresh current commitment data only; this never grants issuance/inclusion.
    pub fn new(asset: AssetId, amount: u64, owner: FieldBytes) -> Result<Self> {
        use rand::{rand_core::UnwrapErr, rngs::SysRng};
        let opening = Self {
            asset,
            amount,
            owner,
            rho: FieldBytes::from_field(Fp::random(&mut UnwrapErr(SysRng))),
        };
        opening.validate()?;
        Ok(opening)
    }
    /// Consume the association selected by authenticated S03 allocation records.
    /// This constructor itself does not authenticate an Allocation or install it.
    pub fn from_allocation(allocation: &crate::supply::Allocation) -> Result<Self> {
        Self::new(allocation.asset, allocation.amount, allocation.owner)
    }

    pub fn validate(&self) -> Result<()> {
        if self.amount == 0 {
            return Err(Reject::Bounds);
        }
        if self.commitment_unchecked().is_zero() {
            return Err(Reject::Encoding);
        }
        Ok(())
    }
    fn commitment_unchecked(&self) -> FieldBytes {
        FieldBytes::from_field(note_hash(
            asset_limbs(self.asset),
            Fp::from(self.amount),
            self.owner.field(),
            self.rho.field(),
        ))
    }
    pub fn commitment(&self) -> Result<FieldBytes> {
        self.validate()?;
        Ok(self.commitment_unchecked())
    }
    /// Owner knowledge and canonical note association only; not a spend authorization.
    pub fn nullifier(&self, secret: Fp) -> Result<FieldBytes> {
        if owner(secret)? != self.owner.field() {
            return Err(Reject::Authorization);
        }
        let nf = FieldBytes::from_field(nullifier_hash(secret, self.commitment()?.field()));
        if nf.is_zero() {
            return Err(Reject::Encoding);
        }
        Ok(nf)
    }
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut out = Zeroizing::new(Vec::with_capacity(OPENING_LEN));
        out.extend(self.asset);
        out.extend(self.amount.to_le_bytes());
        out.extend(self.owner.bytes());
        out.extend(self.rho.bytes());
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != OPENING_LEN {
            return Err(Reject::Encoding);
        }
        let opening = Self {
            asset: bytes[..32].try_into().map_err(|_| Reject::Encoding)?,
            amount: u64::from_le_bytes(bytes[32..40].try_into().map_err(|_| Reject::Encoding)?),
            owner: FieldBytes::new(bytes[40..72].try_into().map_err(|_| Reject::Encoding)?)?,
            rho: FieldBytes::new(bytes[72..104].try_into().map_err(|_| Reject::Encoding)?)?,
        };
        opening.validate()?;
        Ok(opening)
    }
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.asset.zeroize();
        self.amount.zeroize();
        self.owner.zeroize();
        self.rho.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn opening() -> Opening {
        Opening {
            asset: [0xff; 32],
            amount: u64::MAX,
            owner: FieldBytes::from_field(owner(Fp::from(7)).unwrap()),
            rho: FieldBytes::from_field(Fp::from(9)),
        }
    }
    #[test]
    fn canonical_fields_and_full_asset_identity() {
        assert!(FieldBytes::new([0xff; 32]).is_err());
        assert!(FieldBytes::new([0; 32]).unwrap().is_zero());
        // The actual modulus is rejected; modulus-1 is canonical.
        let mut modulus = (-Fp::ONE).to_repr();
        for byte in &mut modulus {
            let (next, carry) = byte.overflowing_add(1);
            *byte = next;
            if !carry {
                break;
            }
        }
        assert!(FieldBytes::new(modulus).is_err());
        assert!(FieldBytes::new((-Fp::ONE).to_repr()).is_ok());
        let full = asset_limbs([0xff; 32]);
        assert_eq!(full[0], full[1]);
        let mut other = [0xff; 32];
        other[31] ^= 0x80;
        assert_ne!(asset_limbs(other), full);
        let a = opening();
        let mut b = a.clone();
        b.asset = other;
        assert!(a.commitment().unwrap() != b.commitment().unwrap());
    }
    #[test]
    fn positive_opening_round_trip_and_refusals() {
        let a = opening();
        let bytes = a.encode().unwrap();
        assert!(Opening::decode(&bytes).unwrap() == a);
        assert_eq!(bytes.len(), OPENING_LEN);
        for cut in 0..OPENING_LEN {
            assert!(Opening::decode(&bytes[..cut]).is_err());
        }
        let mut bad = bytes.to_vec();
        bad.push(0);
        assert!(Opening::decode(&bad).is_err());
        bad = bytes.to_vec();
        bad[32..40].fill(0);
        assert!(Opening::decode(&bad).is_err());
        bad = bytes.to_vec();
        bad[40..72].fill(0xff);
        assert!(Opening::decode(&bad).is_err());
        assert!(owner(Fp::ZERO).is_err());
        assert!(a.nullifier(Fp::from(8)).is_err());
        let first = a.nullifier(Fp::from(7)).unwrap();
        assert!(first == a.nullifier(Fp::from(7)).unwrap());
        let mut changed = a.clone();
        changed.rho = FieldBytes::from_field(Fp::from(10));
        assert!(first != changed.nullifier(Fp::from(7)).unwrap());
    }
}
