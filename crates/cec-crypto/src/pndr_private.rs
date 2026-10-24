//! Canonical current Ironwood note opening and owner reconstruction.
//! This validates private material only; accepted history, witness placement and
//! spendability remain separately authenticated by the current wallet runtime.
use super::*;
use orchard::note::{NoteVersion, RandomSeed, Rho};
use zeroize::Zeroize;

/// Private raw opening; supported owned buffers are cleared on drop. Native
/// values and compiler/upstream copies have separate, explicitly limited lifetimes.
#[derive(Clone)]
pub struct Opening {
    pub version: u8,
    pub cmx: [u8; 32],
    pub address: [u8; 43],
    pub value: u64,
    pub rho: [u8; 32],
    pub rseed: [u8; 32],
    pub memo: [u8; 512],
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.version.zeroize();
        self.cmx.zeroize();
        self.address.zeroize();
        self.value.zeroize();
        self.rho.zeroize();
        self.rseed.zeroize();
        self.memo.zeroize();
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportReject {
    Encoding,
    NoteVersion,
    Owner,
    Rho,
    Commitment,
}

/// Bounded native decoding only, without proof/signature/HPKE work or allocation.
pub fn canonical_opening(o: &Opening) -> std::result::Result<(), ImportReject> {
    if o.version != 3 {
        return Err(ImportReject::NoteVersion);
    }
    Option::<Address>::from(Address::from_raw_address_bytes(&o.address))
        .ok_or(ImportReject::Encoding)?;
    Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&o.cmx))
        .ok_or(ImportReject::Encoding)?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&o.rho)).ok_or(ImportReject::Encoding)?;
    Option::<RandomSeed>::from(RandomSeed::from_bytes(o.rseed, &rho))
        .ok_or(ImportReject::Encoding)?;
    Ok(())
}

pub struct OwnerExpectation {
    pub address: Address,
    pub scope: Scope,
}
/// Private validation only: no accepted history, position, witness, credit or key.
pub struct Reconstructed {
    cmx: [u8; 32],
    future_nullifier: [u8; 32],
    memo: Zeroizing<[u8; 512]>,
}
impl Reconstructed {
    pub fn commitment(&self) -> [u8; 32] {
        self.cmx
    }
    pub fn future_nullifier(&self) -> [u8; 32] {
        self.future_nullifier
    }
    pub fn memo(&self) -> &[u8; 512] {
        &self.memo
    }
}
impl Drop for Reconstructed {
    fn drop(&mut self) {
        self.cmx.zeroize();
        self.future_nullifier.zeroize();
    }
}
pub fn reconstruct(
    o: &Opening,
    action_nf: [u8; 32],
    action_cmx: [u8; 32],
    expected: &OwnerExpectation,
    owner: &FullViewingKey,
) -> std::result::Result<Reconstructed, ImportReject> {
    (|| {
        canonical_opening(o)?;
        let address = Option::<Address>::from(Address::from_raw_address_bytes(&o.address))
            .ok_or(ImportReject::Encoding)?;
        if address != expected.address || owner.scope_for_address(&address) != Some(expected.scope)
        {
            return Err(ImportReject::Owner);
        }
        if o.rho != action_nf {
            return Err(ImportReject::Rho);
        }
        let rho = Option::<Rho>::from(Rho::from_bytes(&o.rho)).ok_or(ImportReject::Encoding)?;
        let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(o.rseed, &rho))
            .ok_or(ImportReject::Encoding)?;
        // Reconstruct from decoded bytes only, never a captured Note/control object.
        let note = Option::<Note>::from(Note::from_parts(
            address,
            NoteValue::from_raw(o.value),
            rho,
            rseed,
            NoteVersion::V3,
        ))
        .ok_or(ImportReject::Encoding)?;
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        if cmx != o.cmx || cmx != action_cmx {
            return Err(ImportReject::Commitment);
        }
        Ok(Reconstructed {
            cmx,
            future_nullifier: note.nullifier(owner).to_bytes(),
            memo: Zeroizing::new(o.memo),
        })
    })()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_opening_identity_and_malformed_controls() {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes([7; 32])).unwrap();
        let owner = FullViewingKey::from(&sk);
        let address = owner.address_at(0_u32, Scope::External);
        let note = (0..=255)
            .find_map(|n| {
                let rho = Option::<Rho>::from(Rho::from_bytes(&[0; 32]))?;
                let seed = Option::<RandomSeed>::from(RandomSeed::from_bytes([n; 32], &rho))?;
                Option::<Note>::from(Note::from_parts(
                    address,
                    NoteValue::from_raw(1000),
                    rho,
                    seed,
                    NoteVersion::V3,
                ))
            })
            .expect("CURRENT_NOTE_FIXTURE");
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        let opening = Opening {
            version: 3,
            cmx,
            address: address.to_raw_address_bytes(),
            value: 1000,
            rho: note.rho().to_bytes(),
            rseed: *note.rseed().as_bytes(),
            memo: [0x53; 512],
        };
        let expected = OwnerExpectation {
            address,
            scope: Scope::External,
        };
        let checked = reconstruct(&opening, opening.rho, cmx, &expected, &owner).unwrap();
        assert_eq!(checked.commitment(), cmx);
        assert_eq!(
            checked.future_nullifier(),
            note.nullifier(&owner).to_bytes()
        );
        assert_eq!(checked.memo(), &opening.memo);
        let mut malformed = opening.clone();
        malformed.version = 2;
        assert_eq!(
            canonical_opening(&malformed),
            Err(ImportReject::NoteVersion)
        );
        malformed = opening.clone();
        malformed.cmx = [0xff; 32];
        assert_eq!(canonical_opening(&malformed), Err(ImportReject::Encoding));
        assert_eq!(
            reconstruct(&opening, [1; 32], cmx, &expected, &owner).err(),
            Some(ImportReject::Rho)
        );
        malformed = opening.clone();
        malformed.value += 1;
        assert_eq!(
            reconstruct(&malformed, opening.rho, cmx, &expected, &owner).err(),
            Some(ImportReject::Commitment)
        );
        let wrong_scope = OwnerExpectation {
            address,
            scope: Scope::Internal,
        };
        assert_eq!(
            reconstruct(&opening, opening.rho, cmx, &wrong_scope, &owner).err(),
            Some(ImportReject::Owner)
        );
    }
}
