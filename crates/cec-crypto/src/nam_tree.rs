//! The single current commitment-tree hash relation. Orchard tree types are
//! retained solely as canonical Pasta Fp byte carriers for existing consumers.
use cec_nam::{
    note::{self, FieldBytes},
    proof::Membership,
};
use orchard::tree::{MerkleHashOrchard, MerklePath};
use std::sync::OnceLock;

pub(crate) fn node(bytes: &[u8; 32]) -> Option<MerkleHashOrchard> {
    FieldBytes::new(*bytes).ok()?;
    Option::from(MerkleHashOrchard::from_bytes(bytes))
}

pub(crate) fn leaf(bytes: &[u8; 32]) -> Option<MerkleHashOrchard> {
    // Zero is reserved for inactive slots and the empty leaf, never appended.
    if *bytes == [0; 32] {
        return None;
    }
    node(bytes)
}

pub(crate) fn combine(
    level: u8,
    left: &MerkleHashOrchard,
    right: &MerkleHashOrchard,
) -> MerkleHashOrchard {
    let left = FieldBytes::new(left.to_bytes())
        .expect("canonical tree field")
        .field();
    let right = FieldBytes::new(right.to_bytes())
        .expect("canonical tree field")
        .field();
    let bytes = FieldBytes::from_field(note::tree_hash(usize::from(level), left, right)).bytes();
    node(&bytes).expect("NAM hash is canonical Fp")
}

pub(crate) fn empty_root(height: u8) -> MerkleHashOrchard {
    static EMPTY: OnceLock<[MerkleHashOrchard; 33]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut roots = [node(&[0; 32]).expect("zero is canonical Fp"); 33];
        for level in 0..32 {
            roots[level + 1] = combine(level as u8, &roots[level], &roots[level]);
        }
        roots
    })[usize::from(height)]
}

pub(crate) fn membership(path: &MerklePath) -> Membership {
    Membership {
        position: path.position(),
        siblings: std::array::from_fn(|level| {
            FieldBytes::new(path.auth_path()[level].to_bytes()).expect("canonical tree field")
        }),
    }
}
