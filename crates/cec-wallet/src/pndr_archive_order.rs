//! Reconstruct a selected archive in authenticated closure order. The caller
//! owns control authentication and native-head binding; provider enumeration
//! order and a successful object lookup confer neither authority.
use crate::{Result, WalletError};
use cec_core::pndr_publication::{Capacity, Closure};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

type Objects = [([u8; 140], Vec<u8>)];

pub(super) fn ordered_archive_objects(
    capacity: Capacity,
    closures: &[Closure; 2],
    providers: [&Objects; 2],
) -> Result<Vec<Vec<u8>>> {
    let mut maps = [BTreeMap::new(), BTreeMap::new()];
    for (domain, objects) in providers.into_iter().enumerate() {
        if objects.is_empty() || objects.len() > capacity.max_members() {
            return Err(WalletError::Limit);
        }
        for (association, bytes) in objects {
            let length = u32::from_be_bytes(
                association[32..36]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ) as usize;
            if length == 0
                || length > capacity.max_object()
                || bytes.len() != length
                || Sha256::digest(bytes).as_slice() != &association[36..68]
                || maps[domain].insert(*association, bytes).is_some()
            {
                return Err(WalletError::Artifact);
            }
        }
    }
    let mut groups = [Vec::new(), Vec::new()];
    for (domain, closure) in closures.iter().enumerate() {
        if closure.members.is_empty() || closure.members.len() > capacity.max_members() {
            return Err(WalletError::Limit);
        }
        let mut unique = BTreeSet::new();
        let mut root = None;
        for (index, association) in closure.members.iter().enumerate() {
            if !unique.insert(*association) || !maps[domain].contains_key(association) {
                return Err(WalletError::Artifact);
            }
            if *association == closure.root {
                root = Some(index);
            }
        }
        let root = root.ok_or(WalletError::Artifact)?;
        // Every dependency above was checked, including retained controls that
        // precede the selected capsule. Only the current root and its following
        // ordered chunks form the archive passed to the existing import audit.
        for association in &closure.members[root..] {
            groups[domain]
                .push((*maps[domain].get(association).ok_or(WalletError::Artifact)?).clone());
        }
    }
    let capsule_tag: &[u8] = if capacity == Capacity::S28LocalV1 {
        b"PNDRS12R\x28"
    } else {
        b"PNDRS12R\x03"
    };
    if groups[0] != groups[1] || groups[0].len() < 2 || !groups[0][0].starts_with(capsule_tag) {
        return Err(WalletError::Artifact);
    }
    Ok(std::mem::take(&mut groups[0]))
}

#[cfg(test)]
mod tests {
    use super::*;
    const CAPACITY: Capacity = Capacity::S28LocalV1;
    fn fixture() -> ([Closure; 2], [Vec<([u8; 140], Vec<u8>)>; 2], Vec<Vec<u8>>) {
        let ordered = vec![
            b"PNDRS12R\x28public-fixture".to_vec(),
            b"first-chunk".to_vec(),
            b"second-chunk".to_vec(),
            b"last-chunk".to_vec(),
        ];
        let mut all = vec![b"retained-prior-control".to_vec()];
        all.extend(ordered.clone());
        let providers: [Vec<([u8; 140], Vec<u8>)>; 2] = std::array::from_fn(|domain| {
            all.iter()
                .enumerate()
                .map(|(ordinal, bytes)| {
                    let mut association = [0; 140];
                    association[..32].fill(ordinal as u8 + 1);
                    association[32..36].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                    association[36..68].copy_from_slice(&Sha256::digest(bytes));
                    association[68..100].fill(domain as u8 + 11);
                    association[100..108].copy_from_slice(&1u64.to_be_bytes());
                    association[108..].fill(ordinal as u8 + 31);
                    (association, bytes.clone())
                })
                .collect()
        });
        let closures = std::array::from_fn(|domain| Closure {
            root: providers[domain][1].0,
            members: providers[domain]
                .iter()
                .map(|(association, _)| *association)
                .collect(),
            sets: vec![[domain as u8 + 1; 64]],
        });
        (closures, providers, ordered)
    }
    #[test]
    fn selected_archive_order_survives_permuted_and_hash_sorted_lookup() {
        let (closures, mut providers, ordered) = fixture();
        providers[0].sort_by_key(|(_, bytes)| <[u8; 32]>::from(Sha256::digest(bytes)));
        providers[1].reverse();
        for _ in 0..providers[0].len() {
            assert_eq!(
                ordered_archive_objects(CAPACITY, &closures, [&providers[0], &providers[1]])
                    .unwrap(),
                ordered
            );
            providers[0].rotate_left(1);
            providers[1].rotate_right(1);
        }
    }
    #[test]
    fn archive_lookup_refuses_changed_missing_duplicate_and_detached_association() {
        let (closures, providers, _) = fixture();
        let check = |closures: &[Closure; 2], objects: &[Vec<([u8; 140], Vec<u8>)>; 2]| {
            ordered_archive_objects(CAPACITY, closures, [&objects[0], &objects[1]])
        };
        let mut changed = providers.clone();
        changed[0][2].1[0] ^= 1;
        assert!(check(&closures, &changed).is_err());
        let mut missing = providers.clone();
        missing[1].remove(2);
        assert!(check(&closures, &missing).is_err());
        let mut duplicate = providers.clone();
        duplicate[1].push(providers[1][2].clone());
        assert!(check(&closures, &duplicate).is_err());
        let mut prior_missing = providers.clone();
        prior_missing[0].remove(0);
        assert!(check(&closures, &prior_missing).is_err());
        let mut detached = closures.clone();
        detached[0].members[2][108] ^= 1;
        assert!(check(&detached, &providers).is_err());
        let mut duplicate_root = closures.clone();
        let root = duplicate_root[0].root;
        duplicate_root[0].members.push(root);
        assert!(check(&duplicate_root, &providers).is_err());
        let mut reordered = closures.clone();
        reordered[1].members.swap(2, 3);
        assert!(check(&reordered, &providers).is_err());
    }
}
