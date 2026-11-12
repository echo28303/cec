//! Compact DATA selectors. Synthetic accounts/keys grant no registration or funds.
use super::*;
use cec_nam::{dpos::Q, genesis_partition::Registration};
#[test]
fn b02_data_top32_all_candidates_exact_backing_and_ties() {
    let mut accounts = BTreeMap::new();
    let mut live = BTreeMap::new();
    for n in 1..=33u8 {
        let id = [n; 32];
        let r = Registration {
            pool: id,
            operator: [n.wrapping_add(50); 32],
            consensus: [n.wrapping_add(100); 32],
            financial_owner: FieldBytes::new([1; 32]).unwrap(),
            initial_commission: 0,
            commission: 0,
            maximum_commission: 0,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let total = Units::from_atoms(100).unwrap();
        accounts.insert(
            id,
            PoolAccount {
                cohort: [200; 32],
                consensus: r.consensus,
                minimum: 1,
                initial_assets: total,
                pool: Pool::new(total, total).unwrap(),
                operator: Units::from_atoms(2).unwrap().into(),
                delegation: Units::from_atoms(98).unwrap().into(),
                commission: rewards::Commission::default(),
                held: Units::ZERO,
                paid_native: 0,
                paid_by_height: BTreeMap::new(),
                funded_rewards: 0,
                funded_deposits: 0,
                unbonded: Units::ZERO,
                completion_carries: [0; 2],
            },
        );
        live.insert(id, LiveCandidate::from_origin(r, 0));
    }
    let select =
        |accounts: &BTreeMap<Id, PoolAccount>, live: &BTreeMap<Id, LiveCandidate>, incumbent| {
            registry::select_all(accounts, &incumbent, live).unwrap()
        };
    let selected = select(&accounts, &live, BTreeSet::new());
    assert_eq!(selected.len(), 32);
    assert!(!selected.iter().any(|p| p.pool == [33; 32]));
    assert_eq!(selected.iter().map(|p| p.power).sum::<u64>(), 3200); // direct power; no normalization
    let tied = select(&accounts, &live, BTreeSet::from([[33; 32]]));
    assert!(tied.iter().any(|p| p.pool == [33; 32]));
    assert!(!tied.iter().any(|p| p.pool == [32; 32]));
    // Less than one atom of extra backing still wins exact comparison; power floors only after ranking.
    accounts.get_mut(&[33; 32]).unwrap().pool.backing = Units::new(100 * Q + 1).unwrap();
    let greater = select(&accounts, &live, selected.iter().map(|p| p.pool).collect());
    assert!(greater.iter().any(|p| p.pool == [33; 32] && p.power == 100));
    assert!(!greater.iter().any(|p| p.pool == [32; 32]));
    live.get_mut(&[33; 32]).unwrap().paused = true;
    assert!(
        !select(&accounts, &live, BTreeSet::new())
            .iter()
            .any(|p| p.pool == [33; 32])
    );
    live.get_mut(&[33; 32]).unwrap().paused = false;
    live.get_mut(&[33; 32]).unwrap().minimum = 3;
    assert!(
        !select(&accounts, &live, BTreeSet::new())
            .iter()
            .any(|p| p.pool == [33; 32])
    );
    live.get_mut(&[33; 32]).unwrap().minimum = 1;
    live.get_mut(&[33; 32]).unwrap().origin.retired = true;
    assert!(
        !select(&accounts, &live, BTreeSet::new())
            .iter()
            .any(|p| p.pool == [33; 32])
    );
}
