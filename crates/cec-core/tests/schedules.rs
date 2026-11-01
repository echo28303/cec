//! Symbolic-payment, real-signature simulator. Compiled only as a test target.
//! Does not establish native monetary validity, storage durability, or liveness.
use cec_core::{
    certificate::{Certificate, Roster, Vote},
    protocol::{LocalState, Outcome, PaymentFacts},
    wire::{Context, Phase},
};
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

fn disjoint(set: &BTreeSet<usize>, payments: &[PaymentFacts]) -> bool {
    let mut seen = BTreeSet::new();
    set.iter()
        .all(|i| payments[*i].nullifiers.iter().all(|n| seen.insert(*n)))
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::Direct(
            concat!(env!("CARGO_MANIFEST_DIR"), "/proptest-regressions/schedules.txt")
        ))),
        ..ProptestConfig::with_cases(64)
    })]
    #[test]
    fn n4_one_byzantine_reordered_delivery_withheld_certs_and_restart(
        schedule in proptest::collection::vec((0u8..4,0usize..4,0usize..4),1..100)
    ) {
        let context=Context{network:[1;32],config:[2;32],profile:[3;32]};
        let keys=(1..=4).map(|n|SigningKey::from_bytes(&[n;32])).collect::<Vec<_>>();
        let roster=Roster::from_keys(&keys.iter().map(|k|k.verifying_key().to_bytes()).collect::<Vec<_>>()).unwrap();
        let payments=[(0,1),(1,2),(3,4),(4,5)].into_iter().enumerate().map(|(i,(a,b))|PaymentFacts{tx:[i as u8+10;32],nullifiers:vec![[a;32],[b;32]], output_count: 2, authority: None,
}).collect::<Vec<_>>();
        let mut states=(0..4).map(|_|LocalState::new(context,0,&roster).unwrap()).collect::<Vec<_>>();
        let mut reserve:Vec<BTreeMap<usize,Vote>>=vec![BTreeMap::new();4];
        let mut publish:Vec<BTreeMap<usize,Vote>>=vec![BTreeMap::new();4];
        let mut certified=BTreeSet::new();
        let mut final_tx=BTreeSet::new();
        for (operation,validator,transaction) in schedule {
            let p=&payments[transaction];
            let old=states[validator].reserve_history().clone();
            let sign=|phase|Vote{phase,tx:p.tx,signer:validator as u32,signature:keys[validator].sign(&context.statement(phase,p.tx)).to_bytes()};
            match operation {
                0 => {
                    // Only designated faulty identity may bypass the honest transition.
                    if validator==3 || matches!(states[validator].reserve(&p),Ok(Outcome::NewIntent | Outcome::ExistingIntent)) {
                        reserve[transaction].insert(validator,sign(Phase::Reserve));
                    }
                }
                1 if reserve[transaction].len()>=roster.quorum() => {
                    let rc=Certificate::collect(&context,&roster,Phase::Reserve,p.tx,&reserve[transaction].values().cloned().collect::<Vec<_>>()).unwrap().verify(&context,&roster).unwrap();
                    if validator==3 || matches!(states[validator].publish(&p,&rc),Ok(Outcome::NewIntent | Outcome::ExistingIntent)) {
                        publish[transaction].insert(validator,sign(Phase::Publish));
                    }
                }
                2 => {
                    // Crash-only symbolic model retains all acknowledged state.
                    let saved=states[validator].clone(); states[validator]=saved;
                }
                _ => {} // message withheld/dropped; no implied unlock or certificate delivery
            }
            if validator!=3 {
                for (nf,tx) in &old { prop_assert_eq!(states[validator].reserve_history().get(nf),Some(tx)); }
            }
            for i in 0..4 {
                if reserve[i].len()>=roster.quorum() { certified.insert(i); }
                if reserve[i].len()>=roster.quorum() && publish[i].len()>=roster.quorum() {
                    let pc=Certificate::collect(&context,&roster,Phase::Publish,payments[i].tx,&publish[i].values().cloned().collect::<Vec<_>>()).unwrap();
                    prop_assert!(pc.verify(&context,&roster).is_ok()); final_tx.insert(i);
                }
            }
            prop_assert!(disjoint(&certified,&payments));
            prop_assert!(disjoint(&final_tx,&payments));
        }
        // Identical complete finalized effects reconcile despite divergent partial votes.
        let effects=final_tx.iter().map(|i|payments[*i].clone()).collect::<Vec<_>>();
        for state in states.iter_mut().take(3) { state.checkpoint(&effects).unwrap(); }
        prop_assert_eq!(states[0].checkpoint_spends(),states[1].checkpoint_spends());
        prop_assert_eq!(states[1].checkpoint_spends(),states[2].checkpoint_spends());
    }
}
