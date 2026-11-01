//! Synthetic protocol facts in real synchronous Store/Guard batches. This
//! exercises the maintained persistence and reconciliation primitives, not
//! DurableWriter monetary admission or a live cross-authority handover.
use super::*;
use cec_core::wire::Context;
use std::{fs, os::unix::fs::DirBuilderExt, path::Path, time::SystemTime};

fn persist(store: &mut Store, guard: &mut Guard, records: Vec<Record>) {
    let checked = codec::CheckedRecords::new(records).unwrap();
    let prepared = guard.prepare(&checked).unwrap();
    store
        .write_records(prepared.records.records(), prepared.seq, prepared.hash)
        .unwrap();
    guard.commit().unwrap();
}

fn weighted(keys: &[SigningKey], powers: &[u64], height: u64) -> Roster {
    Roster::from_weighted_keys(
        &keys
            .iter()
            .zip(powers)
            .map(|(key, power)| (key.verifying_key().to_bytes(), *power))
            .collect::<Vec<_>>(),
        height,
        [height as u8; 32],
    )
    .unwrap()
}

fn original_guard(path: &Path, public: Id, nonce: Id) -> Result<Guard, StoreError> {
    Guard::open_checked(path, |guard| {
        if guard.public_key != public || guard.nonce != nonce || guard.committed_seq == 0 {
            return Err(StoreError::HistoryUnavailable);
        }
        Ok(())
    })
    .map(|(guard, ())| guard)
}

// Same intent/signature value framing used by the writer. The facts below are
// deliberately synthetic: no native monetary validation is bypassed or claimed.
fn intent(roster: &Roster, context: &Context, phase: Phase, tx: Id) -> Vec<u8> {
    let mut bytes = vec![1, 0];
    bytes.extend(0u32.to_le_bytes());
    bytes.extend(roster.statement(context, phase, tx));
    bytes
}
fn signed(roster: &Roster, context: &Context, vote: &Vote) -> Vec<u8> {
    let mut bytes = vec![1, 1];
    bytes.extend(roster.statement(context, vote.phase, vote.tx));
    bytes.extend(vote.encode());
    bytes
}

#[test]
fn p3_weighted_intents_survive_guard_store_transition_reopen_and_refuse_lost_history() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/p3-weighted-history");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&parent)
        .unwrap();
    let root = parent.join(format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    crate::guard::write_new_private(&root.join("RUN-SENTINEL.json"), br#"{"purpose":"synthetic weighted intent facts through real Store and Guard","native_money":false,"network_services":false}"#).unwrap();
    let keys = (11..15)
        .map(|seed| SigningKey::from_bytes(&[seed; 32]))
        .collect::<Vec<_>>();
    let old = weighted(&keys, &[70, 10, 10, 10], 1);
    let next = weighted(&keys, &[10, 70, 10, 10], 242);
    let context = Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    };
    let payment = PaymentFacts {
        tx: [49; 32],
        nullifiers: vec![[50; 32]],
        authority: None,
        output_count: 1,
    };
    let mut local = LocalState::new(context, 0, &old).unwrap();
    let public = keys[0].verifying_key().to_bytes();
    let nonce = [51; 32];
    let guard_path = root.join("continuity.bin");
    let mut guard = Guard::create(&guard_path, public, nonce).unwrap();
    let mut store = Store::create(&root.join("database")).unwrap();

    assert_eq!(local.reserve(&payment).unwrap(), Outcome::NewIntent);
    persist(
        &mut store,
        &mut guard,
        vec![
            Record::new("reserve_history", payment.nullifiers[0], payment.tx),
            Record::new(
                "reserve_votes",
                payment.tx,
                intent(&old, &context, Phase::Reserve, payment.tx),
            ),
        ],
    );
    // The actual signature is produced only after synchronous intent durability.
    let reserve_vote = Vote {
        phase: Phase::Reserve,
        tx: payment.tx,
        signer: 0,
        signature: keys[0]
            .sign(&old.statement(&context, Phase::Reserve, payment.tx))
            .to_bytes(),
    };
    let reserve = Certificate::collect(
        &context,
        &old,
        Phase::Reserve,
        payment.tx,
        &[reserve_vote.clone()],
    )
    .unwrap();
    let reserve_raw = reserve.encode().unwrap();
    local
        .publish(&payment, &reserve.verify(&context, &old).unwrap())
        .unwrap();
    persist(
        &mut store,
        &mut guard,
        vec![
            Record::new(
                "reserve_votes",
                payment.tx,
                signed(&old, &context, &reserve_vote),
            ),
            Record::new("rc", payment.tx, reserve_raw.clone()),
            Record::new("certified_owner", payment.nullifiers[0], payment.tx),
            Record::new(
                "publish_votes",
                payment.tx,
                intent(&old, &context, Phase::Publish, payment.tx),
            ),
        ],
    );
    let publish_vote = Vote {
        phase: Phase::Publish,
        tx: payment.tx,
        signer: 0,
        signature: keys[0]
            .sign(&old.statement(&context, Phase::Publish, payment.tx))
            .to_bytes(),
    };
    persist(
        &mut store,
        &mut guard,
        vec![Record::new(
            "publish_votes",
            payment.tx,
            signed(&old, &context, &publish_vote),
        )],
    );
    local.transition_authority(&next).unwrap();
    persist(
        &mut store,
        &mut guard,
        vec![Record::new(
            "meta",
            b"p3-test-effective-authority",
            next.authority_tag().unwrap().encode(),
        )],
    );
    let original_hash = guard.committed_hash;
    let original_records = guard
        .batches
        .iter()
        .map(|batch| batch.records.clone())
        .collect::<Vec<_>>();
    drop(store);
    drop(guard);

    let mut store = Store::open_existing(&root.join("database")).unwrap();
    let mut guard = original_guard(&guard_path, public, nonce).unwrap();
    recover(&mut store, &mut guard).unwrap(); // Actual writer reconciliation path.
    assert_eq!(guard.committed_hash, original_hash);
    assert_eq!(
        guard
            .batches
            .iter()
            .map(|batch| batch.records.clone())
            .collect::<Vec<_>>(),
        original_records
    );
    assert_eq!(
        store.get("reserve_votes", &payment.tx).unwrap().unwrap(),
        signed(&old, &context, &reserve_vote)
    );
    assert_eq!(
        store.get("publish_votes", &payment.tx).unwrap().unwrap(),
        signed(&old, &context, &publish_vote)
    );
    assert_eq!(
        store
            .get("meta", b"p3-test-effective-authority")
            .unwrap()
            .unwrap(),
        next.authority_tag().unwrap().encode()
    );

    // Rebuild synthetic protocol state only after the real journal/database
    // reconciliation succeeds. Both intents precede the recorded transition.
    let mut replay = LocalState::new(context, 0, &old).unwrap();
    replay.reserve(&payment).unwrap();
    let raw = store.get("rc", &payment.tx).unwrap().unwrap();
    let verified = Certificate::decode(&raw, &old)
        .unwrap()
        .verify(&context, &old)
        .unwrap();
    replay.publish(&payment, &verified).unwrap();
    replay.transition_authority(&next).unwrap();
    for phase in [Phase::Reserve, Phase::Publish] {
        assert_eq!(
            replay.signing_authority(phase, payment.tx).unwrap(),
            old.authority_tag()
        );
        assert!(replay.signing_permitted(phase, payment.tx));
    }
    assert_eq!(replay.reserve_history(), local.reserve_history());
    assert_eq!(replay.active_reservations(), local.active_reservations());
    assert_eq!(replay.reserve_count(), local.reserve_count());
    assert_eq!(replay.obligated_leaves(), local.obligated_leaves());
    assert!(
        replay
            .reserve(&PaymentFacts {
                tx: [52; 32],
                ..payment.clone()
            })
            .is_err()
    );
    assert!(Certificate::decode(&raw, &next).is_err());
    for family in ["reserve_votes", "publish_votes"] {
        let saved = store.get(family, &payment.tx).unwrap().unwrap();
        let historical_vote = Vote::decode(&saved[saved.len() - Vote::SIZE..]).unwrap();
        old.verify_vote(&context, &historical_vote).unwrap();
        assert!(next.verify_vote(&context, &historical_vote).is_err());
    }
    drop(store);
    drop(guard);

    // Corrupt disposable copies only. Neither a lost original journal nor a
    // database retaining public evidence but lacking private intents is consent.
    assert!(original_guard(&root.join("missing-continuity.bin"), public, nonce).is_err());
    let authentic = fs::read(&guard_path).unwrap();
    let mut altered = authentic.clone();
    *altered.last_mut().unwrap() ^= 1;
    let bad_path = root.join("altered-continuity.bin");
    crate::guard::write_new_private(&bad_path, &altered).unwrap();
    assert!(original_guard(&bad_path, public, nonce).is_err());
    assert_eq!(fs::read(&bad_path).unwrap(), altered);
    for missing in [false, true] {
        let mut bad_store = Store::create(&root.join(format!("bad-database-{missing}"))).unwrap();
        let mut authentic_guard = original_guard(&guard_path, public, nonce).unwrap();
        for batch in &authentic_guard.batches {
            bad_store
                .write_records(batch.records.records(), batch.seq, batch.hash)
                .unwrap();
        }
        if missing {
            bad_store
                .db
                .delete_cf(bad_store.db.cf_handle("reserve_votes").unwrap(), payment.tx)
                .unwrap();
        } else {
            bad_store
                .write(&[("publish_votes", &payment.tx, b"altered-private-intent")])
                .unwrap();
        }
        assert!(matches!(
            recover(&mut bad_store, &mut authentic_guard),
            Err(StoreError::HistoryUnavailable)
        ));
    }
    assert_eq!(fs::read(&guard_path).unwrap(), authentic);
}
