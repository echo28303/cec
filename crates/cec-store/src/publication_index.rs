//! Derived locations in authenticated committed history; never signing authority.
use crate::{StoreError, codec, events::Event, guard::PreparedBatch};
use cec_core::Id;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Location {
    batch: usize,
    record: usize,
    sequence: u64,
}

/// One locator per retained Publish record, one key per distinct digest. Growth
/// follows actual retained history, not a newly supplied current journal quota.
/// Collisions retain all locations; no payloads or separate encoded history.
#[derive(Default)]
pub(super) struct PublicationIndex {
    buckets: BTreeMap<Id, Vec<Location>>,
    #[cfg(test)]
    comparisons: std::cell::Cell<usize>,
}

impl PublicationIndex {
    pub(super) fn insert(
        &mut self,
        batch_index: usize,
        batch: &PreparedBatch,
        authenticated_event: &Event,
    ) -> Result<(), StoreError> {
        if !matches!(authenticated_event, Event::Publish { .. }) {
            return Ok(());
        }
        let key = codec::event_key(batch.seq);
        let mut events = batch
            .records
            .records()
            .iter()
            .enumerate()
            .filter(|(_, record)| record.family == 0 && record.key == key);
        let (record, event) = events.next().ok_or(StoreError::Integrity)?;
        if events.next().is_some() {
            return Err(StoreError::Integrity);
        }
        self.buckets
            .entry(Self::digest(&event.value))
            .or_default()
            .push(Location {
                batch: batch_index,
                record,
                sequence: batch.seq,
            });
        Ok(())
    }

    fn digest(encoded: &[u8]) -> Id {
        codec::digest(b"CEC-COMPLETED-PUBLISH-INDEX-1", &[encoded])
    }

    pub(super) fn lookup(
        &self,
        batches: &[PreparedBatch],
        encoded: &[u8],
    ) -> Result<Option<u64>, StoreError> {
        self.lookup_bucket(batches, &Self::digest(encoded), encoded)
    }

    fn lookup_bucket(
        &self,
        batches: &[PreparedBatch],
        digest: &Id,
        encoded: &[u8],
    ) -> Result<Option<u64>, StoreError> {
        let Some(locations) = self.buckets.get(digest) else {
            return Ok(None);
        };
        for location in locations.iter().rev() {
            #[cfg(test)]
            self.comparisons.set(self.comparisons.get() + 1);
            let batch = batches.get(location.batch).ok_or(StoreError::Integrity)?;
            let record = batch
                .records
                .records()
                .get(location.record)
                .ok_or(StoreError::Integrity)?;
            if batch.seq != location.sequence
                || record.family != 0
                || record.key != codec::event_key(location.sequence)
            {
                return Err(StoreError::Integrity);
            }
            if record.value == encoded {
                return Ok(Some(location.sequence));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    pub(super) fn snapshot(&self) -> Vec<(Id, Vec<(usize, usize, u64)>)> {
        self.buckets
            .iter()
            .map(|(digest, locations)| {
                (
                    *digest,
                    locations
                        .iter()
                        .map(|l| (l.batch, l.record, l.sequence))
                        .collect(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::{CheckedRecords, Record};

    fn batch(seq: u64, event: &Event) -> PreparedBatch {
        let raw = event.encode().unwrap();
        PreparedBatch {
            seq,
            hash: [0; 32],
            records: CheckedRecords::new(vec![
                Record::new("tx", codec::event_key(seq), raw.clone()), // Wrong family decoy.
                Record::new("meta", b"other", raw.clone()),            // Wrong key decoy.
                Record::new("meta", codec::event_key(seq), raw),
            ])
            .unwrap(),
        }
    }
    fn old_scan(batches: &[PreparedBatch], encoded: &[u8]) -> (Option<u64>, usize, usize) {
        let mut visited_batches = 0;
        let mut visited_records = 0;
        let found = batches.iter().rev().find_map(|batch| {
            visited_batches += 1;
            let key = codec::event_key(batch.seq);
            batch
                .records
                .records()
                .iter()
                .find(|record| {
                    visited_records += 1;
                    record.family == 0 && record.key == key && record.value == encoded
                })
                .map(|_| batch.seq)
        });
        (found, visited_batches, visited_records)
    }

    #[test]
    fn exact_latest_matches_old_scan_with_collisions_and_unrelated_history() {
        let a = Event::Publish {
            payment: vec![1, 2],
            rc: vec![3],
        };
        let b = Event::Publish {
            payment: vec![1, 2],
            rc: vec![4],
        };
        let miss = Event::Publish {
            payment: vec![1, 2],
            rc: vec![5],
        };
        let mut index = PublicationIndex::default();
        let mut batches = Vec::new();
        for (seq, event) in [
            (1, a.clone()),
            (u32::MAX as u64 + 1, b.clone()),
            (u64::MAX - 100, a.clone()),
        ]
        .into_iter()
        .chain((1..=100).map(|n| (u64::MAX - 100 + n, Event::Delivered(n))))
        {
            let batch = batch(seq, &event);
            index.insert(batches.len(), &batch, &event).unwrap();
            batches.push(batch);
        }
        assert_eq!(index.buckets.len(), 2);
        assert_eq!(index.buckets.values().map(Vec::len).sum::<usize>(), 3);
        for event in [&a, &b, &miss] {
            let encoded = event.encode().unwrap();
            assert_eq!(
                index.lookup(&batches, &encoded).unwrap(),
                old_scan(&batches, &encoded).0
            );
        }
        index.comparisons.set(0);
        let encoded = a.encode().unwrap();
        let (_, old_batches, old_records) = old_scan(&batches, &encoded);
        assert_eq!(
            index.lookup(&batches, &encoded).unwrap(),
            Some(u64::MAX - 100)
        );
        assert_eq!(index.comparisons.get(), 1);
        assert_eq!(old_batches, 101);
        assert_eq!(old_records, 303);
        // Synthetic forced collision retains every locator in committed order.
        let mut locations = index
            .buckets
            .values()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        locations.sort_by_key(|location| location.batch);
        index.buckets.clear();
        index.buckets.insert([7; 32], locations);
        for event in [&a, &b, &miss] {
            let encoded = event.encode().unwrap();
            assert_eq!(
                index.lookup_bucket(&batches, &[7; 32], &encoded).unwrap(),
                old_scan(&batches, &encoded).0
            );
        }
        assert_eq!(
            index.lookup_bucket(&batches, &[8; 32], &encoded).unwrap(),
            None
        );
        println!(
            "PUBLICATION_INDEX_WORK old_batches={old_batches} old_records={old_records} normal_candidates=1 locators=3 locator_bytes={}",
            3 * std::mem::size_of::<Location>()
        );
    }

    #[test]
    fn inconsistent_locations_fail_closed() {
        let event = Event::Publish {
            payment: vec![1],
            rc: vec![2],
        };
        let batch = batch(u64::MAX, &event);
        let encoded = event.encode().unwrap();
        for location in [
            Location {
                batch: 1,
                record: 2,
                sequence: u64::MAX,
            },
            Location {
                batch: 0,
                record: 3,
                sequence: u64::MAX,
            },
            Location {
                batch: 0,
                record: 2,
                sequence: 0,
            },
            Location {
                batch: 0,
                record: 0,
                sequence: u64::MAX,
            },
            Location {
                batch: 0,
                record: 1,
                sequence: u64::MAX,
            },
        ] {
            let mut index = PublicationIndex::default();
            index
                .buckets
                .insert(PublicationIndex::digest(&encoded), vec![location]);
            assert!(matches!(
                index.lookup(std::slice::from_ref(&batch), &encoded),
                Err(StoreError::Integrity)
            ));
        }
        let mut valid = PublicationIndex::default();
        valid.insert(0, &batch, &event).unwrap();
        assert_eq!(valid.lookup(&[batch], &encoded).unwrap(), Some(u64::MAX));
    }
}
