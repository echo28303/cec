//! Gate3 storage DATA: real Guard framing and synchronous Store batches, with
//! no signer, key generation, native block, financial effect or private custody.
//! This establishes encoded journal sizes, not RocksDB physical peak bounds.
use crate::{
    Store,
    codec::{self, CheckedRecords, Record},
    guard::Guard,
};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "cec-lifetime-storage-data-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn lifetime_journal_exact_frame_budget_and_same_row_growth_counterexample() {
    let scratch = Scratch::new();
    let journal = scratch.0.join("continuity.bin");
    let mut guard = Guard::create(&journal, [1; 32], [2; 32]).unwrap();
    let mut store = Store::create(&scratch.0.join("database")).unwrap();
    let checked = CheckedRecords::new(vec![Record::new("meta", b"retained", b"same")]).unwrap();
    let encoded = codec::encode_records(checked.records()).unwrap();
    // Actual encoder: version:u8 + count:u32 + family:u8 + two lengths:u32
    // + eight key bytes + four value bytes =26. This is a legal storage batch,
    // not a claim that an arbitrary financial event is admissible.
    assert_eq!(encoded.len(), 26);
    assert_eq!(checked.encoded_len(), 26);
    assert_eq!(guard.len().unwrap(), 80);
    let first_final = guard.projected_len(&checked).unwrap();
    assert_eq!(first_final, 296); //80 +26 +190.
    let first = guard.prepare(&checked).unwrap();
    assert_eq!(guard.len().unwrap(), 219); //80 +26 +113; commit is77.
    store
        .write_records(first.records.records(), first.seq, first.hash)
        .unwrap();
    guard.commit().unwrap();
    assert_eq!(guard.len().unwrap(), first_final);
    assert_eq!(
        store.get("meta", b"retained").unwrap().as_deref(),
        Some(b"same".as_slice())
    );

    // Same logical application row, another allowed low-level atomic batch.
    // An admission-count/current-state-row bound alone cannot bound the journal.
    let second_final = guard.projected_len(&checked).unwrap();
    assert_eq!(second_final, 512); //80 +2*(26 +190).
    let second = guard.prepare(&checked).unwrap();
    store
        .write_records(second.records.records(), second.seq, second.hash)
        .unwrap();
    assert_eq!(guard.len().unwrap(), 435);
    assert_eq!(
        store.get("meta", b"retained").unwrap().as_deref(),
        Some(b"same".as_slice())
    );
    assert_eq!(store.get("meta", b"continuity").unwrap().unwrap().len(), 41);

    // Model the exact AfterDatabase ambiguity without modifying/copying any
    // retained signer: the pending prepare already consumes its allocation.
    drop(guard);
    let (mut reopened, ()) = Guard::open_checked(&journal, |guard| {
        assert_eq!(guard.public_key, [1; 32]);
        assert_eq!(guard.nonce, [2; 32]);
        assert_eq!(guard.committed_seq, 1);
        assert_eq!(guard.pending.as_ref().unwrap().seq, 2);
        Ok(())
    })
    .unwrap();
    assert_eq!(reopened.len().unwrap(), 435);
    reopened.commit().unwrap();
    assert_eq!(reopened.len().unwrap(), second_final);
    assert_eq!(reopened.batches.len(), 2);
    assert_eq!(
        reopened.batches[0].records.records(),
        reopened.batches[1].records.records()
    );
    // Exact finite envelope: J=80+sum(encoded_batch+190), with an uncommitted
    // preparation costing encoded_batch+113 until its77-byte commit is durable.
    // Future semantic slots and DB/WAL/SST/object/owner peaks are separate lemmas.
    drop(reopened);
    drop(store);
}
