//! Private storage DATA only: no key provisioning, money or native signing.
use super::*;
use crate::{codec::Record, events::Event};
use std::os::unix::fs::DirBuilderExt;
fn directory() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "cec-retained-guard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
    p
}
fn append(g: &mut Guard, event: Event) {
    let records = CheckedRecords::new(vec![Record::new(
        "meta",
        codec::event_key(g.committed_seq + 1),
        event.encode().unwrap(),
    )])
    .unwrap();
    g.prepare(&records).unwrap();
    g.commit().unwrap();
}
fn selection(g: &Guard) -> SegmentSelection {
    SegmentSelection {
        context: cec_core::wire::Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        },
        genesis: [4; 32],
        height: (g.segment_generation + 1) * 16,
        state: [5; 32],
        root: [6; 32],
        public_history: [7; 32],
        public_generation: 16 * (g.segment_generation + 1),
        generation: g.segment_generation + 1,
        predecessor_seq: g.committed_seq,
        predecessor_hash: g.committed_hash,
    }
}
#[test]
fn retained_segments_reopen_complete_predecessors_and_refuse_missing_or_crossed_successor() {
    let root = directory();
    let path = root.join("cec-continuity.bin");
    let mut g = Guard::create(&path, [8; 32], [9; 32]).unwrap();
    append(&mut g, Event::Initialize(vec![1]));
    let custody = g.custody_identity().unwrap();
    for _ in 0..2 {
        let s = selection(&g);
        append(&mut g, Event::RetainedSegment(s.clone()));
        let before = g.len().unwrap();
        g.select_segment(&s).unwrap();
        assert_eq!(g.custody_identity().unwrap(), custody);
        assert_eq!(g.len().unwrap() - before, Guard::SEGMENT_SELECTION_BYTES);
        let selected = g.len().unwrap();
        g.select_segment(&s).unwrap();
        assert_eq!(g.len().unwrap(), selected);
        let mut crossed = s.clone();
        crossed.root[0] ^= 1;
        assert!(g.select_segment(&crossed).is_err());
        append(&mut g, Event::Delivered(42));
    }
    let bytes = fs::read(&path).unwrap();
    let expected = (g.committed_seq, g.committed_hash, g.len().unwrap());
    drop(g);
    let (g, ()) = Guard::open_checked(&path, |_| Ok(())).unwrap();
    assert_eq!(
        (g.committed_seq, g.committed_hash, g.len().unwrap()),
        expected
    );
    assert_eq!(g.segment_generation, 2);
    assert_eq!(g.batches.len() as u64, expected.0);
    let child = g.segment_path(1);
    drop(g);
    let saved = fs::read(&child).unwrap();
    fs::rename(&child, child.with_extension("retained")).unwrap();
    assert!(Guard::open_checked(&path, |_| Ok(())).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    fs::write(&child, &saved).unwrap();
    fs::set_permissions(&child, fs::Permissions::from_mode(0o600)).unwrap();
    let mut crossed = saved;
    crossed[80] ^= 1;
    fs::write(&child, &crossed).unwrap();
    assert!(Guard::open_checked(&path, |_| Ok(())).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}
#[test]
fn prepared_successor_is_reused_only_after_selected_event_and_with_exact_header() {
    let root = directory();
    let path = root.join("cec-continuity.bin");
    let mut g = Guard::create(&path, [8; 32], [9; 32]).unwrap();
    append(&mut g, Event::Initialize(vec![1]));
    let s = selection(&g);
    assert!(g.select_segment(&s).is_err());
    append(&mut g, Event::RetainedSegment(s.clone()));
    let child = g.segment_path(s.generation);
    let header = g.segment_header(&s, g.committed_seq, g.committed_hash);
    write_new_private(&child, &header).unwrap();
    drop(g);
    let (mut g, ()) = Guard::open_checked(&path, |_| Ok(())).unwrap();
    assert_eq!(g.segment_generation, 0);
    g.select_segment(&s).unwrap();
    assert_eq!(g.segment_generation, 1);
    drop(g);
    assert!(Guard::open_checked(&path, |_| Ok(())).is_ok());
}

#[test]
fn streamed_guard_authenticates_full_history_with_two_resident_batches() {
    let root = directory();
    let path = root.join("cec-continuity.bin");
    let mut g = Guard::create(&path, [8; 32], [9; 32]).unwrap();
    append(&mut g, Event::Initialize(vec![1]));
    for generation in 0..3 {
        for i in 0..86 {
            append(&mut g, Event::Delivered(generation * 86 + i));
        }
        let selected = selection(&g);
        append(&mut g, Event::RetainedSegment(selected.clone()));
        g.select_segment(&selected).unwrap();
    }
    append(&mut g, Event::Delivered(258));
    let expected = (g.committed_seq, g.committed_hash, g.len().unwrap());
    let middle = g.segment_path(2);
    let active = g.segment_path(3);
    drop(g);
    let audit = || {
        Guard::open_fold_checked(
            &path,
            |_| Ok(0u64),
            |count, batch| {
                assert_eq!(batch.seq, *count + 1);
                *count += 1;
                Ok(())
            },
            |g, count| {
                assert_eq!(*count, g.committed_seq);
                assert!(g.batches.len() <= 2);
                // The owning writer also binds its database marker/current
                // state after the complete fold. A valid historical prefix
                // alone is not the expected current private signing history.
                if (g.committed_seq, g.committed_hash, g.len()?) != expected {
                    return Err(StoreError::HistoryUnavailable);
                }
                Ok(())
            },
        )
    };
    let (g, count) = audit().unwrap();
    assert_eq!(count, expected.0);
    assert_eq!(
        (g.committed_seq, g.committed_hash, g.len().unwrap()),
        expected
    );
    assert_eq!(g.batches.len(), 2);
    assert_eq!(g.segment_generation, 3);
    drop(g);

    let saved = fs::read(&middle).unwrap();
    let missing = middle.with_extension("missing");
    fs::rename(&middle, &missing).unwrap();
    assert!(audit().is_err());
    fs::rename(&missing, &middle).unwrap();
    let mut corrupt = saved.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(&middle, &corrupt).unwrap();
    assert!(audit().is_err());
    assert_eq!(fs::read(&middle).unwrap(), corrupt);
    fs::write(&middle, saved).unwrap();

    let saved = fs::read(&active).unwrap();
    let header_len = 16 + 32 + 32 + SegmentSelection::SIZE + 8 + 32;
    let historical_prefix = &saved[..header_len];
    fs::write(&active, historical_prefix).unwrap();
    assert!(matches!(audit(), Err(StoreError::HistoryUnavailable)));
    assert_eq!(fs::read(&active).unwrap(), historical_prefix);
    fs::write(&active, saved).unwrap();

    let (mut g, _) = audit().unwrap();
    append(&mut g, Event::Delivered(259));
    assert_eq!(g.committed_seq, expected.0 + 1);
    assert_eq!(g.segment_generation, 3);
    assert_eq!(g.batches.len(), 2);
    drop(g);
    fs::remove_dir_all(root).unwrap();
}
