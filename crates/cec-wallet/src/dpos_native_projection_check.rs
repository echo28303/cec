//! Projection DATA regression composed with the independently initialized A6
//! fixture genesis. No native finality, monetary proof or private duty is forged.
use cec_ledger::Ledger;
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};

pub(super) fn check(genesis: &Ledger, directory: &Path) {
    assert_eq!(genesis.height(), 0);
    assert!(genesis.descriptor().dpos_b10_retained_frontier_local());
    assert!(!directory.exists(), "fresh disposable DATA projection only");
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    let original = genesis.clone();
    let mut paged = genesis.clone();
    paged.enable_native_history(directory, None).unwrap();
    assert_eq!(paged.state_hash(), original.state_hash());
    assert_eq!(paged.root(), original.root());
    assert_eq!(paged.tree_size(), original.tree_size());
    assert_eq!(paged.root_count(), 1);
    assert_eq!(paged.root_at_checked(0).unwrap(), original.root());
    assert!(paged.accepted_root_checked(&original.root()).unwrap());
    assert_eq!(paged.payment_count(), 0);
    assert_eq!(paged.spent_count(), 0);
    assert_eq!(paged.resident_history_entries(), 0);
    assert_eq!(paged.native_history_directory().as_deref(), Some(directory));
    let snapshot = paged.clone();
    assert_eq!(snapshot.resident_history_entries(), 0);
    // The visitor must release its owner mutex before a callback re-enters
    // a checked point on this exact selected Ledger (and its shared snapshot).
    let current_root = paged.root();
    let mut visited_rows = 0usize;
    paged
        .visit_public_history(&mut |record| {
            visited_rows += 1;
            assert!(paged.accepted_root_checked(&current_root)?);
            if let cec_ledger::PublicHistoryRecord::Commitment(position, commitment) = record {
                assert_eq!(snapshot.commitment_checked(position)?, commitment);
            }
            Ok(())
        })
        .unwrap();
    assert!(visited_rows > 0);
    for position in 0..original.tree_size() {
        let commitment = original.commitment_checked(position).unwrap();
        assert_eq!(paged.commitment_checked(position).unwrap(), commitment);
        assert_eq!(snapshot.commitment_checked(position).unwrap(), commitment);
        assert_eq!(
            paged
                .nam_witness_checked(position)
                .unwrap()
                .root(cec_nam::note::FieldBytes::new(commitment).unwrap())
                .bytes(),
            original.root()
        );
    }
    assert!(paged.root_at_checked(1).is_err());
    assert!(paged.public_payment(0).is_err());
    assert!(paged.enable_native_history(directory, None).is_err());

    // The selected in-process view can reuse its checked immutable cache. A
    // fresh reconstruction must reject an existing changed object, rather than
    // accepting its filename or an old serialized trust bit. Only disposable
    // public DATA produced above is altered; no writer or source archive uses it.
    let object = fs::read_dir(directory.join("commitments/objects"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_file())
        .unwrap();
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600)).unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&object)
        .unwrap();
    file.write_all(b"corrupt-disposable-public-page").unwrap();
    file.sync_all().unwrap();
    let mut fresh = original.clone();
    assert!(fresh.enable_native_history(directory, None).is_err());
    assert_eq!(fresh.state_hash(), original.state_hash());
    assert_eq!(fresh.tree_size(), original.tree_size());
    assert!(fresh.native_history_directory().is_none());
}
