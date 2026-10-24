//! Actual candidate payment profile, using the retained hash-checked public fixture.
use super::efficiency_02_tests::Fixture;
use cec_crypto::NativeCrypto;
use cec_ledger::{page_store, paged_state::PagedLedger};
use std::{fs, os::unix::fs::DirBuilderExt, path::Path, time::SystemTime};

#[test]
#[ignore = "requires exact public PNDR fixture; bounded genuine paged differential"]
fn genuine_pndr_binary_payments_preserve_memory_state_and_positions() {
    let fixture = Fixture::load(true);
    let crypto = NativeCrypto::checked_new().unwrap();
    let mut memory = fixture.ledger(&crypto);
    assert!(memory.descriptor().is_pndr_public_candidate());
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join(".local/efficiency-phase3/candidate-paged")
        .join(format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory.parent().unwrap())
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let mut paged = PagedLedger::import_genesis_reusing_objects_observed_budgeted_with_access(
        &directory,
        &memory,
        None,
        None,
        page_store::ReadAccess::OwnerReadOnly,
    )
    .unwrap();
    assert_eq!(paged.descriptor().payment_binary_from(), Some(0));
    for (index, entry) in fixture.entries.iter().enumerate() {
        let height = index as u64 + 1;
        let entries = std::slice::from_ref(entry);
        let expected = memory.prepare(&crypto, height, entries).unwrap();
        let candidate = paged.prepare(&crypto, height, entries).unwrap();
        assert_eq!(candidate.state_hash(), expected.state_hash());
        assert_eq!(candidate.root(), expected.root());
        assert_eq!(candidate.input_hash(), expected.input_hash());
        memory.activate(&expected).unwrap();
        paged.activate(&candidate).unwrap();
        let selected = paged.descriptor();
        assert_eq!(selected.payment_binary_from(), Some(0));
        assert_eq!(paged.state_hash(), memory.state_hash());
        assert_eq!(paged.tree_size(), memory.tree_size());
        // Default admission stays closed; candidate open uses owner-only pages.
        assert!(PagedLedger::open(&directory, memory.descriptor().bytes(), &selected).is_err());
        paged =
            PagedLedger::open_pndr_evaluation(&directory, memory.descriptor().bytes(), &selected)
                .unwrap();
        for (i, committed) in memory.committed_payments().iter().enumerate() {
            let row = paged.payment(i as u64).unwrap();
            assert_eq!(row.payment.len(), memory.descriptor().payment_bytes());
            assert_eq!(row.payment, committed.payment().bytes());
            assert_eq!(&row.tx, committed.payment().tx_id());
            assert_eq!(row.first_position, committed.first_position());
            assert_eq!((row.height, row.index), ((i + 1) as u64, 0));
        }
        for (position, commitment) in memory.commitments().iter().enumerate() {
            assert_eq!(paged.commitment(position as u64).unwrap(), *commitment);
            assert_eq!(
                paged.witness(position as u64).unwrap().auth_path(),
                memory.tree().witness(position as u64).unwrap().auth_path()
            );
        }
        paged.audit_public_storage(1000).unwrap();
    }
    assert_eq!(memory.committed_payments().len(), 2);
    eprintln!(
        "P3_PNDR_PAGED_PASS payments=2 heights=2 exact_rows_positions_witnesses=true default_admission_refused=true"
    );
}
