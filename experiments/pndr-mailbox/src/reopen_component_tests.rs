//! Explicit, non-serving DATA component. Run only inside a read-only-host,
//! private-copy mount/network namespace; never select retained writable state.
use super::*;
use sha2::{Digest, Sha256};
use std::time::Instant;

pub(super) fn phase(label: &str, started: Instant) {
    if std::env::var_os("CEC_DIAG3_COMPONENT").is_some() {
        eprintln!("DIAG3_PHASE {label} {:.6}", started.elapsed().as_secs_f64());
    }
}

fn semantic(db: &DB) -> (u64, [u8; 32]) {
    let mut hash = Sha256::new();
    let mut count = 0;
    for row in db.iterator(rocksdb::IteratorMode::Start) {
        let (key, value) = row.unwrap();
        hash.update((key.len() as u64).to_be_bytes());
        hash.update(&key);
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(&value);
        count += 1;
    }
    (count, hash.finalize().into())
}

#[test]
#[ignore = "requires isolated private retained-derived copy and explicit component selection"]
fn retained_copy_complete_reopen() {
    assert_eq!(std::env::var("CEC_DIAG3_COMPONENT").as_deref(), Ok("1"));
    // Launcher must hide the original tree and bind a fresh copy at this exact
    // logical path. Production path acceptance is deliberately unchanged.
    let run = Path::new(crate::laboratory::PRIVATE_SWAPS_S08_ROOTS[0]);
    assert!(run.ends_with("S08/r2"));
    assert_eq!(
        &*private_read(run, "diag3-private-copy", 64).unwrap(),
        b"DIAG3 NONAUTHORIZING PRIVATE COPY\n"
    );
    let root = run.join("q/sb");
    let clock = run.join("clock");
    let baseline = std::env::var_os("CEC_DIAG3_BASELINE").is_some();
    let started = Instant::now();
    if baseline {
        assert!(matches!(
            crate::laboratory::reopen_s28_domain(&root, &clock),
            Err(Error::Denied)
        ));
        phase("BASELINE_DENIED", started);
        return;
    }
    // Capture every logical key/value (including opaque object, journal,
    // reservation and accounting bytes) before any writable DB open.
    let before = {
        let db = DB::open_for_read_only(&options(false), root.join("db"), false).unwrap();
        semantic(&db)
    };
    phase("SEMANTIC_BEFORE", started);
    let original = crate::laboratory::reopen_s28_domain(&root, &clock).unwrap();
    phase("COMPLETE_DOMAIN", started);
    assert_eq!(original.root, root);
    assert!(!original.puts.is_empty());
    let after = {
        let db = DB::open_for_read_only(&options(false), root.join("db"), false).unwrap();
        semantic(&db)
    };
    assert_eq!(before, after);
    eprintln!("DIAG3_SEMANTIC rows={} digest={:02x?}", before.0, before.1);
    phase("SEMANTIC_AFTER", started);
}
