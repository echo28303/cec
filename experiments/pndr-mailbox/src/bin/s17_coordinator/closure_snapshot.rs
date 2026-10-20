//! Exact fresh-fixture observation only. No provider wire or authorization API.
use super::*;
use sha2::{Digest, Sha256};
pub(super) fn capture(root: &Path, output: &Path) -> Result<()> {
    l::need(
        l::is_recovery_closure_fixture(root)
            && root.file_name().is_some_and(|n| n == "f")
            && output.parent() == root.parent()
            && !output.exists(),
    )?;
    pndr_mailbox::private_root(root)?;
    let diagnostics = output.with_extension("logs");
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&diagnostics)
        .map_err(|_| Error::StorageUnavailable)?;
    let mut result = Vec::new();
    for name in ["sa", "sb"] {
        let mut options = rocksdb::Options::default();
        options.create_if_missing(false);
        options.set_db_log_dir(&diagnostics);
        options.set_wal_recovery_mode(rocksdb::DBRecoveryMode::AbsoluteConsistency);
        options.set_paranoid_checks(true);
        let db = rocksdb::DB::open_for_read_only(&options, root.join(name).join("db"), false)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut hash = Sha256::new();
        let mut count = 0u64;
        let mut total = 0usize;
        for item in db.iterator(rocksdb::IteratorMode::Start) {
            let (key, value) = item.map_err(|_| Error::StorageUnavailable)?;
            count += 1;
            total = total
                .checked_add(key.len() + value.len())
                .ok_or(Error::Busy)?;
            l::need(count <= 100000 && total <= 64 * 1024 * 1024)?;
            hash.update((key.len() as u64).to_be_bytes());
            hash.update(&key);
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(&value);
        }
        result.extend(count.to_be_bytes());
        result.extend(hash.finalize());
        let accounting = db
            .get(a::ACCOUNTING)
            .map_err(|_| Error::StorageUnavailable)?
            .ok_or(Error::MissingObject)?;
        l::need(accounting.len() == 128)?;
        result.extend(accounting);
    }
    // All database keys include catalog/protection, immutable decisions and
    // funding ledgers; exact logical equality is stronger than selected counters.
    l::write(output, &result)
}
