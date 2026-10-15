//! Test-only measurements at actual wallet identity creation/derivation sites.
//! Counters contain no key material and never authorize restoration or writing.
use std::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering},
};

#[derive(Clone, Copy)]
pub(crate) enum Event {
    SeedAttempt,
    SeedSuccess,
    WrappingAttempt,
    WrappingSuccess,
    WalletIdAttempt,
    WalletIdSuccess,
    RetainedZip32,
    RetainedFvk,
}
static COUNTERS: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
thread_local! { static THREAD: Cell<[u64; 8]> = const { Cell::new([0; 8]) }; }
pub(crate) fn record(event: Event) {
    let index = event as usize;
    COUNTERS[index]
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_add(1))
        .unwrap_or_else(|_| panic!("PNDR_KEY_COUNTER_OVERFLOW"));
    THREAD.with(|counts| {
        let mut next = counts.get();
        next[index] = next[index]
            .checked_add(1)
            .expect("PNDR_KEY_COUNTER_OVERFLOW");
        counts.set(next);
    });
}
#[derive(Clone, Copy)]
pub(crate) struct Snapshot([u64; 8]);
pub(crate) fn snapshot() -> Snapshot {
    Snapshot(std::array::from_fn(|i| COUNTERS[i].load(Ordering::SeqCst)))
}
impl Snapshot {
    fn delta(self, before: Self) -> crate::Result<[u64; 8]> {
        let mut delta = [0; 8];
        for (i, value) in delta.iter_mut().enumerate() {
            *value = self.0[i]
                .checked_sub(before.0[i])
                .ok_or(crate::WalletError::Arithmetic)?;
        }
        Ok(delta)
    }
    /// Phase is selected inside the worker, never caller-defined output text.
    pub(crate) fn restored(self, before: Self, phase: &'static str) -> crate::Result<()> {
        let delta = self.delta(before)?;
        for (label, value) in [
            ("SEED_ATTEMPTS", delta[0]),
            ("SEED_SUCCESSES", delta[1]),
            ("WRAPPING_ATTEMPTS", delta[2]),
            ("WRAPPING_SUCCESSES", delta[3]),
            ("WALLET_ID_ATTEMPTS", delta[4]),
            ("WALLET_ID_SUCCESSES", delta[5]),
            ("RETAINED_ZIP32_ATTEMPTS", delta[6]),
            ("RETAINED_FVK_DERIVATIONS", delta[7]),
        ] {
            println!("PNDR_NATIVE_{phase}_{label}={value}");
        }
        if delta[..6].iter().any(|v| *v != 0) {
            return Err(crate::WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::DirBuilderExt};
    fn thread_snapshot() -> Snapshot {
        THREAD.with(|v| Snapshot(v.get()))
    }
    fn root() -> std::path::PathBuf {
        use rand_core::RngCore;
        let mut nonce = [0; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut nonce)
            .expect("PNDR_METRICS_ENTROPY");
        let root =
            std::env::temp_dir().join(format!("cec-pndr-key-metrics-{}", hex::encode(nonce)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("PNDR_METRICS_DIRECTORY");
        root
    }
    #[test]
    fn actual_fresh_wallet_seed_and_retained_reopen_canary() {
        let root = root();
        let profile = cec_crypto::reference_profile_id();
        let before = thread_snapshot();
        let wallet = crate::Wallet::create(
            &root.join("wallet"),
            &root.join("keyring"),
            [1; 32],
            profile,
        )
        .unwrap_or_else(|_| panic!("PNDR_METRICS_WALLET_CREATE"));
        let seed = zeroize::Zeroizing::new(wallet.disk.seed);
        let delta = thread_snapshot().delta(before).unwrap();
        assert_eq!(&delta[..6], &[1, 1, 1, 1, 0, 0]);
        drop(wallet);
        let before = thread_snapshot();
        let reopened = crate::Wallet::open(&root.join("wallet"), &root.join("keyring"))
            .unwrap_or_else(|_| panic!("PNDR_METRICS_WALLET_REOPEN"));
        assert!(reopened.disk.seed == *seed, "PNDR_METRICS_RETAINED_SEED");
        let _ = reopened
            .viewing_key()
            .unwrap_or_else(|_| panic!("PNDR_METRICS_RETAINED_DERIVE"));
        let delta = thread_snapshot().delta(before).unwrap();
        assert_eq!(&delta[..6], &[0; 6]);
        assert!(delta[6] > 0 && delta[7] > 0);
    }
    #[test]
    fn actual_encrypted_identity_create_and_reopen_canary() {
        let root = root();
        let before = thread_snapshot();
        let store = crate::secret_store::EncryptedStore::create(
            &root.join("wallet"),
            &root.join("keyring"),
            b"structural canary",
        )
        .unwrap_or_else(|_| panic!("PNDR_METRICS_ENCRYPTED_CREATE"));
        let delta = thread_snapshot().delta(before).unwrap();
        assert_eq!(&delta[..6], &[0, 0, 1, 1, 0, 0]);
        drop(store);
        let before = thread_snapshot();
        let (_, raw) =
            crate::secret_store::EncryptedStore::open(&root.join("wallet"), &root.join("keyring"))
                .unwrap_or_else(|_| panic!("PNDR_METRICS_ENCRYPTED_REOPEN"));
        assert!(raw.as_slice() == b"structural canary");
        assert_eq!(&thread_snapshot().delta(before).unwrap()[..6], &[0; 6]);
    }
    #[test]
    fn actual_indexed_identity_create_and_reopen_canary() {
        let root = root();
        let before = thread_snapshot();
        let store = crate::indexed_store::IndexedStore::create(
            &root.join("data"),
            &root.join("keyring"),
            [2; 32],
        )
        .unwrap_or_else(|_| panic!("PNDR_METRICS_INDEXED_CREATE"));
        let delta = thread_snapshot().delta(before).unwrap();
        assert_eq!(&delta[..6], &[0, 0, 1, 1, 1, 1]);
        drop(store);
        let before = thread_snapshot();
        let _ = crate::indexed_store::IndexedStore::open(
            &root.join("data"),
            &root.join("keyring"),
            [2; 32],
        )
        .unwrap_or_else(|_| panic!("PNDR_METRICS_INDEXED_REOPEN"));
        assert_eq!(&thread_snapshot().delta(before).unwrap()[..6], &[0; 6]);
    }
}
