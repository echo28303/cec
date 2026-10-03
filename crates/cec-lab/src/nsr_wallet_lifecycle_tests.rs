//! Actual generator wallet-handle lifecycle under an isolated process FD budget.
//! Shared genuine public genesis fixture; no native initializer or funded-payment
//! throughput claim. Failed and successful private state remains locally retained.
use super::*;
use std::{
    os::unix::{fs::MetadataExt, process::CommandExt},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CHILD_ENV: &str = "CEC_NSR_WALLET_LIFECYCLE_CHILD";
const TEST_NAME: &str =
    "nsr_wallet_lifecycle_tests::wallet_inventory_1003_scoped_fd128_original_state";

#[repr(C)]
struct ResourceLimit {
    soft: u64,
    hard: u64,
}
unsafe extern "C" {
    fn getrlimit(resource: i32, limit: *mut ResourceLimit) -> i32;
    fn setrlimit(resource: i32, limit: *const ResourceLimit) -> i32;
}
fn descriptor_count() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}
fn digest_file(path: &Path) -> Vec<u8> {
    Sha256::digest(fs::read(path).unwrap()).to_vec()
}

#[test]
#[ignore = "explicit1003 real age wallets; private retained state; child FD128; genuine public genesis; no engine initialization"]
fn wallet_inventory_1003_scoped_fd128_original_state() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                TEST_NAME,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .stdin(Stdio::null());
        // Only the new child changes its soft descriptor limit. The hard limit
        // and all parent/global host settings remain unchanged.
        unsafe {
            command.pre_exec(|| {
                let mut limit = ResourceLimit { soft: 0, hard: 0 };
                if getrlimit(7, &mut limit) != 0 || limit.hard < 128 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.soft = 128;
                if setrlimit(7, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    assert!(status.success(), "NSR_WALLET_LIFECYCLE_CHILD_FAILED");
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    // A kill may race with exit; attempt wait independently so
                    // a kill error cannot skip reaping the owned child.
                    let _ = child.kill();
                    let reaped = child.wait();
                    assert!(reaped.is_ok(), "NSR_WALLET_LIFECYCLE_CHILD_CLEANUP_FAILED");
                    panic!("NSR_WALLET_LIFECYCLE_CHILD_WAIT_FAILED");
                }
            }
            if started.elapsed() > Duration::from_secs(300) {
                let _ = child.kill();
                let reaped = child.wait();
                assert!(reaped.is_ok(), "NSR_WALLET_LIFECYCLE_CHILD_CLEANUP_FAILED");
                panic!("NSR_WALLET_LIFECYCLE_CHILD_DEADLINE");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        return;
    }
    let mut limit = ResourceLimit { soft: 0, hard: 0 };
    // SAFETY: getrlimit initializes this writable Linux64 resource structure.
    assert_eq!(unsafe { getrlimit(7, &mut limit) }, 0);
    assert_eq!(limit.soft, 128);
    let origin = Instant::now();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.local/nsr-v1")
        .canonicalize()
        .unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o077, 0);
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let run = root.join(format!(
        "wallet-lifecycle-fd128-{}-{unique}",
        std::process::id()
    ));
    fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    for name in ["wallets", "keyrings"] {
        private_directory(&run.join(name)).unwrap();
    }
    let crypto = NativeCrypto::checked_new().unwrap();
    let descriptor = include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json");
    let network = NetworkDescriptor::parse(descriptor).unwrap();
    let ledger = Ledger::initialize(
        &crypto,
        descriptor,
        include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
    )
    .unwrap();
    let plans = (0..1003)
        .map(|index| WalletPlan {
            name: format!("public-test-{index:04}"),
            allocations_atomic: vec!["1".into()],
        })
        .collect::<Vec<_>>();
    let baseline = descriptor_count();
    let mut peak = baseline;
    let mut original_keys = Vec::new();
    let mut receivers = Vec::new();
    let mut original_heads = Vec::new();
    for plan in &plans {
        let receiver = with_created_wallet(&run, plan, &network, |wallet| {
            peak = peak.max(descriptor_count());
            let receiver = wallet.receiver()?;
            assert!(
                matches!(
                    Wallet::open(
                        &run.join("wallets").join(&plan.name),
                        &run.join("keyrings").join(&plan.name)
                    ),
                    Err(cec_wallet::WalletError::Busy)
                ),
                "LIVE_WALLET_LOCK_REQUIRED"
            );
            Ok(receiver)
        })
        .unwrap();
        receivers.push(receiver);
        original_keys.push(digest_file(
            &run.join("keyrings").join(&plan.name).join("identity.txt"),
        ));
        original_heads.push(digest_file(
            &run.join("keyrings").join(&plan.name).join("current-head"),
        ));
        assert!(
            descriptor_count() <= baseline + 1,
            "CREATED_WALLET_HANDLE_NOT_CLOSED"
        );
    }
    let mut reopened = 0;
    for (index, plan) in plans.iter().enumerate() {
        // Wallet::open must admit the original uninitialized encrypted state.
        // Read-only open preserves its head and wrapping identity; no recreation.
        {
            let wallet = Wallet::open(
                &run.join("wallets").join(&plan.name),
                &run.join("keyrings").join(&plan.name),
            )
            .unwrap();
            peak = peak.max(descriptor_count());
            assert!(matches!(
                wallet.balances(),
                Err(cec_wallet::WalletError::NotSynchronized)
            ));
            assert_eq!(
                digest_file(&run.join("keyrings").join(&plan.name).join("current-head")),
                original_heads[index]
            );
        }
        with_initialized_wallet(&run, plan, &crypto, &ledger, |wallet| {
            peak = peak.max(descriptor_count());
            let balances = wallet.balances()?;
            // The shared public fixture funds its original fixture receivers,
            // not these fresh wallets: this census cannot claim1003 payments.
            assert_eq!(balances.spendable, 0);
            assert_eq!(balances.pending, 0);
            assert_eq!(balances.final_not_yet_spendable, 0);
            assert_eq!(balances.guarded, 0);
            assert_ne!(
                wallet.receiver()?,
                receivers[index],
                "ORIGINAL_RECEIVER_CURSOR_RESET"
            );
            assert!(
                wallet
                    .initialize_genesis(&crypto, &ledger, [0xff; 32])
                    .is_err(),
                "WRONG_TRUSTED_GENESIS_ACCEPTED"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(
            digest_file(&run.join("keyrings").join(&plan.name).join("identity.txt")),
            original_keys[index]
        );
        with_initialized_wallet(&run, plan, &crypto, &ledger, |wallet| {
            peak = peak.max(descriptor_count());
            assert_eq!(wallet.balances()?.spendable, 0);
            Ok(())
        })
        .unwrap();
        reopened += 1;
        assert!(
            descriptor_count() <= baseline + 1,
            "INITIALIZED_WALLET_HANDLE_NOT_CLOSED"
        );
        assert!(
            origin.elapsed() <= Duration::from_secs(300),
            "NSR_WALLET_LIFECYCLE_DEADLINE"
        );
    }
    assert_eq!(reopened, 1003);
    assert!(
        peak <= baseline + 3 && peak < 128,
        "WALLET_DESCRIPTOR_BOUND"
    );
    json_new(&run.join("result.json"), &json!({
        "schema":"cec-nsr-wallet-lifecycle-component-v1","status":"PASS",
        "wallets_created":1003,"original_wallets_reopened_and_scanned":reopened,
        "soft_nofile":128,"baseline_fds":baseline,"sampled_peak_fds":peak,"sampled_peak_increment":peak-baseline,
        "fd_sampling_scope":"point observations after wallet creation/open and inside initialization helpers; excludes transient open/close peaks between samples; scoped OS softNOFILE128 applies throughout every call",
        "elapsed_ns":origin.elapsed().as_nanos(),"native_initializers":0,
        "same_wrapping_identity":true,"original_encrypted_heads_admitted":true,
        "receiver_cursor_retained":true,"genuine_shared_genesis":true,
        "scope":"component wallet lifecycle only; fresh wallets have zero notes in shared genuine public genesis fixture; no funded payment or native throughput claim",
    })).unwrap();
    println!(
        "NSR_WALLET_LIFECYCLE_PASS wallets=1003 reopened={reopened} fd_soft=128 baseline={baseline} sampled_peak={peak}"
    );
}
