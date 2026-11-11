//! Ordinary-library recovery observation access; no source includes or actors.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]

use cec_wallet::{
    native_session::{
        LifecycleEvent, MaterialState, NativeWallet, ObservationState, RecoveryOrigin, Usability,
    },
    protected_setup::{Credential, ProtectedSetup, Protection},
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn password() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"inventory password",
    }
}

fn create(directory: &Path, id: [u8; 32]) {
    drop(
        ProtectedSetup::create(
            directory,
            id,
            Protection::Password {
                slot: [2; 16],
                password: b"inventory password",
            },
            [3; 32],
            [4; 32],
            "private inventory label",
        )
        .unwrap(),
    );
}

// Retained privately in the test process; assertion failures reveal only the
// changed relative names, never protected record contents.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                visit(root, &path, result);
            } else {
                assert!(kind.is_file());
                result.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    fs::read(path).unwrap(),
                );
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(root, root, &mut result);
    result
}

#[test]
fn normal_library_recovery_observation_is_private_scoped_and_revocable() {
    let root = Scratch(std::env::temp_dir().join(format!(
        "cec-recovery-inventory-{}-{}",
        std::process::id(),
        hex::encode(cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap()),
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let directory = root.0.join("custody");
    let other_directory = root.0.join("other-custody");
    create(&directory, [1; 32]);
    create(&other_directory, [9; 32]);

    // Explicit local metadata allocation reuses the original persisted intent.
    // It creates no financial owner, provider, history helper, or recovery kit.
    let allocation = ProtectedSetup::open(&directory, [1; 32], password())
        .unwrap()
        .allocate_initial_catalog(password())
        .unwrap();
    assert_eq!(allocation.command.request_id, [3; 32]);
    assert!(!directory.join("account").exists());

    let (wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(password())
        .unwrap();
    let (other, other_session) = NativeWallet::begin_open(&other_directory, [9; 32])
        .unwrap()
        .open_methods(password())
        .unwrap();
    assert!(
        wallet
            .observe_recovery(
                &session,
                Credential::Password {
                    slot: [2; 16],
                    password: b"incorrect",
                },
                None
            )
            .is_err()
    );
    assert!(
        wallet
            .observe_recovery(&other_session, password(), None)
            .is_err()
    );
    let mut observation = wallet.observe_recovery(&session, password(), None).unwrap();
    let inventory = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(inventory.rows.len(), 1);
    assert_eq!(inventory.rows[0].label, "private inventory label");
    assert_eq!(inventory.rows[0].origin, RecoveryOrigin::Derived);
    assert_eq!(inventory.rows[0].financial_material, MaterialState::Missing);
    assert_eq!(inventory.rows[0].current_factors, MaterialState::Unknown);
    assert_eq!(inventory.rows[0].usability, Usability::NotEstablished);
    assert_eq!(inventory.refresh, ObservationState::RetainedLocal);
    assert_eq!(inventory.catalog_generation, Some(allocation.generation));
    assert!(inventory.selected_capture.is_none());
    assert!(!inventory.whole_wallet_complete);
    assert!(inventory.later_inventory_unknown);
    assert!(
        wallet
            .recovery_inventory(&other_session, &observation)
            .is_err()
    );
    assert!(
        other
            .recovery_inventory(&other_session, &observation)
            .is_err()
    );

    wallet
        .declare_recovery_exposure(&session, &mut observation)
        .unwrap();
    let declared = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(
        declared.exposure,
        cec_wallet::native_session::Exposure::UserDeclaredPossibleExposure
    );
    let before = files(&root.0);
    for _ in 0..3 {
        assert!(wallet.recovery_inventory(&session, &observation).is_ok());
    }
    let after = files(&root.0);
    assert!(
        before.keys().eq(after.keys()),
        "projection changed file inventory"
    );
    for (name, bytes) in before {
        assert!(
            after.get(&name) == Some(&bytes),
            "projection changed {name:?}"
        );
    }

    // Losing access to the selected Catalog preserves the legitimate earlier
    // observation. This controlled outage is not a financial operation.
    let held_catalog = root.0.join("held-catalog");
    fs::rename(directory.join("catalog"), &held_catalog).unwrap();
    assert!(
        wallet
            .refresh_recovery(&session, password(), &mut observation)
            .is_err()
    );
    let unavailable = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(unavailable.catalog_observed, inventory.catalog_observed);
    assert_eq!(unavailable.catalog_generation, inventory.catalog_generation);
    assert_eq!(unavailable.rows.len(), 1);
    assert_eq!(unavailable.rows[0].label, inventory.rows[0].label);
    assert!(unavailable.selected_capture.is_none());
    assert_eq!(unavailable.exposure, declared.exposure);
    assert!(!unavailable.whole_wallet_complete);
    assert_ne!(unavailable.refresh, ObservationState::RetainedLocal);
    fs::rename(&held_catalog, directory.join("catalog")).unwrap();

    assert!(
        wallet
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(wallet.recovery_inventory(&session, &observation).is_err());
    assert!(wallet.observe_recovery(&session, password(), None).is_err());
    // Independent live custody remains unaffected by this session's revocation.
    let independent = other
        .observe_recovery(&other_session, password(), None)
        .unwrap();
    let initial = other
        .recovery_inventory(&other_session, &independent)
        .unwrap();
    assert!(initial.rows.is_empty());
    assert!(initial.catalog_generation.is_none());
    assert!(initial.later_inventory_unknown);
    assert!(!initial.whole_wallet_complete);
    wallet.close().unwrap();
    other.close().unwrap();
    // Recovery-only admission can describe material without gaining runtime or
    // spending authority; it uses the same custody and display boundaries.
    let (recovery, recovery_session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_recovery(password())
        .unwrap();
    let retained = recovery
        .observe_recovery(&recovery_session, password(), None)
        .unwrap();
    assert_eq!(
        recovery
            .recovery_inventory(&recovery_session, &retained)
            .unwrap()
            .rows
            .len(),
        1
    );
    recovery.close().unwrap();
}
