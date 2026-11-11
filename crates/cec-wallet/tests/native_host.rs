//! External consumer: links the normal library, never includes wallet sources.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_session::{LifecycleEvent, NativeWallet},
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn password() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"a",
    }
}

#[test]
fn normal_library_password_current_approval_and_revoked_projection() {
    let root = Scratch(std::env::temp_dir().join(format!(
            "cec-native-host-{}-{}",
            std::process::id(),
            cec_wallet::wallet_recovery_package::portable::random_package_id()
                .map(hex::encode)
                .unwrap()
        )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let directory = root.0.join("custody");
    drop(
        ProtectedSetup::create(
            &directory,
            [1; 32],
            Protection::Password {
                slot: [2; 16],
                password: b"a",
            },
            [3; 32],
            [4; 32],
            "host check",
        )
        .unwrap(),
    );
    let opening = NativeWallet::begin_open(&directory, [1; 32]).unwrap();
    let lifecycle = opening.lifecycle_handle();
    assert!(!lifecycle.notify(LifecycleEvent::Minimize).unwrap());
    let (mut wallet, session) = opening.open_methods(password()).unwrap();
    assert!(wallet.timers().idle.is_none() && wallet.timers().maximum.is_none());
    // A failed independent opening cannot revoke the surviving session.
    assert!(
        NativeWallet::begin_open(&directory, [1; 32])
            .unwrap()
            .open_methods(Credential::Password {
                slot: [2; 16],
                password: b"wrong"
            })
            .is_err()
    );
    let action = wallet
        .preview_method(
            &session,
            [5; 32],
            MethodChange::AddPassword {
                slot: [6; 16],
                password: b"b",
            },
        )
        .unwrap();
    assert!(wallet.method_display(&session, &action).is_ok());
    assert!(
        wallet
            .change_method(
                &session,
                &action,
                Credential::Password {
                    slot: [2; 16],
                    password: b"wrong"
                }
            )
            .is_err()
    );
    wallet.change_method(&session, &action, password()).unwrap();
    assert!(wallet.method_display(&session, &action).is_err());
    let (mut reopened, live) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(Credential::Password {
            slot: [6; 16],
            password: b"b",
        })
        .unwrap();
    let action = reopened
        .preview_method(
            &live,
            [7; 32],
            MethodChange::ReplacePassword {
                slot: [2; 16],
                password: b"c",
            },
        )
        .unwrap();
    assert!(reopened.method_display(&live, &action).is_ok());
    assert!(
        reopened
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(reopened.method_display(&live, &action).is_err());
    assert!(reopened.change_method(&live, &action, password()).is_err());
    reopened.close().unwrap();
    wallet.close().unwrap();
}
