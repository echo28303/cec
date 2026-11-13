//! Disposable S10 component checks before the integrated service clock. No
//! wallet, bootstrap signer, native history, recovery FENCE or payment exists.
use crate::{
    protected_worker::OriginalBackendCredential,
    wallet_store::pndr_recovery::{Original, PinnedArchiveWorker},
    wallet_w04_w05_s01b_native::selected_roles,
};
use cec_core::pndr_wallet_w06_s10_binding as binding;
use std::{fs, os::unix::fs::DirBuilderExt, path::Path};
fn selected_route() -> binding::Route {
    assert_eq!(
        std::env::var("CEC_W06_W10_S10_PREFLIGHT").as_deref(),
        Ok("1")
    );
    let root = std::env::var_os("CEC_S10_FIXTURE").expect("exact S10 root");
    let route = binding::for_root(Path::new(&root)).expect("closed S10 root");
    crate::protected_worker::require_tmpfs(Path::new(route.root)).unwrap();
    assert_eq!(
        Path::new(route.root).canonicalize().unwrap(),
        Path::new(route.root)
    );
    route
}
fn directory(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}
#[test]
#[ignore = "selected frozen S10 archive in isolated disposable tmpfs"]
fn actual_guarded_worker_preflight() {
    let route = selected_route();
    let root = Path::new(route.root);
    assert!(!root.join("native").exists() && !root.join("source/CURRENT").exists());
    let roles = selected_roles("cec-wallet-w06-w10-s10-artifacts-v1");
    let archive = roles["archive"].archive();
    let mut original = Original([0; 160]);
    for (i, field) in original.0.chunks_mut(32).enumerate() {
        field.fill(i as u8 + 1);
    }
    for authority in [Path::new(route.owner).to_owned(), root.join("p")] {
        directory(&authority);
        for denied in [
            authority.join("child"),
            root.join("unused-restored"),
            root.join("q"),
        ] {
            directory(&denied);
            assert!(
                PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, &denied).is_err()
            );
        }
        let mut wrong = archive.sha256;
        wrong[0] ^= 1;
        assert!(PinnedArchiveWorker::pin_protected(&archive.path, wrong, &authority).is_err());
        let worker =
            PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, &authority).unwrap();
        let candidate = worker
            .enroll_protected_original(&original, &authority)
            .unwrap();
        assert_eq!(candidate.custody_bytes().len(), 234);
        let public = candidate.recovery_public_key().to_vec();
        assert_eq!(public.len(), 1216);
        let credential =
            OriginalBackendCredential::from_custody(candidate.custody_bytes()).unwrap();
        let worker = worker.select_protected_backend(credential).unwrap();
        let unavailable = root.join("source-unavailable/backend");
        assert!(!unavailable.exists());
        assert_eq!(
            worker
                .recovery_public_key(&original, &unavailable, &authority)
                .unwrap(),
            public
        );
        assert!(!unavailable.exists());
    }
    for other in binding::ROUTES.into_iter().filter(|r| r.root != route.root) {
        assert!(!Path::new(other.root).exists());
        assert!(
            PinnedArchiveWorker::pin_protected(
                &archive.path,
                archive.sha256,
                Path::new(other.owner)
            )
            .is_err()
        );
    }
    crate::wallet_w06_w10_s09_preflight::translated_archive_subprocess(root, &archive, &original);
    assert!(!root.join("native").exists() && !root.join("source/CURRENT").exists());
    eprintln!(
        "CEC_W06_W10_S10_PREFLIGHT guarded_authorities=2 enrollment=PASS recovery_public=PASS translated_subprocess_crypto=PASS wallet=NOT_RUN"
    );
}
#[test]
#[ignore = "selected frozen S10 coordinator/archive on isolated disposable tmpfs"]
fn actual_coordinator_setup_preflight() {
    let route = selected_route();
    crate::wallet_w06_w10_s09_preflight::coordinator_bootstrap_preflight(
        Path::new(route.root),
        Path::new(route.owner),
        "cec-wallet-w06-w10-s10-artifacts-v1",
        None,
    );
}
