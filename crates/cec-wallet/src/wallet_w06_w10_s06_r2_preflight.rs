//! No-funded closed-route S06 worker preflight. The launcher exposes exactly one selected
//! fixture route on throwaway tmpfs; no genesis, vault or chain is opened here.
use crate::{
    protected_worker::OriginalBackendCredential,
    wallet_store::pndr_recovery::{Original, PinnedArchiveWorker},
    wallet_w04_w05_s01b_native::selected_roles,
};
use cec_core::pndr_wallet_w06_s06_r2_binding as binding;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

fn selected_route() -> binding::Route {
    crate::wallet_w06_w10_s06_native::r2_route().expect("exact closed S06 preflight route")
}
fn selected_schema(route: binding::Route) -> &'static str {
    if binding::R5_ROUTES.iter().any(|r| r.root == route.root) {
        "cec-wallet-w06-w10-s06-r5-artifacts-v1"
    } else if binding::R4_ROUTES.iter().any(|r| r.root == route.root) {
        "cec-wallet-w06-w10-s06-r4-artifacts-v1"
    } else if route.profile == binding::R3_PROFILE {
        "cec-wallet-w06-w10-s06-r3-artifacts-v1"
    } else {
        "cec-wallet-w06-w10-s06-r2-artifacts-v1"
    }
}

fn private_directory(path: &Path, root: &Path) {
    assert!(path.starts_with(root));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o7777, 0o700);
    assert_eq!(path.canonicalize().unwrap(), path);
}

// The protected API above uses IN_PROCESS_TAG. The coordinator's bootstrap
// instead invokes the executable at translated protected-worker paths, where
// the archive executable owns a separate closed scope and PID/mount guards.
fn translated_archive_subprocess(
    route: binding::Route,
    archive: &crate::pndr_recovery_kit::ArchiveWorkerPin,
    original: &Original,
) {
    use sha2::{Digest, Sha256};
    use std::{io::Write, os::unix::fs::OpenOptionsExt, process::Command};
    let root = Path::new(route.root);
    let workspace = root.join("protected-worker");
    private_directory(&workspace, root);
    let write = |name: &str, value: &[u8]| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(workspace.join(name))
            .unwrap();
        file.write_all(value).unwrap();
        file.sync_all().unwrap();
    };
    let encode = |tag: &[u8], role: u8, paths: &[&Path]| {
        let mut raw = tag.to_vec();
        raw.push(role);
        for path in paths {
            let value = path.as_os_str().as_encoded_bytes();
            raw.extend((value.len() as u32).to_be_bytes());
            raw.extend(value);
        }
        raw
    };
    let invoke = |name: &str, raw: &[u8]| {
        write(name, raw);
        let check_pin = || {
            assert_eq!(
                <[u8; 32]>::from(Sha256::digest(fs::read(&archive.path).unwrap())),
                archive.sha256
            )
        };
        check_pin();
        let mut command = Command::new("/usr/bin/bwrap");
        command.args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--tmpfs",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]);
        for path in ["/usr/lib", "/lib", "/lib64"] {
            if Path::new(path).exists() {
                command.args(["--ro-bind", path, path]);
            }
        }
        let mut parents = workspace
            .ancestors()
            .filter(|path| *path != Path::new("/"))
            .collect::<Vec<_>>();
        parents.reverse();
        for parent in parents {
            command.args(["--perms", "0700", "--dir"]).arg(parent);
        }
        command
            .arg("--ro-bind")
            .arg(&archive.path)
            .arg("/archive-worker")
            .arg("--bind")
            .arg(&workspace)
            .arg(&workspace)
            .args(["--remount-ro", "/proc", "--chdir"])
            .arg(&workspace)
            .args(["--setenv", "HOME"])
            .arg(&workspace)
            .args(["--setenv", "TMPDIR", "/tmp", "--", "/archive-worker"])
            .arg(workspace.join(name));
        // Only disposable synthetic factors exist in this namespace. Bound
        // a stalled component without involving any financial writer/signer.
        let mut child = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("translated archive subprocess exceeded component bound");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let result = child.wait_with_output().unwrap();
        check_pin();
        assert!(
            result.stderr.is_empty(),
            "archive subprocess emitted a diagnostic"
        );
        result
    };
    let source = workspace.join("input-0");
    let backend = workspace.join("input-1");
    write("input-0", &original.0);
    let enrolled = invoke(
        "request-enroll",
        &encode(b"PNDRS17A\x01", 1, &[&source, &backend]),
    );
    assert!(
        enrolled.status.success(),
        "translated archive enrollment refused"
    );
    assert_eq!(enrolled.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=1\n");
    let custody = fs::read(&backend).unwrap();
    assert_eq!(custody.len(), 234);
    let plain = workspace.join("operation-0");
    let cipher = workspace.join("operation-1");
    let opened = workspace.join("operation-2");
    write(
        "operation-0",
        b"disposable no-funded translated archive roundtrip",
    );
    let sealed = invoke(
        "request-seal",
        &encode(b"PNDRS17A\x01", 4, &[&source, &backend, &plain, &cipher]),
    );
    assert!(sealed.status.success(), "translated archive seal refused");
    assert_eq!(sealed.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=4\n");
    let recovered = invoke(
        "request-open",
        &encode(b"PNDRS17A\x01", 5, &[&source, &backend, &cipher, &opened]),
    );
    assert!(
        recovered.status.success(),
        "translated archive open refused"
    );
    assert_eq!(recovered.stdout, b"S17_ARCHIVE_OWNER_COMPLETE=5\n");
    assert_eq!(fs::read(&opened).unwrap(), fs::read(&plain).unwrap());
    let mut wrong = original.0;
    wrong[0] ^= 1;
    write("wrong-original", &wrong);
    for (name, raw, class) in [
        (
            "request-foreign-original",
            encode(
                b"PNDRS17A\x01",
                4,
                &[
                    &workspace.join("wrong-original"),
                    &backend,
                    &plain,
                    &workspace.join("denied-owner"),
                ],
            ),
            4,
        ),
        (
            "request-neighbor",
            encode(
                b"PNDRS17A\x01",
                4,
                &[
                    &source,
                    &backend,
                    &plain,
                    &root.join("protected-worker-other/denied"),
                ],
            ),
            1,
        ),
        (
            "request-codec",
            encode(b"PNDRS17A\x06", 4, &[&source, &backend]),
            4,
        ),
        (
            "request-role",
            encode(b"PNDRS17A\x07", 1, &[&source, &backend]),
            7,
        ),
    ] {
        let refused = invoke(name, &raw);
        assert_eq!(refused.status.code(), Some(10));
        assert_eq!(
            refused.stdout,
            format!("S17_ARCHIVE_OWNER_REFUSED_CLASS={class}\n").as_bytes()
        );
    }
    assert!(!workspace.join("denied-owner").exists());
    assert!(!root.join("protected-worker-other").exists());
    assert_eq!(fs::read(&backend).unwrap(), custody);
}

#[test]
#[ignore = "requires explicit selected-role pins and selected-route tmpfs sandbox"]
fn actual_guarded_worker_preflight() {
    assert_eq!(
        std::env::var("CEC_W06_W10_S06_R2_PREFLIGHT").as_deref(),
        Ok("1")
    );
    let route = selected_route();
    let root = Path::new(route.root);
    // The launcher owns this throwaway mount. Refuse execution on a real run's
    // retained disk root even if a caller merely supplies the expected flags.
    crate::protected_worker::require_tmpfs(root).unwrap();
    assert_eq!(root.canonicalize().unwrap(), root);
    assert!(!root.join("native").exists());
    assert!(!root.join("a/vault/CURRENT").exists());
    assert!(!root.join("c/vault/CURRENT").exists());
    let roles = selected_roles(selected_schema(route));
    let archive = roles
        .get("archive")
        .expect("selected archive worker")
        .archive();
    let authorities = [
        Path::new(route.owner).to_owned(),
        Path::new(route.restored).to_owned(),
        root.join("p"),
    ];
    for authority in &authorities {
        private_directory(authority, root);
    }

    // Negative authorities exist inside the selected tmpfs, so their refusals
    // establish the closed authority boundary rather than mere path absence.
    for refused in [
        authorities[0].join("child"),
        authorities[1].join("child"),
        authorities[2].join("child"),
        root.join("q"),
        root.join("a/vault/neighbor"),
    ] {
        private_directory(&refused, root);
        assert!(
            PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, &refused).is_err()
        );
    }
    let mut wrong_pin = archive.sha256;
    wrong_pin[0] ^= 1;
    assert!(PinnedArchiveWorker::pin_protected(&archive.path, wrong_pin, &authorities[0]).is_err());

    // All closed routes are intentionally recognized by native code. Only the
    // selected route is mounted in this process; the other attempt must remain
    // unavailable, including its exact otherwise-recognized authority paths.
    for foreign in binding::ROUTES
        .into_iter()
        .filter(|other| other.root != route.root)
    {
        assert!(!Path::new(foreign.root).exists());
        for refused in [
            Path::new(foreign.owner).to_owned(),
            Path::new(foreign.restored).to_owned(),
            Path::new(foreign.root).join("p"),
        ] {
            assert!(
                PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, &refused)
                    .is_err()
            );
        }
    }

    // Historical campaign state is not mounted or opened by this no-funded
    // sandbox. A new selection cannot cross back into either predecessor.
    for (old_root, old_owner, old_restored) in [
        (
            cec_core::pndr_wallet_w06_s06_binding::RUN_ROOT,
            cec_core::pndr_wallet_w06_s06_binding::OWNER_ROOT,
            cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT,
        ),
        (
            cec_core::pndr_wallet_s05b_binding::RUN_ROOT,
            cec_core::pndr_wallet_s05b_binding::OWNER_ROOT,
            cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT,
        ),
    ] {
        assert!(!Path::new(old_root).exists());
        for refused in [
            Path::new(old_owner).to_owned(),
            Path::new(old_restored).to_owned(),
            Path::new(old_root).join("p"),
        ] {
            assert!(
                PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, &refused)
                    .is_err()
            );
        }
    }

    let mut original = Original([0; 160]);
    for (index, field) in original.0.chunks_mut(32).enumerate() {
        field.fill(index as u8 + 1);
    }
    for authority in &authorities {
        // These are the actual guarded worker invocations that failed before
        // monetary setup in the predecessor attempt, not a path predicate.
        let worker =
            PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, authority).unwrap();
        let candidate = worker
            .enroll_protected_original(&original, authority)
            .unwrap();
        assert_eq!(candidate.custody_bytes().len(), 234);
        assert_eq!(candidate.recovery_public_key().len(), 1216);
        let public = candidate.recovery_public_key().to_vec();
        let credential =
            OriginalBackendCredential::from_custody(candidate.custody_bytes()).unwrap();
        let worker = worker.select_protected_backend(credential).unwrap();
        let forbidden_backend = root.join("unavailable-source/software-backend");
        assert!(!forbidden_backend.exists());
        assert_eq!(
            worker
                .recovery_public_key(&original, &forbidden_backend, authority)
                .unwrap(),
            public
        );
        assert!(!forbidden_backend.exists());
    }
    translated_archive_subprocess(route, &archive, &original);
    assert!(!root.join("native").exists());
    assert!(!root.join("a/vault/CURRENT").exists());
    assert!(!root.join("c/vault/CURRENT").exists());
    eprintln!(
        "CEC_W06_W10_S06_R2_PREFLIGHT guarded_authorities=3 enrollment=PASS recovery_public=PASS translated_subprocess_crypto=PASS coordinator_bootstrap=NOT_RUN monetary_setup=NOT_RUN"
    );
}

#[test]
#[ignore = "requires explicit selected-role pins and selected-route tmpfs sandbox"]
fn owned_signer_survives_child_and_refuses_restart() {
    signer_survival(false);
}
#[test]
#[ignore = "selected no-funded R4 bootstrap carrier seam"]
fn owned_signer_survives_bootstrap_failure() {
    signer_survival(true);
}
fn signer_survival(bootstrap: bool) {
    use crate::wallet_w04_w05_s01b_native::signed_fixture::{BlockRequest, Driver};
    use rand_core::RngCore;
    use serde_json::json;
    use std::{io::Write, process::Stdio};

    assert_eq!(
        std::env::var("CEC_W06_W10_S06_R2_PREFLIGHT").as_deref(),
        Ok("1")
    );
    let route = selected_route();
    let root = Path::new(route.root);
    crate::protected_worker::require_tmpfs(root).unwrap();
    assert_eq!(root.canonicalize().unwrap(), root);
    assert!(!root.join("native").exists());
    let roles = selected_roles(selected_schema(route));
    let binary = &roles.get("signed_fixture").expect("selected signer").path;
    let signer_root = root.join("signer-component");
    assert!(
        !signer_root.exists(),
        "component signer requires fresh state"
    );
    private_directory(&signer_root, root);
    let validators = (0..4)
        .map(|_| {
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            rand_core::OsRng.fill_bytes(seed.as_mut());
            json!({"seed_hex": hex::encode(seed.as_slice()), "power": 10})
        })
        .collect::<Vec<_>>();
    let init = json!({
        "op": "init", "chain_id": "s06-r2-signer-component",
        "app_state_hex": "7b7d", "app_hash_hex": hex::encode([1u8; 32]),
        "validators": validators,
    });
    let mut carrier = crate::wallet_w06_w10_s06_native::BootstrapCarrier::default();
    carrier.driver = Some(Driver::with_owned_lifetime(binary, &signer_root));
    assert_eq!(
        carrier.driver.as_mut().unwrap().call(init.clone())["op"],
        "init"
    );
    let mut first = BlockRequest::new(1, [1; 32], &[]);
    first.time = Some((100, 123));
    let first = carrier.driver.as_mut().unwrap().block(first);
    assert_eq!(first["height"], 1);
    assert_eq!(first["time_seconds"], 100);
    assert_eq!(first["time_nanos"], 123);

    // An ordinary failed child is subordinate to this still-live owning signer.
    if bootstrap {
        let failed: std::thread::Result<()> =
            carrier.stage("original-financial-protection", |_| {
                panic!("injected bootstrap protection-stage failure");
            });
        assert!(failed.is_err());
        assert!(carrier.driver.is_some());
    } else {
        let child = std::process::Command::new("/bin/bash")
            .args(["-c", "exit 17"])
            .status()
            .unwrap();
        assert_eq!(child.code(), Some(17));
    }
    let mut second = BlockRequest::new(2, [1; 32], &[]);
    second.time = Some((112, 123));
    let second = carrier.driver.as_mut().unwrap().block(second);
    assert_eq!(second["height"], 2);
    assert_eq!(second["time_seconds"], 112);
    assert_eq!(second["time_nanos"], 123);
    assert_ne!(first["block_hash_hex"], second["block_hash_hex"]);
    // Same carrier Drop owns finish/join, exactly as funded bootstrap cleanup.
    drop(carrier);

    let public_paths = [
        signer_root.join("engine-genesis.json"),
        signer_root.join("blocks/block-1.json"),
        signer_root.join("blocks/commit-1.json"),
        signer_root.join("blocks/block-2.json"),
        signer_root.join("blocks/commit-2.json"),
    ];
    let retained = public_paths.map(|path| (path.clone(), fs::read(path).unwrap()));
    // Capture the actual failed helper's output. Go testing emits Fatal to
    // stdout; Driver::call deliberately discards non-protocol stdout lines.
    // This is the same one fresh restart attempt, with no key load or resume.
    let mut restarted = std::process::Command::new(binary)
        .args([
            "-test.run",
            "^TestS07SignedEvidenceFixture$",
            "-test.v=true",
            "-test.timeout=0",
        ])
        .env("CEC_S07_SIGNED_ROOT", &signer_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = restarted.stdin.as_mut().unwrap();
    serde_json::to_writer(&mut *input, &init).unwrap();
    input.write_all(b"\n").unwrap();
    input.flush().unwrap();
    drop(restarted.stdin.take());
    let refused = restarted.wait_with_output().unwrap();
    assert!(
        !refused.status.success(),
        "nonempty signer root must refuse restart"
    );
    assert!(refused.stdout.len() < 128 * 1024 && refused.stderr.len() < 128 * 1024);
    assert!(
        refused
            .stdout
            .windows(b"S07_ROOT_NOT_FRESH".len())
            .any(|window| window == b"S07_ROOT_NOT_FRESH"),
        "restart must fail at the explicit fresh-root boundary"
    );
    assert!(
        !refused
            .stdout
            .windows(b"S07:".len())
            .any(|window| window == b"S07:"),
        "refused restart must emit no successful fixture response"
    );
    for (path, bytes) in retained {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert!(!root.join("native").exists());
    eprintln!(
        "CEC_W06_W10_S06_PREFLIGHT signer_after_failed_stage=PASS bootstrap_injected={} restart_refused=PASS healthy_carrier_close=PASS monetary_setup=NOT_RUN",
        bootstrap
    );
}
