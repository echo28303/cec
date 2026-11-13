//! No-funded closed-route S09 worker preflight. The launcher exposes exactly one selected
//! fixture route on throwaway tmpfs; no genesis, vault or chain is opened here.
use crate::{
    protected_worker::OriginalBackendCredential,
    wallet_store::pndr_recovery::{Original, PinnedArchiveWorker},
    wallet_w04_w05_s01b_native::selected_roles,
};
use cec_core::pndr_wallet_w06_s09_binding as binding;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

fn selected_route() -> binding::Route {
    let root = std::env::var_os("CEC_S09_ROOT").expect("selected exact S09 root");
    binding::for_root(Path::new(&root)).expect("exact closed S09 preflight route")
}
fn selected_schema(_: binding::Route) -> &'static str {
    "cec-wallet-w06-w10-s09-artifacts-v1"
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
        std::env::var("CEC_W06_W10_S09_PREFLIGHT").as_deref(),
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
        binding::operation_destination(route.import_root, [0x71; 32], 2).unwrap(),
        binding::operation_destination(route.return_root, [0x72; 32], 3).unwrap(),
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
        "CEC_W06_W10_S09_PREFLIGHT guarded_authorities=5 enrollment=PASS recovery_public=PASS translated_subprocess_crypto=PASS coordinator_bootstrap=NOT_RUN monetary_setup=NOT_RUN"
    );
}

#[test]
#[ignore = "selected frozen S09 coordinator and archive on disposable isolated tmpfs"]
fn actual_coordinator_bootstrap_preflight() {
    use sha2::{Digest, Sha256};
    use std::{
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    assert_eq!(
        std::env::var("CEC_W06_W10_S09_PREFLIGHT").as_deref(),
        Ok("1")
    );
    let route = selected_route();
    let root = Path::new(route.root);
    crate::protected_worker::require_tmpfs(root).unwrap();
    assert!(
        !root.join("native").exists()
            && !root.join("a/vault").exists()
            && !root.join("c/vault").exists()
    );
    let roles = selected_roles(selected_schema(route));
    let archive = roles["archive"].archive();
    let write = |path: &Path, raw: &[u8]| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(raw).unwrap();
        file.sync_all().unwrap();
    };
    let mut original = Original([0; 160]);
    for (index, field) in original.0.chunks_mut(32).enumerate() {
        field.fill(index as u8 + 1);
    }
    let authority = Path::new(route.owner);
    private_directory(authority, root);
    let worker =
        PinnedArchiveWorker::pin_protected(&archive.path, archive.sha256, authority).unwrap();
    let candidate = worker
        .enroll_protected_original(&original, authority)
        .unwrap();
    let staging = root.join("w/p");
    private_directory(&staging, root);
    write(&staging.join("original"), &original.0);
    write(&staging.join("recovery-backend"), candidate.custody_bytes());
    // The coordinator owns these opaque encrypted delivery objects. Their
    // payment semantics are not selected; no financial wallet or chain exists.
    write(&staging.join("receive-key.cipher"), &[0x41; 96]);
    write(&staging.join("change-key.cipher"), &[0x42; 96]);
    for name in ["clock", "funding-origin"] {
        write(&root.join(name), &112u64.to_be_bytes());
    }
    private_directory(&root.join("native"), root);
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x39; 32])
        .verifying_key()
        .to_bytes();
    write(&root.join("native/s09-dispatch-key"), &key);
    fs::set_permissions(
        root.join("native/s09-dispatch-key"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(1);
    for path in [root, &root.join("clock"), &archive.path] {
        let bytes = path.as_os_str().as_encoded_bytes();
        plan.extend((bytes.len() as u32).to_be_bytes());
        plan.extend(bytes);
    }
    plan.extend(archive.sha256);
    plan.extend([1, 0]);
    write(&root.join("services.plan"), &plan);
    let role = &roles["coordinator"];
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(&role.path).unwrap())),
        role.sha256_hex
    );
    let stdout = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("coordinator-preflight.stdout"))
        .unwrap();
    let stderr = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("coordinator-preflight.stderr"))
        .unwrap();
    let mut child = Command::new(&role.path)
        .arg("--local-current")
        .arg(root.join("services.plan"))
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(180);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        while !root.join("p/c.sock").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "coordinator bootstrap failed; private subprocess diagnostics retained"
            );
            assert!(
                Instant::now() < deadline,
                "coordinator bootstrap exceeded original setup ceiling"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let enrollment = fs::read(root.join("catalog-provider-enrollment")).unwrap();
        assert!(enrollment.starts_with(b"PNDRW09CATS\x01"));
        let kit = fs::read(root.join("p/original-recovery-kit")).unwrap();
        assert!(!kit.is_empty() && kit.len() <= 16384);
        assert_eq!(
            fs::read(root.join("p/original-kit-binding")).unwrap(),
            Sha256::digest(&kit).as_slice()
        );
        for service in ["sa", "sb", "ra", "rb"] {
            assert!(root.join("p").join(service).join("m.sock").exists());
        }
        let capacity = cec_core::pndr_publication::Capacity::DposI5LocalV1;
        let enrollment = fs::read(root.join("p/enrollment")).unwrap();
        let enrollment = enrollment.strip_prefix(b"PNDRS17EN\x01").unwrap();
        let pair_length = u32::from_be_bytes(enrollment[..4].try_into().unwrap()) as usize;
        let pair =
            cec_core::pndr_publication::Pair::parse_any(&enrollment[4..4 + pair_length]).unwrap();
        assert_eq!(pair.original, original.0);
        let blob = |target: &mut Vec<u8>, bytes: &[u8]| {
            target.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
            target.extend(bytes);
        };
        // Native semantics are explicitly synthetic DATA in this component.
        // Real archive crypto and signed provider publication establish a
        // control that the actual recovery rebind must decrypt again.
        let data =
            b"S09 disposable coordinator synthetic native DATA; no financial wallet or chain";
        let data_hash: cec_core::Id = Sha256::digest(data).into();
        let mut descriptor = b"P4-JOINT-DATA-v2\0".to_vec();
        descriptor.extend(original.0);
        descriptor.extend(1u64.to_be_bytes());
        descriptor.extend([0x61; 32]);
        blob(&mut descriptor, b"synthetic-selected-head");
        blob(&mut descriptor, b"synthetic-identity");
        descriptor.extend([0x62; 32]);
        descriptor.extend([0x63; 32]);
        descriptor.extend(data_hash);
        descriptor.extend(0u64.to_be_bytes());
        descriptor.extend((data.len() as u64).to_be_bytes());
        let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
        command.extend([0; 32]);
        command.extend([0x64; 32]);
        command.extend([0x65; 32]);
        command.push(3);
        let native = cec_core::pndr_publication::NativeBinding {
            parent: [0; 32],
            head: [0x66; 32],
            private_manifest: [0x64; 32],
            public_record: [0x65; 32],
            command: Sha256::digest(command).into(),
            command_kind: 3,
            archive_digest: data_hash,
            archive_length: data.len() as u64,
        };
        let mut publication = native.encode().to_vec();
        blob(&mut publication, &descriptor);
        publication.extend((data.len() as u64).to_be_bytes());
        publication.extend(data);
        let endpoint = root.join("p/c.sock");
        let request = |operation, body: &[u8]| {
            crate::pndr_send_protection::coordinator_request_for_capacity(
                &endpoint, operation, body, capacity,
            )
        };
        let publication = request(3, &publication).expect("real synthetic-DATA publication failed");
        let current = crate::pndr_owner_restore::committed(&publication, &pair).unwrap();
        assert_eq!(
            current.statement().kind,
            cec_core::pndr_publication::PUBLISH
        );
        let before = request(2, &[]).unwrap();
        assert_eq!(before, publication);
        let rebind_body = |original: &[u8]| {
            let mut body = b"PNDRW09REBIND\x01".to_vec();
            for value in [original, candidate.custody_bytes(), kit.as_slice()] {
                blob(&mut body, value);
            }
            body
        };
        assert!(!root.join("p/restore-inputs").exists());
        let mut foreign = original.0;
        foreign[0] ^= 1;
        assert!(request(36, &rebind_body(&foreign)).is_err());
        assert!(!root.join("p/restore-inputs").exists());
        assert_eq!(request(2, &[]).unwrap(), before);
        assert_eq!(
            request(36, &rebind_body(&original.0)).unwrap(),
            b"PNDRS26REBIND\x01"
        );
        let fence = request(33, &[]).expect("real initial recovery FENCE failed");
        let proof = crate::pndr_owner_restore::committed(&fence, &pair).unwrap();
        assert_eq!(proof.statement().kind, cec_core::pndr_publication::FENCE);
        assert_eq!(proof.statement().generation, current.statement().generation);
        assert_eq!(
            proof.statement().native.head,
            current.statement().native.head
        );
        // Same singleton recovery request reopens the original signed decision.
        assert_eq!(request(33, &[]).unwrap(), fence);
        assert_eq!(request(2, &[]).unwrap(), fence);
        assert!(!root.join("p/send/active-device-fence").exists());
    }));
    // Same child owns its provider children; TERM is its normal healthy close.
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let cleanup = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= cleanup {
            child.kill().unwrap();
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "coordinator cleanup failed; original private diagnostics retained"
    );
    assert!(!root.join("p/c.sock").exists());
    for service in ["sa", "sb", "ra", "rb"] {
        assert!(!root.join("p").join(service).join("m.sock").exists());
    }
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
    assert!(!root.join("a/vault/CURRENT").exists() && !root.join("c/vault").exists());
    eprintln!(
        "CEC_W06_W10_S09_COORDINATOR_PREFLIGHT staged_setup=PASS protected_provider_bootstrap=PASS catalog_export=PASS synthetic_native_publications=1 initial_recovery_fences=1 recovery_requests=2 exact_recovery_replay=PASS crossed_original_rebind=REFUSED healthy_close=PASS chain=NOT_RUN financial_wallet=NOT_RUN"
    );
}
