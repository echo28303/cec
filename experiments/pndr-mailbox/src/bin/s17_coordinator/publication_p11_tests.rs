//! Disposable component checks against the exact externally frozen provider.
//! Run inside a mount-isolated, empty shadow of P11's future run-01 namespace.
use super::{tests::fixture_publication, *};
use std::os::unix::fs::DirBuilderExt;

struct FrozenProviders {
    children: Vec<Child>,
}
impl FrozenProviders {
    fn start(executable: &Path, root: &Path, clock: &Path, serial: u8) -> Result<Self> {
        let mut owned = Self {
            children: Vec::new(),
        };
        for domain in 0..2u8 {
            let mut raw = b"PNDRCURRENTD\x01".to_vec();
            raw.push(2);
            path_blob(&mut raw, root)?;
            path_blob(&mut raw, clock)?;
            raw.push(domain);
            for name in if domain == 0 {
                ["p/sa", "p/ra"]
            } else {
                ["p/sb", "p/rb"]
            } {
                path_blob(&mut raw, &root.join(name))?;
            }
            let plan = root.join(format!("component-provider-{serial}-{domain}.plan"));
            l::write(&plan, &raw)?;
            let capture = |tail: &str| -> Result<File> {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(root.join(format!("component-provider-{serial}-{domain}.{tail}")))
                    .map_err(|_| Error::StorageUnavailable)
            };
            owned.children.push(
                Command::new(executable)
                    .arg("--local-current")
                    .arg(&plan)
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(capture("stdout")?)
                    .stderr(capture("stderr")?)
                    .spawn()
                    .map_err(|_| Error::StorageUnavailable)?,
            );
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        for name in ["sa", "sb", "ra", "rb"] {
            while !root.join("p").join(name).join("m.sock").exists() {
                l::need(Instant::now() < deadline)?;
                owned.check()?;
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        owned.check()?;
        Ok(owned)
    }
    fn check(&mut self) -> Result<()> {
        for child in &mut self.children {
            l::need(
                child
                    .try_wait()
                    .map_err(|_| Error::StorageUnavailable)?
                    .is_none(),
            )?;
        }
        Ok(())
    }
    fn close(mut self) -> Result<()> {
        self.stop()
    }
    fn stop(&mut self) -> Result<()> {
        let mut good = true;
        for child in &mut self.children {
            match child.try_wait() {
                Ok(None) => {
                    // This Child handle owns the process; no PID-file lookup occurs.
                    if unsafe { libc::kill(child.id() as i32, libc::SIGTERM) } != 0 {
                        good = false;
                        let _ = child.kill();
                    }
                }
                Ok(Some(status)) => good &= status.success(),
                Err(_) => {
                    good = false;
                    let _ = child.kill();
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        for child in &mut self.children {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        good &= status.success();
                        break;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => {
                        good = false;
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        self.children.clear();
        l::need(good)
    }
}
impl Drop for FrozenProviders {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn directory(path: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|_| Error::StorageUnavailable)
}

#[test]
#[ignore = "explicit frozen provider SHA and empty mount-isolated P11 component namespace required"]
fn p11_frozen_provider_original_fence_successor_cold_reopen() -> Result<()> {
    let root = Path::new(l::PRIVATE_DPOS_P11);
    pndr_mailbox::private_root(root)?;
    let mounts =
        std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| Error::StorageUnavailable)?;
    l::need(
        mounts
            .lines()
            .any(|line| line.split_ascii_whitespace().nth(4) == root.to_str()),
    )?;
    // The caller must shadow run-01. Never open a final/native or historical run.
    l::need(
        l::read(&root.join("disposable-component-only"), 64)?.as_slice()
            == b"P11_FROZEN_PROVIDER_COMPONENT_ONLY\n",
    )?;
    let entries = std::fs::read_dir(root)
        .map_err(|_| Error::StorageUnavailable)?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(entries.len() == 1 && entries[0].file_name() == "disposable-component-only")?;
    let executable =
        PathBuf::from(std::env::var_os("CEC_PNDR_P11_FROZEN_PROVIDER").ok_or(Error::Denied)?);
    let expected =
        std::env::var("CEC_PNDR_P11_FROZEN_PROVIDER_SHA256").map_err(|_| Error::Denied)?;
    l::need(expected.len() == 64 && expected == hex_id(&immutable_executable_hash(&executable)?))?;
    let clock = root.join("clock");
    l::write(&clock, &100u64.to_be_bytes())?;
    directory(&root.join("p"))?;
    directory(&root.join("w"))?;
    directory(&root.join("w/operator"))?;
    let network = l::random()?;
    let mut original = [7; 160];
    original[..32].copy_from_slice(&network);
    l::write(&root.join("w/operator/original"), &original)?;

    // Exercise the frozen coordinator's normal original Plan parser, stopping
    // at the deliberate wrong archive identity before enrollment or service IO.
    let mut plan = b"PNDRCURRENTD\x01".to_vec();
    plan.push(1);
    path_blob(&mut plan, root)?;
    path_blob(&mut plan, &clock)?;
    path_blob(&mut plan, &executable)?;
    plan.extend([1; 32]);
    for tail in [
        "original",
        "recovery-backend",
        "receive-key.cipher",
        "change-key.cipher",
    ] {
        path_blob(&mut plan, &root.join("w/operator").join(tail))?;
    }
    let probe = root.join("original-plan-probe");
    l::write(&probe, &plan)?;
    let output = Command::new(&executable)
        .arg("--local-current")
        .arg(&probe)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(
        !output.status.success()
            && output.stdout.is_empty()
            && String::from_utf8_lossy(&output.stderr)
                .contains("CURRENT_LOCAL_STARTUP_FAIL stage=ARCHIVE_PIN"),
    )?;
    // Same-length wrong owner is refused by Plan before any worker dispatch.
    let mut wrong = plan.clone();
    let owner = b"w/operator/original";
    let at = wrong
        .windows(owner.len())
        .position(|bytes| bytes == owner)
        .ok_or(Error::Invalid)?;
    wrong[at + 2] = b'x';
    let wrong_path = root.join("wrong-owner-plan-probe");
    l::write(&wrong_path, &wrong)?;
    let output = Command::new(&executable)
        .arg("--local-current")
        .arg(&wrong_path)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(
        !output.status.success()
            && output.stdout.is_empty()
            && String::from_utf8_lossy(&output.stderr)
                .contains("CURRENT_LOCAL_STARTUP_FAIL stage=PLAN")
            && !String::from_utf8_lossy(&output.stderr).contains("stage=ARCHIVE_PIN"),
    )?;

    let session = l::random()?;
    let seeds = [l::random()?, l::random()?];
    let make = |name: &str, domain: usize, delivery: bool| {
        l::provision_s18_capacity_domain(
            &root.join("p").join(name),
            network,
            session,
            &clock,
            &seeds[domain],
            delivery,
            w::Capacity::DposI5LocalV1,
        )
    };
    let a = make("sa", 0, false)?;
    let b = make("sb", 1, false)?;
    let _ra = make("ra", 0, true)?;
    let _rb = make("rb", 1, true)?;
    let pair = pair(original, &a, &b, &Metrics::default());
    for (domain, provider) in [&a.root, &b.root].into_iter().enumerate() {
        Store::open_with_clock(
            provider,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?
        .enroll_publication(&pair, domain as u8, [0; 32])?;
    }
    let mut owner = coordinator(
        pair,
        [service(a), service(b)],
        root.join("p/send"),
        root.join("w/operator/original"),
        clock.clone(),
    );
    owner.private_dir(&owner.work)?;
    let old_writer = owner
        .services
        .each_ref()
        .map(|service| service.writer.as_ref().unwrap().bytes().to_vec());
    let servers = FrozenProviders::start(&executable, root, &clock, 1)?;
    let first = w::NativeBinding {
        parent: [0; 32],
        head: [1; 32],
        private_manifest: [2; 32],
        public_record: [3; 32],
        command: [4; 32],
        command_kind: 3,
        archive_digest: [5; 32],
        archive_length: 1,
    };
    let initial = fixture_publication(
        &owner,
        &owner.work.join("original"),
        first.clone(),
        None,
        false,
    )?;
    let mut fenced = first.clone();
    fenced.parent = first.head;
    let fence = fixture_publication(
        &owner,
        &owner.work.join("fence"),
        fenced,
        Some(&initial.statement),
        true,
    )?;
    let proof = certificate(&owner.pair, &fence)?;
    owner.install_writer(&proof)?;
    let successor = w::NativeBinding {
        parent: first.head,
        head: [6; 32],
        private_manifest: [7; 32],
        command: [8; 32],
        command_kind: 1,
        ..first.clone()
    };
    owner.private_dir(&owner.work.join("successor-parent"))?;
    l::need(
        checked_native_parent(&owner, &owner.work.join("successor-parent"), &successor)?.is_some(),
    )?;
    let published = fixture_publication(
        &owner,
        &owner.work.join("successor"),
        successor.clone(),
        Some(&fence.statement),
        false,
    )?;
    l::need(owner.current()?.encode()? == published.encode()?)?;
    let retained = owner
        .services
        .each_ref()
        .map(|service| service.writer.as_ref().unwrap().bytes().to_vec());
    l::need(retained != old_writer)?;
    servers.close()?;
    for name in ["sa", "sb", "ra", "rb"] {
        l::need(!root.join("p").join(name).join("m.sock").exists())?;
    }
    let servers = FrozenProviders::start(&executable, root, &clock, 2)?;
    l::need(owner.current()?.encode()? == published.encode()?)?;
    let next = w::NativeBinding {
        parent: successor.head,
        head: [9; 32],
        private_manifest: [10; 32],
        command: [11; 32],
        ..successor
    };
    owner.private_dir(&owner.work.join("next-parent"))?;
    l::need(checked_native_parent(&owner, &owner.work.join("next-parent"), &next)?.is_some())?;
    let continued = fixture_publication(
        &owner,
        &owner.work.join("next"),
        next,
        Some(&published.statement),
        false,
    )?;
    certificate(&owner.pair, &continued)?;
    l::need(
        owner.current()?.encode()? == continued.encode()?
            && continued.statement.generation == fence.statement.generation + 1
            && continued.statement.session == fence.statement.next_session
            && owner
                .services
                .each_ref()
                .map(|service| service.writer.as_ref().unwrap().bytes().to_vec())
                == retained,
    )?;
    servers.close()?;
    for name in ["sa", "sb", "ra", "rb"] {
        Store::open_with_clock(
            &root.join("p").join(name),
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?
        .audit()?;
    }
    // No private protocol rows or credentials are printed or exported.
    eprintln!(
        "P11_FROZEN_PROVIDER_COMPONENT=PASS original_plan_namespace=true wrong_owner_refused=true original_publish=true genuine_fence=true successor_publish=true cold_provider_reopen=true next_same_successor_publish=true retained_grants=true"
    );
    Ok(())
}
