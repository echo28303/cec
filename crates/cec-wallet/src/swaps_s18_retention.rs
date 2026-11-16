//! Stopped fixture service preservation under Alice's existing protected record
//! custody. Continuations restore the exact stopped fixture files; native
//! service readers still own journal authentication before any effect.
use super::swaps_s09_resident::{
    SERVICE_RETENTION_BYTES, archive_service_data, protected_name, service_inventory,
    verify_service_archive,
};
use super::*;
use crate::native_session::NativeWallet;
use crate::protected_setup::SelectedOwner;
use age::secrecy::ExposeSecret;

fn folder(run: &Run) -> PathBuf {
    run.root.join("service-retention")
}
fn key(run: &Run) -> PathBuf {
    run.owner(0).join("service-retention-key-s18")
}
fn sources(run: &Run, n: usize) -> [PathBuf; 3] {
    [
        run.endpoint(n),
        run.root.join("service-inputs/w").join(protected_name(n)),
        run.root.join("public-contacts").join(protected_name(n)),
    ]
}
fn suffix(sequence: u64) -> String {
    if sequence == 0 {
        String::new()
    } else {
        format!("-{sequence}")
    }
}
fn sequence(name: &str, required: bool) -> Check<u64> {
    match std::env::var(name) {
        Ok(raw) => parse_sequence(&raw),
        Err(std::env::VarError::NotPresent) if !required => Ok(0),
        _ => Err("S18_SERVICE_SEQUENCE_REQUIRED".into()),
    }
}
fn parse_sequence(raw: &str) -> Check<u64> {
    let value = raw.parse::<u64>().map_err(|_| "S18_SERVICE_SEQUENCE")?;
    need(value.to_string() == raw, "S18_SERVICE_SEQUENCE")?;
    Ok(value)
}
fn complete_path(run: &Run, sequence: u64) -> PathBuf {
    run.root
        .join(format!("retained-services{}.json", suffix(sequence)))
}
fn restore_path(run: &Run, sequence: u64) -> PathBuf {
    folder(run).join(format!("s18-restored-{sequence}.json"))
}
fn archive(run: &Run, n: usize, sequence: u64) -> PathBuf {
    run.owner(0).join(format!(
        "service-retention-s18-{}{}.age",
        protected_name(n),
        suffix(sequence)
    ))
}
fn receipt(run: &Run, n: usize, sequence: u64) -> PathBuf {
    run.owner(0).join(format!(
        "service-retention-s18-{}{}.json",
        protected_name(n),
        suffix(sequence)
    ))
}
fn identity(raw: &[u8]) -> Check<age::x25519::Identity> {
    ck(
        std::str::from_utf8(raw)
            .map_err(|_| ())
            .and_then(|s| s.parse().map_err(|_| ())),
        "S18_SERVICE_RETENTION_KEY_FORMAT",
    )
}
fn now_ns() -> Check<u64> {
    let mut clock: libc::timespec = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } == 0
            && clock.tv_sec >= 0
            && clock.tv_nsec >= 0,
        "S18_SERVICE_RETENTION_CLOCK",
    )?;
    u64::try_from((clock.tv_sec as u128) * 1_000_000_000 + clock.tv_nsec as u128)
        .map_err(|_| "S18_SERVICE_RETENTION_CLOCK".into())
}
fn parent(run: &Run, stopped_cleanup: bool) -> Check<(String, Instant, Value)> {
    need(run.swaps_s18_journey(), "S18_SERVICE_RETENTION_EXACT_SCOPE")?;
    let selected = super::swaps_s18::operational_window(&run.root)?;
    let original_start = selected.parent["started_monotonic_ns"]
        .as_u64()
        .ok_or("S18_SERVICE_RETENTION_PARENT_START")?;
    let original_end = selected.parent["deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S18_SERVICE_RETENTION_PARENT_END")?;
    let end = selected.end;
    let now = now_ns()?;
    need(
        now >= selected.start,
        "S18_SERVICE_RETENTION_WINDOW_NOT_STARTED",
    )?;
    let phase = std::env::var("CEC_NAM_PHASE_DEADLINE_NS")
        .map_err(|_| "S18_SERVICE_RETENTION_PHASE")?
        .parse::<u64>()
        .map_err(|_| "S18_SERVICE_RETENTION_PHASE")?;
    let late = now >= end;
    let effective = if late {
        // Only this stopped, offline preservation selector receives the owner's
        // finite cleanup reserve after expiry. Financial actors keep their
        // original unextended guards and can never use this bound.
        need(
            stopped_cleanup
                && phase
                    .checked_sub(now)
                    .is_some_and(|left| left > 0 && left <= 300_000_000_000),
            "S18_SERVICE_RETENTION_FINITE_STOPPED_CLEANUP_ONLY",
        )?;
        phase
    } else {
        end.min(phase)
    };
    let left = effective
        .checked_sub(now)
        .filter(|left| *left > 0 && *left <= 28_800_000_000_000)
        .ok_or("S18_SERVICE_RETENTION_PARENT_EXPIRED")?;
    let deadline = Instant::now() + Duration::from_nanos(left);
    Ok((
        selected.parent_sha256,
        deadline.min(fees::phase_deadline()?),
        json!({
        "original_started_monotonic_ns":original_start,"original_deadline_monotonic_ns":original_end,
        "operational_started_monotonic_ns":selected.start,"operational_deadline_monotonic_ns":end,
        "operational_window_sha256":selected.window_sha256,"operational_window":selected.window,
        "cleanup_started_monotonic_ns":now,"cleanup_deadline_monotonic_ns":effective,
        "started_after_original_deadline":now>=original_end,"started_after_operational_deadline":late,"late_cleanup_maximum_seconds":300,
        "financial_actor_started":false,"financial_authority":false}),
    ))
}
fn plan(run: &Run, recipient: &age::x25519::Recipient, parent_sha256: &str) -> Value {
    json!({"schema":"cec-swaps-s18-service-retention-plan-v1","root":run.root,
        "custodian":"alice","key_record":key(run),"recipient":recipient.to_string(),
        "controller_parent_sha256":parent_sha256,"source_and_archive_budget_bytes_per_owner":SERVICE_RETENTION_BYTES,
        "owners":(0..4).map(|n|json!({"owner":(["alice","bob","carol","validator3"][n]),
            "namespace":protected_name(n),"sources":sources(run,n),"archive":archive(run,n,0),"receipt":receipt(run,n,0)})).collect::<Vec<_>>(),
        "scope":"STOPPED_FIXTURE_SERVICES_ONLY_NO_RESTORE_CLAIM"})
}

pub(super) fn prepare(
    run: &Run,
    n: usize,
    wallet: &NativeWallet,
    session: &crate::interactive_authority::Session,
) -> Check<Value> {
    need(
        n == 0 && run.swaps_s18_journey(),
        "S18_ALICE_RETENTION_CUSTODY_REQUIRED",
    )?;
    let selected = ck(
        wallet.selected(session),
        "S18_RETENTION_CURRENT_SELECTED_ALICE",
    )?;
    prepare_selected(run, selected)
}

/// Authenticate only Alice's local protected custody, before any fixture
/// service is bootstrapped. No current-owner actor or provider is opened.
pub(super) fn prepare_offline(run: &Run) -> Check {
    need(
        run.swaps_s18_journey(),
        "S18_ALICE_RETENTION_CUSTODY_REQUIRED",
    )?;
    let created: Value = ck(
        serde_json::from_slice(&read(&run.root.join("create-result.json"), 16384)?),
        "S18_RETENTION_CREATED_OWNERS",
    )?;
    need(
        created == json!({"status":"PASS","owners":4,"authenticated_genesis":true}),
        "S18_RETENTION_ALL_FOUR_OWNERS_CREATED",
    )?;
    run.s09_with_selected(0, |selected, _| prepare_selected(run, selected).map(|_| ()))
}

fn prepare_selected(run: &Run, selected: &SelectedOwner) -> Check<Value> {
    need(
        run.swaps_s18_journey(),
        "S18_ALICE_RETENTION_CUSTODY_REQUIRED",
    )?;
    let (parent_sha256, _, _) = parent(run, false)?;
    need(
        selected.directory() == run.owner(0),
        "S18_RETENTION_EXACT_ALICE_ACCOUNT",
    )?;
    let path = key(run);
    let present = ck(selected.has_record(&path), "S18_RETENTION_KEY_STATE")?;
    if !present {
        need(
            !folder(run).join("s18-plan.json").exists(),
            "S18_RETENTION_ORIGINAL_KEY_REQUIRED",
        )?;
        let identity = age::x25519::Identity::generate();
        ck(
            selected.retain(&path, identity.to_string().expose_secret().as_bytes(), 256),
            "S18_RETENTION_KEY_PROTECTED_DURABLE",
        )?;
    }
    let raw = ck(
        selected.read(&path, 256),
        "S18_RETENTION_KEY_PROTECTED_READBACK",
    )?;
    let identity = identity(&raw)?;
    new_dir(&folder(run))?;
    let record = plan(run, &identity.to_public(), &parent_sha256);
    save(&folder(run).join("s18-plan.json"), &record)?;
    Ok(
        json!({"prepared":true,"custodian":"alice","plan":folder(run).join("s18-plan.json"),
        "encrypted_service_sets":4,"archive_secret_exported":false}),
    )
}

pub(super) fn retain(run: &Run) -> Check {
    // Socket closure plus unchanged stopped inventories complements the owning
    // supervisor's process joins. Never reopen or authenticate source Bob.
    for n in 0..4 {
        let original = run
            .root
            .join("w")
            .join(protected_name(n))
            .join("account/owner.sock");
        need(
            UnixStream::connect(original).is_err(),
            "S18_RETENTION_ORIGINAL_OWNER_NOT_STOPPED",
        )?;
    }
    need(
        UnixStream::connect(ck(
            crate::protected_recovered_owner::recovered_socket(&run.s18_restored_owner()),
            "S18_RETENTION_RECOVERED_SOCKET_SCOPE",
        )?)
        .is_err(),
        "S18_RETENTION_RECOVERED_OWNER_NOT_STOPPED",
    )?;
    let cycle = sequence("CEC_SWAPS_S18_RETENTION_SEQUENCE", false)?;
    let cycle_suffix = suffix(cycle);
    let restored = if cycle > 0 {
        let restored: Value = ck(
            serde_json::from_slice(&read(&restore_path(run, cycle), 1024 * 1024)?),
            "S18_RETENTION_RESTORED_CYCLE",
        )?;
        need(
            restored["target_sequence"] == cycle && restored["all_four_published"] == true,
            "S18_RETENTION_RESTORED_CYCLE",
        )?;
        Some(restored)
    } else {
        None
    };
    let (parent_sha256, deadline, mut cleanup) = parent(run, true)?;
    save(
        &folder(run).join(format!("s18-cleanup-start{cycle_suffix}.json")),
        &json!({"schema":"cec-swaps-s18-offline-retention-cleanup-v1",
        "controller_parent_sha256":parent_sha256,"clock":cleanup,"all_native_owners_stopped":true}),
    )?;
    let saved: Value = ck(
        serde_json::from_slice(&read(&folder(run).join("s18-plan.json"), 65536)?),
        "S18_RETENTION_PREPARED_PLAN",
    )?;
    need(
        !folder(run)
            .join(format!("s18-verified{cycle_suffix}.json"))
            .exists()
            && !complete_path(run, cycle).exists(),
        "S18_SERVICE_RETENTION_ALREADY_COMPLETE",
    )?;
    // This original Alice read authenticates local Catalog/account custody; it
    // starts no financial actor and performs no provider or source-Bob opening.
    run.s09_with_selected(0,|selected,_| {
        let raw=ck(selected.read(&key(run),256),"S18_RETENTION_STORED_ALICE_ARCHIVE_IDENTITY")?;
        let identity=identity(&raw)?;
        need(saved==plan(run,&identity.to_public(),&parent_sha256),"S18_RETENTION_EXACT_PREPARED_PLAN")?;
        let mut rows=Vec::new();
        for n in 0..4 {
            need(Instant::now()<deadline,"S18_SERVICE_RETENTION_ORIGINAL_DEADLINE")?;
            let sources=sources(run,n);
            for source in &sources {ck(setup::private_directory(source),"S18_RETENTION_PRIVATE_SOURCE")?;}
            let inventory=service_inventory(&run.root,&sources)?;
            let output=archive(run,n,cycle);let report=receipt(run,n,cycle);
            need(!output.exists() && !report.exists(),"S18_RETENTION_REFUSES_OVERWRITE")?;
            let archived=archive_service_data(&run.root,&sources,&inventory,&identity.to_public(),&output,Some(deadline))?;
            let verified=verify_service_archive(&run.root,&output,&archived,&identity,deadline)?;
            let row=json!({"schema":"cec-swaps-s18-service-retention-receipt-v1","owner":(["alice","bob","carol","validator3"][n]),
                "sources":sources,"inventory":inventory,"archive":output,"key_record":key(run),"custodian":"alice",
                "plaintext_tar_bytes":archived["plaintext_tar_bytes"],"archive_bytes":archived["archive_bytes"],"archive_sha256":archived["archive_sha256"],
                "verification":verified,"scope":"STOPPED_FIXTURE_SERVICE_PRESERVATION_ONLY_RESTORE_NOT_DEMONSTRATED"});
            save(&report,&row)?;rows.push(row);
        }
        need(Instant::now()<deadline,"S18_SERVICE_RETENTION_ORIGINAL_DEADLINE")?;
        let finished=now_ns()?;
        cleanup["cleanup_finished_monotonic_ns"]=finished.into();
        let overrun=finished.saturating_sub(cleanup["operational_deadline_monotonic_ns"].as_u64().ok_or("S18_SERVICE_RETENTION_OPERATIONAL_END")?);
        cleanup["overrun_ns"]=overrun.into();
        cleanup["original_parent_overrun_ns"]=finished.saturating_sub(cleanup["original_deadline_monotonic_ns"].as_u64().ok_or("S18_SERVICE_RETENTION_ORIGINAL_END")?).into();
        let complete=json!({"schema":"cec-swaps-s18-retained-services-v1","owners":rows,"custodian":"alice",
            "root":run.root,"retention_sequence":cycle,"restored_from":restored,
            "source_and_archive_budget_bytes_per_owner":SERVICE_RETENTION_BYTES,"controller_parent_sha256":parent_sha256,
            "authenticated_eof_and_tar_structure_verified":true,"cleanup":cleanup,"scope":"STOPPED_PRIVATE_FIXTURE_SERVICE_DATA_ONLY_NO_RESTORE_CLAIM"});
        save(&complete_path(run,cycle),&complete)?;
        save(&folder(run).join(format!("s18-verified{cycle_suffix}.json")),&complete)
    })
}

struct RestoreTar(std::process::Child);
impl Drop for RestoreTar {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
struct RestoreReader {
    file: std::fs::File,
    digest: Arc<Mutex<(Sha256, u64)>>,
    deadline: Instant,
}
impl Read for RestoreReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::other("S18_SERVICE_RESTORE_DEADLINE"));
        }
        let count = self.file.read(bytes)?;
        let mut state = self
            .digest
            .lock()
            .map_err(|_| std::io::Error::other("S18_SERVICE_RESTORE_DIGEST"))?;
        if state.1.saturating_add(count as u64) > SERVICE_RETENTION_BYTES {
            return Err(std::io::Error::other("S18_SERVICE_RESTORE_LIMIT"));
        }
        state.0.update(&bytes[..count]);
        state.1 += count as u64;
        Ok(count)
    }
}
struct RestoreStage(PathBuf);
impl Drop for RestoreStage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn relative_sources(run: &Run, n: usize) -> Check<[PathBuf; 3]> {
    sources(run, n)
        .map(|source| {
            source
                .strip_prefix(&run.root)
                .map(Path::to_path_buf)
                .map_err(|_| "S18_SERVICE_RESTORE_SOURCE_SCOPE".to_owned())
        })
        .into_iter()
        .collect::<Check<Vec<_>>>()?
        .try_into()
        .map_err(|_| "S18_SERVICE_RESTORE_SOURCE_SCOPE".into())
}
fn safe_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
}
fn projection(
    inventory: &Value,
    roots: &[PathBuf; 3],
) -> Check<std::collections::BTreeMap<PathBuf, Value>> {
    let entries = inventory["entries"]
        .as_array()
        .ok_or("S18_SERVICE_RESTORE_INVENTORY")?;
    need(entries.len() <= 100_000, "S18_SERVICE_RESTORE_ENTRY_LIMIT")?;
    let mut output = std::collections::BTreeMap::new();
    for entry in entries {
        let path = PathBuf::from(
            entry["path"]
                .as_str()
                .ok_or("S18_SERVICE_RESTORE_ENTRY_PATH")?,
        );
        need(
            safe_relative(&path) && roots.iter().any(|root| path.starts_with(root)),
            "S18_SERVICE_RESTORE_ENTRY_SCOPE",
        )?;
        let kind = entry["kind"]
            .as_str()
            .ok_or("S18_SERVICE_RESTORE_ENTRY_KIND")?;
        need(
            matches!(kind, "file" | "directory" | "stopped_socket_not_archived"),
            "S18_SERVICE_RESTORE_ENTRY_KIND",
        )?;
        if kind == "stopped_socket_not_archived" {
            continue;
        }
        need(
            entry["mode"].as_u64().is_some()
                && (kind != "file" || entry["bytes"].as_u64().is_some()),
            "S18_SERVICE_RESTORE_ENTRY_METADATA",
        )?;
        let row = json!({"kind":kind,"mode":entry["mode"],"bytes":if kind=="file" {entry["bytes"].clone()} else {Value::Null}});
        need(
            output.insert(path, row).is_none(),
            "S18_SERVICE_RESTORE_DUPLICATE_PATH",
        )?;
    }
    for root in roots {
        need(
            output
                .get(root)
                .is_some_and(|row| row["kind"] == "directory"),
            "S18_SERVICE_RESTORE_ROOT_DIRECTORY",
        )?;
    }
    Ok(output)
}
fn empty_destinations(run: &Run) -> Check {
    empty_service_layout(&run.root, (0..4).flat_map(|n| sources(run, n)))
}
fn empty_service_layout(root: &Path, destinations: impl IntoIterator<Item = PathBuf>) -> Check {
    // The controller mounts these two top-level tmpfs directories, but a fresh
    // mount has no service-inputs/w parent. Create that single owned parent only
    // after authenticating the existing mount boundaries.
    for top in [root.join("service-inputs"), root.join("public-contacts")] {
        ck(
            setup::private_directory(&top),
            "S18_SERVICE_RESTORE_PRIVATE_MOUNT",
        )?;
        ck(
            crate::protected_worker::require_tmpfs(&top),
            "S18_SERVICE_RESTORE_TMPFS_REQUIRED",
        )?;
    }
    new_dir(&root.join("service-inputs/w"))?;
    for source in destinations {
        new_dir(&source)?;
        ck(
            setup::private_directory(&source),
            "S18_SERVICE_RESTORE_PRIVATE_DESTINATION",
        )?;
        ck(
            crate::protected_worker::require_tmpfs(&source),
            "S18_SERVICE_RESTORE_TMPFS_REQUIRED",
        )?;
        need(
            source.canonicalize().ok().as_deref() == Some(source.as_path()),
            "S18_SERVICE_RESTORE_CANONICAL_DESTINATION",
        )?;
        need(
            ck(
                std::fs::read_dir(&source),
                "S18_SERVICE_RESTORE_EMPTY_DESTINATION",
            )?
            .next()
            .is_none(),
            "S18_SERVICE_RESTORE_REFUSES_EXISTING_DATA",
        )?;
    }
    Ok(())
}
fn staging_scope(stage: &Path, roots: &[PathBuf; 3]) -> Check {
    let mut pending = vec![(stage.to_path_buf(), 0usize)];
    let mut count = 0usize;
    while let Some((path, depth)) = pending.pop() {
        count += 1;
        need(
            count <= 100_000 && depth <= 64,
            "S18_SERVICE_RESTORE_STAGING_LIMIT",
        )?;
        let metadata = ck(
            std::fs::symlink_metadata(&path),
            "S18_SERVICE_RESTORE_STAGING_METADATA",
        )?;
        need(
            metadata.is_dir() || metadata.is_file(),
            "S18_SERVICE_RESTORE_STAGING_FILE_KIND",
        )?;
        let relative = path
            .strip_prefix(stage)
            .map_err(|_| "S18_SERVICE_RESTORE_STAGING_SCOPE")?;
        need(
            roots.iter().any(|root| {
                relative.starts_with(root) || (metadata.is_dir() && root.starts_with(relative))
            }),
            "S18_SERVICE_RESTORE_STAGING_SCOPE",
        )?;
        if metadata.is_dir() {
            for entry in ck(
                std::fs::read_dir(path),
                "S18_SERVICE_RESTORE_STAGING_DIRECTORY",
            )? {
                pending.push((
                    ck(entry, "S18_SERVICE_RESTORE_STAGING_ENTRY")?.path(),
                    depth + 1,
                ));
            }
        }
    }
    Ok(())
}
fn extract_archive(
    root: &Path,
    input: &Path,
    relative: &[PathBuf; 3],
    row: &Value,
    identity: &age::x25519::Identity,
    stage: &Path,
    deadline: Instant,
) -> Check<Value> {
    use std::{
        fs::OpenOptions,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        process::{Command, Stdio},
    };
    let file = ck(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&input),
        "S18_SERVICE_RESTORE_ARCHIVE_OPEN",
    )?;
    let before = ck(file.metadata(), "S18_SERVICE_RESTORE_ARCHIVE_METADATA")?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o600
            && before.nlink() == 1
            && before.len() <= SERVICE_RETENTION_BYTES
            && row["archive_bytes"] == before.len(),
        "S18_SERVICE_RESTORE_ARCHIVE_IDENTITY",
    )?;
    let check = ck(file.try_clone(), "S18_SERVICE_RESTORE_ARCHIVE_HANDLE")?;
    let digest = Arc::new(Mutex::new((Sha256::new(), 0u64)));
    let decryptor = ck(
        age::Decryptor::new(RestoreReader {
            file,
            digest: digest.clone(),
            deadline,
        }),
        "S18_SERVICE_RESTORE_AGE_HEADER",
    )?;
    let mut plain = ck(
        decryptor.decrypt(std::iter::once(identity as &dyn age::Identity)),
        "S18_SERVICE_RESTORE_ORIGINAL_ALICE_KEY",
    )?;
    // Only the private staging mount is writable. Nothing reaches the original
    // paths before all four streams reach authenticated EOF and exact inventory.
    let mut command = Command::new("/usr/bin/bwrap");
    command
        .args([
            "--ro-bind",
            "/",
            "/",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--bind",
        ])
        .arg(stage)
        .arg(root)
        .args([
            "--",
            "/usr/bin/tar",
            "--extract",
            "--file=-",
            "--keep-old-files",
            "--no-same-owner",
            "--same-permissions",
            "--delay-directory-restore",
            "--directory",
        ])
        .arg(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut tar = RestoreTar(ck(command.spawn(), "S18_SERVICE_RESTORE_TAR_START")?);
    let mut pipe = tar.0.stdin.take().ok_or("S18_SERVICE_RESTORE_TAR_PIPE")?;
    let bytes = ck(
        std::io::copy(
            &mut plain.by_ref().take(SERVICE_RETENTION_BYTES + 1),
            &mut pipe,
        ),
        "S18_SERVICE_RESTORE_AUTHENTICATED_EOF",
    )?;
    drop(pipe);
    drop(plain);
    need(
        bytes <= SERVICE_RETENTION_BYTES && row["plaintext_tar_bytes"] == bytes,
        "S18_SERVICE_RESTORE_PLAINTEXT_SIZE",
    )?;
    need(
        ck(tar.0.wait(), "S18_SERVICE_RESTORE_TAR_WAIT")?.success(),
        "S18_SERVICE_RESTORE_TAR_FAILED",
    )?;
    let digest = ck(digest.lock(), "S18_SERVICE_RESTORE_DIGEST")?;
    let sha = hex::encode(digest.0.clone().finalize());
    need(
        digest.1 == before.len() && row["archive_sha256"] == sha,
        "S18_SERVICE_RESTORE_CIPHERTEXT_SHA256",
    )?;
    let after = ck(check.metadata(), "S18_SERVICE_RESTORE_ARCHIVE_METADATA")?;
    need(
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) == (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ),
        "S18_SERVICE_RESTORE_ARCHIVE_CHANGED",
    )?;
    staging_scope(stage, relative)?;
    let restored = (*relative).clone().map(|path| stage.join(path));
    let inventory = service_inventory(stage, &restored)?;
    need(
        projection(&inventory, relative)? == projection(&row["inventory"], relative)?
            && inventory["regular_file_bytes"] == row["inventory"]["regular_file_bytes"],
        "S18_SERVICE_RESTORE_STAGED_INVENTORY_MISMATCH",
    )?;
    Ok(
        json!({"owner":row["owner"],"archive":input,"archive_sha256":sha,"authenticated_eof":true,"exact_staged_inventory":true}),
    )
}
fn publish_tree(from: &Path, to: &Path, created: &mut Vec<PathBuf>, deadline: Instant) -> Check {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    need(
        Instant::now() < deadline,
        "S18_SERVICE_RESTORE_PUBLISH_DEADLINE",
    )?;
    let metadata = ck(
        std::fs::symlink_metadata(from),
        "S18_SERVICE_RESTORE_PUBLISH_METADATA",
    )?;
    if metadata.is_dir() {
        ck(
            std::fs::DirBuilder::new().mode(0o700).create(to),
            "S18_SERVICE_RESTORE_PUBLISH_DIRECTORY",
        )?;
        created.push(to.to_path_buf());
        for entry in ck(
            std::fs::read_dir(from),
            "S18_SERVICE_RESTORE_PUBLISH_DIRECTORY",
        )? {
            let entry = ck(entry, "S18_SERVICE_RESTORE_PUBLISH_ENTRY")?;
            publish_tree(
                &entry.path(),
                &to.join(entry.file_name()),
                created,
                deadline,
            )?;
        }
    } else {
        need(metadata.is_file(), "S18_SERVICE_RESTORE_PUBLISH_FILE_KIND")?;
        let mut input = ck(
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(from),
            "S18_SERVICE_RESTORE_PUBLISH_INPUT",
        )?;
        let mut output = ck(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(to),
            "S18_SERVICE_RESTORE_PUBLISH_OUTPUT",
        )?;
        created.push(to.to_path_buf());
        let mut buffer = [0u8; 65536];
        let mut copied = 0u64;
        loop {
            need(
                Instant::now() < deadline,
                "S18_SERVICE_RESTORE_PUBLISH_DEADLINE",
            )?;
            let count = ck(input.read(&mut buffer), "S18_SERVICE_RESTORE_PUBLISH_READ")?;
            if count == 0 {
                break;
            }
            ck(
                output.write_all(&buffer[..count]),
                "S18_SERVICE_RESTORE_PUBLISH_WRITE",
            )?;
            copied += count as u64;
        }
        need(
            copied == metadata.len(),
            "S18_SERVICE_RESTORE_PUBLISH_LENGTH",
        )?;
        ck(output.sync_all(), "S18_SERVICE_RESTORE_PUBLISH_SYNC")?;
    }
    ck(
        std::fs::set_permissions(
            to,
            std::fs::Permissions::from_mode(metadata.permissions().mode() & 0o7777),
        ),
        "S18_SERVICE_RESTORE_PUBLISH_PERMISSIONS",
    )
}

/// Called before any provider/native actor. Only the explicitly pinned complete
/// cycle is admitted; directory scanning never selects or authenticates a cut.
pub(super) fn restore(run: &Run) -> Check {
    use std::os::unix::fs::DirBuilderExt;
    need(run.swaps_s18_journey(), "S18_SERVICE_RESTORE_EXACT_SCOPE")?;
    let target = sequence("CEC_SWAPS_S18_RETENTION_SEQUENCE", true)?;
    let source = sequence("CEC_SWAPS_S18_RESTORE_SEQUENCE", true)?;
    need(target > source, "S18_SERVICE_RESTORE_INCREASING_SEQUENCE")?;
    let (parent_sha256, deadline, clock) = parent(run, false)?;
    let path = complete_path(run, source);
    let raw = read(&path, 512 * 1024 * 1024)?;
    let independent = hash(
        &std::env::var("CEC_SWAPS_S18_RESTORE_SHA256")
            .map_err(|_| "S18_SERVICE_RESTORE_INDEPENDENT_PIN")?,
    )?;
    need(
        <Id>::from(Sha256::digest(&raw)) == independent,
        "S18_SERVICE_RESTORE_INDEPENDENT_PIN_MISMATCH",
    )?;
    let saved: Value = ck(
        serde_json::from_slice(&raw),
        "S18_SERVICE_RESTORE_COMPLETE_RECEIPT",
    )?;
    need(
        saved["schema"] == "cec-swaps-s18-retained-services-v1"
            && saved["custodian"] == "alice"
            && saved["controller_parent_sha256"] == parent_sha256
            && saved["authenticated_eof_and_tar_structure_verified"] == true
            && saved["owners"]
                .as_array()
                .is_some_and(|rows| rows.len() == 4)
            && (source == 0
                || (saved["root"] == json!(run.root) && saved["retention_sequence"] == source)),
        "S18_SERVICE_RESTORE_SELECTED_COMPLETE_CUT",
    )?;
    need(
        !restore_path(run, target).exists() && !complete_path(run, target).exists(),
        "S18_SERVICE_RESTORE_REFUSES_REISSUE",
    )?;
    for n in 0..4 {
        need(
            !archive(run, n, target).exists() && !receipt(run, n, target).exists(),
            "S18_SERVICE_RESTORE_TARGET_ALREADY_ISSUED",
        )?;
        let row = &saved["owners"][n];
        need(
            row["owner"] == ["alice", "bob", "carol", "validator3"][n]
                && row["custodian"] == "alice"
                && row["sources"] == json!(sources(run, n))
                && row["archive"] == json!(archive(run, n, source))
                && row["key_record"] == json!(key(run)),
            "S18_SERVICE_RESTORE_EXACT_ORIGINAL_PATHS",
        )?;
        projection(&row["inventory"], &relative_sources(run, n)?)?;
        need(
            UnixStream::connect(
                run.root
                    .join("w")
                    .join(protected_name(n))
                    .join("account/owner.sock"),
            )
            .is_err(),
            "S18_SERVICE_RESTORE_OWNER_NOT_STOPPED",
        )?;
    }
    need(
        UnixStream::connect(ck(
            crate::protected_recovered_owner::recovered_socket(&run.s18_restored_owner()),
            "S18_SERVICE_RESTORE_RECOVERED_SOCKET_SCOPE",
        )?)
        .is_err(),
        "S18_SERVICE_RESTORE_RECOVERED_OWNER_NOT_STOPPED",
    )?;
    empty_destinations(run)?;
    run.s09_with_selected(0,|selected,_| {
        let _lease=ck(selected.setup_lease(),"S18_SERVICE_RESTORE_ALICE_EXCLUSION")?;
        let raw=ck(selected.read(&key(run),256),"S18_SERVICE_RESTORE_ORIGINAL_PROTECTED_KEY")?;
        let identity=identity(&raw)?;
        let prepared:Value=ck(serde_json::from_slice(&read(&folder(run).join("s18-plan.json"),65536)?),"S18_SERVICE_RESTORE_ORIGINAL_PLAN")?;
        need(prepared==plan(run,&identity.to_public(),&parent_sha256),"S18_SERVICE_RESTORE_ORIGINAL_CUSTODY_JOIN")?;
        let mut nonce=[0u8;16];OsRng.fill_bytes(&mut nonce);
        let stage=RestoreStage(PathBuf::from(format!("/dev/shm/cec-swaps-s18-services-{target}-{}",hex::encode(nonce))));
        ck(std::fs::DirBuilder::new().mode(0o700).create(&stage.0),"S18_SERVICE_RESTORE_NEW_PRIVATE_STAGE")?;
        ck(crate::protected_worker::require_tmpfs(&stage.0),"S18_SERVICE_RESTORE_STAGE_TMPFS")?;
        let mut verified=Vec::new();let mut stages=Vec::new();
        for n in 0..4 {
            let owner=stage.0.join(protected_name(n));new_dir(&owner)?;
            verified.push(extract_archive(&run.root,&archive(run,n,source),&relative_sources(run,n)?,&saved["owners"][n],&identity,&owner,deadline)?);
            stages.push(owner);
        }
        // All age streams, hashes, safe paths and inventories are checked before
        // this boundary. Failed publication rolls back only our new copies.
        empty_destinations(run)?;
        let mut created=Vec::new();
        let result=(|| {
            for n in 0..4 { for relative in relative_sources(run,n)? {
                let from=stages[n].join(&relative);let to=run.root.join(&relative);
                for entry in ck(std::fs::read_dir(&from),"S18_SERVICE_RESTORE_PUBLISH_ROOT")? {
                    let entry=ck(entry,"S18_SERVICE_RESTORE_PUBLISH_ROOT_ENTRY")?;
                    publish_tree(&entry.path(),&to.join(entry.file_name()),&mut created,deadline)?;
                }
            }}
            for n in 0..4 {let inventory=service_inventory(&run.root,&sources(run,n))?;
                need(projection(&inventory,&relative_sources(run,n)?)?==projection(&saved["owners"][n]["inventory"],&relative_sources(run,n)?)?,"S18_SERVICE_RESTORE_PUBLISHED_INVENTORY")?;
            }
            save(&restore_path(run,target),&json!({"schema":"cec-swaps-s18-restored-services-v1","root":run.root,
                "source_sequence":source,"target_sequence":target,"source_receipt":path,"source_receipt_sha256":hex::encode(independent),
                "controller_parent_sha256":parent_sha256,"clock":clock,"owners":verified,"all_four_published":true,
                "all_authenticated_before_publication":true,"original_key_reused":true,"financial_actor_started":false,
                "scope":"EXACT_ORIGINAL_STOPPED_SERVICE_FILES_NATIVE_READERS_STILL_OWN_JOURNAL_AUTHENTICATION"}))
        })();
        if let Err(error)=result {
            // No provider or actor has started. Even incomplete rollback
            // leaves only duplicate archive bytes in private tmpfs, so the
            // controller may discard that namespace without new retention.
            // The original authenticated ciphertext and key are unchanged.
            let mut clean=true;
            for path in created.into_iter().rev() {
                let removed=if path.is_dir(){std::fs::remove_dir(&path)}else{std::fs::remove_file(&path)};
                if removed.is_err(){clean=false;}
            }
            return if clean {Err(error)}else{Err("S18_SERVICE_RESTORE_INCOMPLETE_DISPOSABLE_COPIES".into())};
        }
        Ok(())
    })
}

#[cfg(test)]
mod restoration_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn s18_restore_fresh_tmpfs_layout_creates_w_parent_and_refuses_existing_data() {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let fixture = RestoreStage(PathBuf::from(format!(
            "/dev/shm/cec-s18-layout-test-{}",
            hex::encode(nonce)
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&fixture.0)
            .unwrap();
        crate::protected_worker::require_tmpfs(&fixture.0).unwrap();
        // Match the six empty top-level mounts created by the real controller.
        for top in [
            "p",
            "q",
            "r",
            "validator3",
            "service-inputs",
            "public-contacts",
        ] {
            new_dir(&fixture.0.join(top)).unwrap();
        }
        let destinations = ["p", "q", "r", "validator3"]
            .into_iter()
            .flat_map(|name| {
                [
                    fixture.0.join(name),
                    fixture.0.join("service-inputs/w").join(name),
                    fixture.0.join("public-contacts").join(name),
                ]
            })
            .collect::<Vec<_>>();
        assert!(!fixture.0.join("service-inputs/w").exists());
        empty_service_layout(&fixture.0, destinations.clone()).unwrap();
        for directory in &destinations {
            setup::private_directory(directory).unwrap();
            assert!(std::fs::read_dir(directory).unwrap().next().is_none());
        }
        empty_service_layout(&fixture.0, destinations.clone()).unwrap();
        let retained = fixture.0.join("service-inputs/w/q/existing-original");
        std::fs::write(&retained, b"must remain unchanged").unwrap();
        assert_eq!(
            empty_service_layout(&fixture.0, destinations).unwrap_err(),
            "S18_SERVICE_RESTORE_REFUSES_EXISTING_DATA"
        );
        assert_eq!(std::fs::read(retained).unwrap(), b"must remain unchanged");
    }

    #[test]
    fn s18_retention_sequences_and_inventory_refuse_foreign_paths() {
        for value in ["", "00", "01", "-1", "+7", "7/../8", "18446744073709551616"] {
            assert!(parse_sequence(value).is_err());
        }
        assert_eq!(parse_sequence("0").unwrap(), 0);
        assert_eq!(parse_sequence("7").unwrap(), 7);
        assert_eq!(suffix(0), "");
        assert_eq!(suffix(7), "-7");
        let roots = [
            PathBuf::from("p"),
            PathBuf::from("service-inputs/w/p"),
            PathBuf::from("public-contacts/p"),
        ];
        let entries = roots
            .iter()
            .map(|path| json!({"path":path,"kind":"directory","mode":0o40700}))
            .collect::<Vec<_>>();
        let valid = json!({"entries":entries});
        assert!(projection(&valid, &roots).is_ok());
        for path in [
            "../q/key",
            "p/../q/key",
            "/p/key",
            "q/key",
            "service-inputs/w/q/key",
        ] {
            let mut bad = valid.clone();
            bad["entries"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":path,"kind":"file","mode":0o100600,"bytes":1}));
            assert!(projection(&bad, &roots).is_err(), "{path}");
        }
    }

    #[test]
    #[ignore = "requires private tmpfs and functioning bwrap user namespaces; no services"]
    fn s18_service_restore_real_age_eof_tamper_and_no_clobber() {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let fixture = RestoreStage(PathBuf::from(format!(
            "/dev/shm/cec-s18-restore-test-{}",
            hex::encode(nonce)
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&fixture.0)
            .unwrap();
        crate::protected_worker::require_tmpfs(&fixture.0).unwrap();
        let root = fixture.0.join("source");
        new_dir(&root).unwrap();
        let relative = [
            PathBuf::from("p"),
            PathBuf::from("service-inputs/w/p"),
            PathBuf::from("public-contacts/p"),
        ];
        let sources = relative.clone().map(|path| root.join(path));
        for source in &sources {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(source)
                .unwrap();
            let path = source.join("retained-record");
            std::fs::write(&path, b"unchanged original fixture bytes").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let inventory = service_inventory(&root, &sources).unwrap();
        let identity = age::x25519::Identity::generate();
        let archive = fixture.0.join("original.age");
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut row = archive_service_data(
            &root,
            &sources,
            &inventory,
            &identity.to_public(),
            &archive,
            Some(deadline),
        )
        .unwrap();
        row["inventory"] = inventory;
        row["owner"] = json!("alice");
        let valid = fixture.0.join("valid");
        new_dir(&valid).unwrap();
        let report = extract_archive(
            &root, &archive, &relative, &row, &identity, &valid, deadline,
        )
        .unwrap();
        assert_eq!(report["authenticated_eof"], true);
        let published = fixture.0.join("published");
        new_dir(&published).unwrap();
        let mut created = Vec::new();
        publish_tree(
            &valid.join("p/retained-record"),
            &published.join("record"),
            &mut created,
            deadline,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(published.join("record")).unwrap(),
            b"unchanged original fixture bytes"
        );
        let before = std::fs::read(published.join("record")).unwrap();
        assert!(
            publish_tree(
                &valid.join("p/retained-record"),
                &published.join("record"),
                &mut created,
                deadline
            )
            .is_err()
        );
        assert_eq!(std::fs::read(published.join("record")).unwrap(), before);
        assert_eq!(created.len(), 1);
        // Cleanup affects exactly the newly copied output; original ciphertext
        // and original service fixture remain intact without another retention.
        std::fs::remove_file(&created[0]).unwrap();
        assert!(std::fs::read_dir(&published).unwrap().next().is_none());
        let original = std::fs::read(&archive).unwrap();
        let mut damaged = original.clone();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&archive, &damaged).unwrap();
        // Updating an untrusted digest cannot hide the age authentication error.
        row["archive_sha256"] = json!(hex::encode(Sha256::digest(&damaged)));
        let bad = fixture.0.join("tampered");
        new_dir(&bad).unwrap();
        assert!(
            extract_archive(&root, &archive, &relative, &row, &identity, &bad, deadline).is_err()
        );
        assert!(std::fs::read_dir(&published).unwrap().next().is_none());
        std::fs::write(&archive, &original).unwrap();
        assert_eq!(std::fs::read(&archive).unwrap(), original);
    }
}
