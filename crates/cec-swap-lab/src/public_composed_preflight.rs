//! Exact initial original-role serializer measurement under the caller's live
//! writer leases. This does not capture a portable Bundle or qualify restoration.
#![cfg(all(test, feature = "local-fault-tests"))]

use super::{
    Result, check,
    public_recovery::{self, Domain, Input, Source},
};
use cec_swap_core::{
    Hash,
    public_policy::PolicyVersion,
    public_store::{
        NativeCensusDomain, NativeCensusRoot, SharedRoleBudget, Usage, WriteClass,
        measure_live_native_census,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    time::Instant,
};

#[derive(Clone, PartialEq, Eq)]
struct Member {
    name: String,
    path: PathBuf,
    mode: u32,
    bytes: u64,
    device: u64,
    inode: u64,
    blocks: u64,
    sha256: Hash,
}
#[derive(PartialEq, Eq)]
struct Census {
    members: Vec<Member>,
    directories: u64,
}
fn no_links(path: &Path) -> Result<()> {
    check(path.is_absolute(), "COMPOSED_PREFLIGHT_ABSOLUTE_PATH")?;
    let mut prefix = PathBuf::new();
    for part in path.components() {
        check(
            matches!(part, Component::RootDir | Component::Normal(_)),
            "COMPOSED_PREFLIGHT_PATH",
        )?;
        prefix.push(part);
        let metadata = fs::symlink_metadata(&prefix)?;
        check(
            !metadata.file_type().is_symlink(),
            "COMPOSED_PREFLIGHT_SYMLINK",
        )?;
    }
    Ok(())
}
fn hash_file(path: &Path) -> Result<Hash> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let mut sha = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        sha.update(&buffer[..n]);
    }
    Ok(sha.finalize().into())
}
fn census(root: &Path) -> Result<Census> {
    fn walk(root: &Path, path: &Path, result: &mut Census) -> Result<()> {
        let m = fs::symlink_metadata(path)?;
        check(
            m.uid() == unsafe { libc::geteuid() } && !m.file_type().is_symlink(),
            "COMPOSED_PREFLIGHT_OWNER_OR_SYMLINK",
        )?;
        if m.is_dir() {
            check(
                m.mode() & 0o002 == 0,
                "COMPOSED_PREFLIGHT_DIRECTORY_PERMISSIONS",
            )?;
            result.directories += 1;
            let mut entries = fs::read_dir(path)?
                .map(|e| e.map(|e| e.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            entries.sort();
            for entry in entries {
                walk(root, &entry, result)?;
            }
        } else {
            check(m.is_file(), "COMPOSED_PREFLIGHT_NONREGULAR_MEMBER")?;
            result.members.push(Member {
                name: path
                    .strip_prefix(root)?
                    .to_str()
                    .ok_or("COMPOSED_PREFLIGHT_MEMBER_NAME")?
                    .into(),
                path: path.into(),
                mode: m.mode() & 0o777,
                bytes: m.len(),
                device: m.dev(),
                inode: m.ino(),
                blocks: m.blocks(),
                sha256: hash_file(path)?,
            });
        }
        Ok(())
    }
    let mut result = Census {
        members: Vec::new(),
        directories: 0,
    };
    walk(root, root, &mut result)?;
    Ok(result)
}
fn domain(
    member: &Member,
    roots: &[NativeCensusRoot],
    allocations: &[(String, u64, Hash, Usage)],
    budget_paths: &(PathBuf, PathBuf, PathBuf),
) -> Result<Domain> {
    if let Some(root) = roots
        .iter()
        .filter(|r| {
            member.name == r.member
                || member
                    .name
                    .strip_prefix(&r.member)
                    .is_some_and(|tail| tail.starts_with('/'))
        })
        .max_by_key(|r| r.member.len())
    {
        return Ok(match root.domain {
            NativeCensusDomain::Native => Domain::Native,
            NativeCensusDomain::Metadata => Domain::Metadata,
        });
    }
    if member.path.starts_with(&budget_paths.1) || member.path.starts_with(&budget_paths.2) {
        return Ok(Domain::Metadata);
    }
    let mut domains = Vec::new();
    for (name, sequence, hash, usage) in allocations {
        if (*sequence == 0 && name == &member.name) || (*sequence > 0 && hash == &member.sha256) {
            let d = if usage.native_bytes > 0 {
                Domain::Native
            } else if usage.files > 1 && usage.snapshots == 0 {
                Domain::Metadata
            } else if usage.observation_records > 0 {
                Domain::Observation
            } else if usage.snapshots > 0 {
                Domain::Snapshot
            } else if usage.snapshot_bytes > 0 {
                Domain::SnapshotObject
            } else if usage.observation_bytes > 0 {
                Domain::ObservationObject
            } else {
                Domain::Metadata
            };
            domains.push(d);
        }
    }
    if let Some(first) = domains.first() {
        check(
            domains.iter().all(|d| d == first),
            "COMPOSED_PREFLIGHT_AMBIGUOUS_DOMAIN",
        )?;
        return Ok(*first);
    }
    let file = member
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("COMPOSED_PREFLIGHT_MEMBER_NAME")?;
    // Maintained journal/keyring administrative members carry metadata rather
    // than being relabeled as observations or full snapshots.
    if matches!(
        file,
        "identity.txt" | "current-head" | "writer.lock" | "journal.lock"
    ) {
        return Ok(Domain::Metadata);
    }
    Err("COMPOSED_PREFLIGHT_UNALLOCATED_DOMAIN".into())
}
fn disk(path: &Path) -> Result<Value> {
    let p = CString::new(path.as_os_str().as_bytes())?;
    let mut value = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(p.as_ptr(), value.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let v = unsafe { value.assume_init() };
    Ok(
        json!({"available_bytes":(v.f_bavail as u128 * v.f_frsize as u128).to_string(),"available_inodes":v.f_favail,"block_bytes":v.f_frsize}),
    )
}
fn aggregate(census: &Census) -> Result<Value> {
    let mut inodes = BTreeSet::new();
    let mut bytes = 0u64;
    let mut allocated = 0u64;
    for m in &census.members {
        bytes = bytes
            .checked_add(m.bytes)
            .ok_or("COMPOSED_PREFLIGHT_OVERFLOW")?;
        if inodes.insert((m.device, m.inode)) {
            allocated = allocated
                .checked_add(
                    m.blocks
                        .checked_mul(512)
                        .ok_or("COMPOSED_PREFLIGHT_OVERFLOW")?,
                )
                .ok_or("COMPOSED_PREFLIGHT_OVERFLOW")?;
        }
    }
    Ok(
        json!({"logical_file_paths":census.members.len(),"logical_bytes":bytes,"directories":census.directories,"unique_file_inodes":inodes.len(),"unique_file_allocated_bytes":allocated,"hardlink_aliases_count_separately":true}),
    )
}

/// Caller holds all original native, engine, adapter, monitor and role leases.
/// The maintained serializer encrypts into counting sinks without publishing
/// any archive, wrapping identity, or temporary source copy. Public exceptions
/// are explicit caller-validated producer roots and remain read-only. The
/// reserved artifact path is checked for separation but is never created.
pub(super) fn initial_role_manifest(
    role_root: &Path,
    budget: &SharedRoleBudget,
    artifact_root: &Path,
    verified_height: u64,
    validated_public_roots: &[PathBuf],
) -> Result<Value> {
    let started = Instant::now();
    no_links(role_root)?;
    no_links(artifact_root.parent().ok_or("COMPOSED_PREFLIGHT_PARENT")?)?;
    let role_root = role_root.canonicalize()?;
    check(
        !artifact_root.starts_with(&role_root) && !role_root.starts_with(artifact_root),
        "COMPOSED_PREFLIGHT_PATH_OVERLAP",
    )?;
    check(
        !artifact_root.try_exists()?,
        "COMPOSED_PREFLIGHT_FRESH_ARTIFACT",
    )?;
    check(
        fs::metadata(&role_root)?.mode() & 0o077 == 0,
        "COMPOSED_PREFLIGHT_ROLE_PERMISSIONS",
    )?;
    let version = budget.policy_version()?;
    check(
        version == PolicyVersion::V1_1 && budget.identity()?.3 == version.digest(),
        "COMPOSED_PREFLIGHT_POLICY",
    )?;
    let head = budget.head()?;
    let usage = budget.usage()?;
    let allocations = budget.allocations()?;
    let forecast = budget.forecast()?;
    forecast.admission_for_policy(version)?;
    let (_, roots, recorded_native_usage) = budget
        .live_native_census()?
        .ok_or("COMPOSED_PREFLIGHT_NATIVE_CENSUS")?;
    let native_before = measure_live_native_census(&role_root, &roots, verified_height)?;
    let before = census(&role_root)?;
    check(
        before.members.len() as u64 <= version.max_files(),
        "COMPOSED_PREFLIGHT_FILES",
    )?;
    for public in validated_public_roots {
        no_links(public)?;
        check(
            public.starts_with(&role_root),
            "COMPOSED_PREFLIGHT_PUBLIC_SOURCE_SCOPE",
        )?;
    }
    let paths = budget.paths()?;
    check(paths.0 == role_root, "COMPOSED_PREFLIGHT_BUDGET_ROLE_ROOT")?;
    let mut inputs = Vec::with_capacity(before.members.len());
    let mut domain_files = BTreeMap::new();
    let mut public_sources = 0u64;
    for member in &before.members {
        let d = domain(member, &roots, &allocations, &paths)?;
        if member.mode & 0o077 != 0 {
            check(
                validated_public_roots
                    .iter()
                    .any(|root| member.path.starts_with(root)),
                "COMPOSED_PREFLIGHT_PRIVATE_SOURCE_PERMISSIONS",
            )?;
            check(
                member.mode & 0o022 == 0,
                "COMPOSED_PREFLIGHT_PUBLIC_SOURCE_WRITABLE",
            )?;
            public_sources += 1;
        }
        *domain_files
            .entry(
                serde_json::to_value(d)?
                    .as_str()
                    .ok_or("COMPOSED_PREFLIGHT_DOMAIN")?
                    .to_owned(),
            )
            .or_insert(0u64) += 1;
        inputs.push(Input {
            name: member.name.clone(),
            domain: d,
            source: Source::File(member.path.clone()),
            mode: if member.mode & 0o200 == 0 {
                0o400
            } else {
                0o600
            },
            expected_sha256: Some(member.sha256),
        });
    }
    let measurement = public_recovery::measure_serialized_manifest(
        json!({"schema":"cec-public-composed-initial-role-serializer-v1.1","scope":"complete initial original role files; portable Bundle metadata/native migration NOT_RUN","verified_native_height":verified_height,"source_files":before.members.len()}),
        inputs,
        budget,
    )?;
    let after = census(&role_root)?;
    let native_after = measure_live_native_census(&role_root, &roots, verified_height)?;
    check(
        before == after
            && native_before == native_after
            && budget.head()? == head
            && budget.usage()? == usage
            && budget.allocations()? == allocations,
        "COMPOSED_PREFLIGHT_ORIGINAL_STATE_CHANGED",
    )?;
    usage.validate_for_policy(WriteClass::EssentialRecovery, version)?;
    Ok(json!({
        "schema":"cec-public-composed-initial-role-preflight-v1.1","result":"PASS_INITIAL_ACTUAL_SERIALIZER_ONLY",
        "policy":hex::encode(version.digest()),"initial_source":aggregate(&before)?,"domain_file_paths":domain_files,
        "native_initial_census":{"usage":native_before.usage,"unique_file_inodes":native_before.unique_file_inodes},"recorded_native_usage":recorded_native_usage,"retained_budget_usage":usage,
        "budget_head_before":head,"budget_head_after":budget.head()?,"head_usage_allocations_and_census_unchanged":true,
        "maintained_serializer_counters":measurement.counters,"manifest_plaintext_bytes":measurement.plaintext_bytes,"manifest_ciphertext_bytes":measurement.ciphertext_bytes,
        "public_sources_read_without_copy":public_sources,"public_source_private_staging_copies":0,"original_role_writes":0,"artifact_files_created":0,"artifact_files_charged_to_original_role":false,
        "publication_scope":"encryption and counting only; retained export admission NOT_RUN",
        "filesystem":disk(&role_root)?,"historical_48h_census":null,"historical_evidence_reused":false,
        "projection":{"declared_retained_usage":forecast,"admission_result":"PASS_DECLARED_LIVE_USAGE_ONLY","maximum_growth_serializer":"NOT_RUN","maximum_growth_fits":"UNKNOWN","restored_transient_staging_and_retained_alias_ledger_growth":"UNKNOWN","full_portable_bundle_restore":"NOT_RUN","qualification":false},
        "limits":{"files":version.max_files(),"routine_files":version.routine_files(),"manifest_plaintext_and_ciphertext_bytes":version.max_manifest_bytes(),"reserve_files":8192},
        "elapsed_ms":started.elapsed().as_millis()
    }))
}
