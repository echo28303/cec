//! Stopped fixture service preservation under Alice's existing protected record
//! custody. This is neither a wallet package nor a service restore qualification.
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
fn archive(run: &Run, n: usize) -> PathBuf {
    run.owner(0)
        .join(format!("service-retention-s18-{}.age", protected_name(n)))
}
fn receipt(run: &Run, n: usize) -> PathBuf {
    run.owner(0)
        .join(format!("service-retention-s18-{}.json", protected_name(n)))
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
    let raw = read(&run.root.join("controller-parent.json"), 262144)?;
    let value = ck(
        cec_core::cj::parse_unique(&raw, 262144),
        "S18_SERVICE_RETENTION_ORIGINAL_PARENT",
    )?;
    let start = value["started_monotonic_ns"]
        .as_u64()
        .ok_or("S18_SERVICE_RETENTION_PARENT_START")?;
    let end = value["deadline_monotonic_ns"]
        .as_u64()
        .ok_or("S18_SERVICE_RETENTION_PARENT_END")?;
    let boot = ck(
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id"),
        "S18_SERVICE_RETENTION_BOOT",
    )?;
    need(
        value["schema"] == "cec-swaps-s18-parent-v1"
            && value["boot_id"] == boot.trim()
            && value["budget_seconds"] == 28800
            && value["cleanup_reserve_seconds"] == 1800
            && start.checked_add(28_800_000_000_000) == Some(end),
        "S18_SERVICE_RETENTION_UNCHANGED_PARENT",
    )?;
    let now = now_ns()?;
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
        hex::encode(Sha256::digest(raw)),
        deadline.min(fees::phase_deadline()?),
        json!({
        "original_started_monotonic_ns":start,"original_deadline_monotonic_ns":end,
        "cleanup_started_monotonic_ns":now,"cleanup_deadline_monotonic_ns":effective,
        "started_after_original_deadline":late,"late_cleanup_maximum_seconds":300,
        "financial_actor_started":false,"financial_authority":false}),
    ))
}
fn plan(run: &Run, recipient: &age::x25519::Recipient, parent_sha256: &str) -> Value {
    json!({"schema":"cec-swaps-s18-service-retention-plan-v1","root":run.root,
        "custodian":"alice","key_record":key(run),"recipient":recipient.to_string(),
        "controller_parent_sha256":parent_sha256,"source_and_archive_budget_bytes_per_owner":SERVICE_RETENTION_BYTES,
        "owners":(0..4).map(|n|json!({"owner":(["alice","bob","carol","validator3"][n]),
            "namespace":protected_name(n),"sources":sources(run,n),"archive":archive(run,n),"receipt":receipt(run,n)})).collect::<Vec<_>>(),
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
        UnixStream::connect(run.s18_restored_owner().join("owner.sock")).is_err(),
        "S18_RETENTION_RECOVERED_OWNER_NOT_STOPPED",
    )?;
    let (parent_sha256, deadline, mut cleanup) = parent(run, true)?;
    save(
        &folder(run).join("s18-cleanup-start.json"),
        &json!({"schema":"cec-swaps-s18-offline-retention-cleanup-v1",
        "controller_parent_sha256":parent_sha256,"clock":cleanup,"all_native_owners_stopped":true}),
    )?;
    let saved: Value = ck(
        serde_json::from_slice(&read(&folder(run).join("s18-plan.json"), 65536)?),
        "S18_RETENTION_PREPARED_PLAN",
    )?;
    need(
        !folder(run).join("s18-verified.json").exists(),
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
            let output=archive(run,n);let report=receipt(run,n);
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
        let overrun=finished.saturating_sub(cleanup["original_deadline_monotonic_ns"].as_u64().ok_or("S18_SERVICE_RETENTION_ORIGINAL_END")?);
        cleanup["overrun_ns"]=overrun.into();
        let complete=json!({"schema":"cec-swaps-s18-retained-services-v1","owners":rows,"custodian":"alice",
            "source_and_archive_budget_bytes_per_owner":SERVICE_RETENTION_BYTES,"controller_parent_sha256":parent_sha256,
            "authenticated_eof_and_tar_structure_verified":true,"cleanup":cleanup,"scope":"STOPPED_PRIVATE_FIXTURE_SERVICE_DATA_ONLY_NO_RESTORE_CLAIM"});
        save(&run.root.join("retained-services.json"),&complete)?;
        save(&folder(run).join("s18-verified.json"),&complete)
    })
}
