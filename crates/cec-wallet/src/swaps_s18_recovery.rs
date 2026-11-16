//! S18's monitor-free checkpoint adapter. The normal custody, package and
//! original recovery engines own authentication, writer exclusion and FENCE.
use super::*;
use crate::{
    pndr_recovery_kit::ArchiveWorkerPin,
    swap_recovery::{self as recovery, InactivePackage, IntendedCapture, NativeExpectation},
    swap_recovery_activation::ExternalActivation,
};
use age::{secrecy::ExposeSecret, x25519};
use zeroize::Zeroizing;

fn checker(
    run: &Run,
) -> Check<(
    crate::protected_worker::MemoryWorkspace,
    recovery::OfflineChecker,
)> {
    let role = run.role("archive")?;
    let scratch = ck(
        crate::protected_worker::MemoryWorkspace::new(),
        "S18_SWAP_CHECK_TMPFS",
    )?;
    let checker = recovery::OfflineChecker {
        worker: ArchiveWorkerPin {
            path: role.path,
            sha256: hash(&role.sha256_hex)?,
        },
        workspace: scratch.path().to_path_buf(),
    };
    Ok((scratch, checker))
}
fn native_intended(run: &Run) -> Check<crate::wallet_recovery_package::IntendedCapture> {
    let record: crate::wallet_recovery_package::records::IntendedRecord = ck(
        serde_json::from_slice(&read(
            &run.root.join("checkpoints/native-intended.json"),
            1024 * 1024,
        )?),
        "S18_INDEPENDENT_NATIVE_EXPECTATION",
    )?;
    ck(record.intended(), "S18_NATIVE_EXPECTATION")
}
fn intended(run: &Run) -> Check<IntendedCapture> {
    let native = native_intended(run)?;
    need(
        native.accounts.len() == 1,
        "S18_ONE_SELECTED_NATIVE_ACCOUNT",
    )?;
    let account = &native.accounts[0];
    let row: Value = ck(
        serde_json::from_slice(&read(
            &run.root.join("checkpoints/swap-intended.json"),
            65536,
        )?),
        "S18_INDEPENDENT_SWAP_EXPECTATION",
    )?;
    let inputs: recovery::CaptureInputs = ck(
        serde_json::from_value(row["inputs"].clone()),
        "S18_CAPTURE_INPUTS",
    )?;
    need(
        account.expected.owner == inputs.owner,
        "S18_NATIVE_SWAP_OWNER_JOIN",
    )?;
    Ok(IntendedCapture {
        inputs,
        selection_digest: hash(
            row["selection_digest"]
                .as_str()
                .ok_or("S18_SELECTION_DIGEST")?,
        )?,
        journal: ck(
            serde_json::from_value(row["journal"].clone()),
            "S18_INDEPENDENT_EXTERNAL_FLOOR",
        )?,
        native: NativeExpectation::Original {
            trust: account.trust.clone(),
            expected: account.expected,
            kit_digest: account.kit_digest,
            card_digest: account.card_digest,
            checkpoint: hash(
                row["native_checkpoint"]
                    .as_str()
                    .ok_or("S18_NATIVE_CHECKPOINT")?,
            )?,
        },
    })
}

/// Read-only probes accompany the launcher's actual namespace denial. They do
/// not grant isolation; an accessible original or inherited source FD refuses.
pub(super) fn source_denial(run: &Run) -> Check<Value> {
    let names = [
        "w/p",
        "w/q",
        "w/r",
        "w/validator3",
        "fixture-inputs",
        "service-inputs",
        "core/actors",
        "identities.json",
        "trade.json",
        "requests",
        "results",
    ];
    let processes = ck(std::fs::read_dir("/proc"), "S18_PROCESS_VIEW")?
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|c| c.is_ascii_digit())
        })
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    let mut probes = 0;
    for name in names {
        let path = run.root.join(name);
        need(
            std::fs::File::open(&path).is_err(),
            "S18_ORIGINAL_PRIVATE_SOURCE_VISIBLE",
        )?;
        probes += 1;
        for process in &processes {
            let alias = process
                .join("root")
                .join(path.strip_prefix("/").map_err(|_| "S18_ABSOLUTE_SOURCE")?);
            need(
                std::fs::File::open(alias).is_err(),
                "S18_PROCESS_ROOT_SOURCE_VISIBLE",
            )?;
            probes += 1;
        }
    }
    let mut descriptors = 0;
    for process in processes {
        let Ok(entries) = std::fs::read_dir(process.join("fd")) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                need(
                    !names
                        .iter()
                        .any(|name| target.starts_with(run.root.join(name))),
                    "S18_INHERITED_SOURCE_DESCRIPTOR_VISIBLE",
                )?;
                descriptors += 1;
            }
        }
    }
    Ok(
        json!({"status":"PASS","private_source_probes":probes,"descriptor_probes":descriptors,
        "original_sources_denied":true,"new_financial_operation":false}),
    )
}

pub(super) fn import_package(run: &Run) -> Check<InactivePackage> {
    need(run.swaps_s18_journey(), "S18_PROTECTED_SWAP_IMPORT_SCOPE")?;
    let (_checker_guard, checker) = checker(run)?;
    let raw = Zeroizing::new(read(
        &run.root.join("recovery-inputs/swap-opening-key"),
        4096,
    )?);
    let identity: x25519::Identity = ck(
        std::str::from_utf8(&raw)
            .map_err(|_| "S18_OPENING_FACTOR")?
            .parse(),
        "S18_OPENING_FACTOR",
    )?;
    let receipt: recovery::Receipt = ck(
        serde_json::from_slice(&read(
            &run.root.join("checkpoints/latest-swap-receipt.json"),
            65536,
        )?),
        "S18_INDEPENDENT_LATEST_RECEIPT",
    )?;
    ck(
        recovery::import_file_protected(
            &run.root.join("recovery-inputs/swap-checkpoint.cec"),
            &identity,
            &intended(run)?,
            &receipt,
            &checker,
        ),
        "S18_INACTIVE_SWAP_IMPORT",
    )
}

impl Run {
    fn s18_capture_checkpoint(&self, target: u64) -> Check {
        need(self.swaps_s18_journey(), "S18_CAPTURE_SCOPE")?;
        let native = native_intended(self)?;
        need(
            native.accounts.len() == 1,
            "S18_COMPLETE_NATIVE_ACCOUNT_SELECTION",
        )?;
        let account = &native.accounts[0];
        let trade_id =
            hash(&std::env::var("CEC_SWAPS_S18_TRADE").map_err(|_| "S18_SELECTED_TRADE")?)?;
        let inputs_dir = self.root.join("recovery-inputs");
        new_dir(&inputs_dir)?;
        new_dir(&self.root.join("checkpoints"))?;
        let (_checker_guard, check) = checker(self)?;
        let config = self.config(1, target, true)?;
        let settings = ck(
            serde_json::from_value(config["services"].clone()),
            "S18_CAPTURE_SETTINGS",
        )?;
        self.s09_with_selected(1, |selected, env| {
            let deadline = fees::phase_deadline()?;
            let mut state = ck(selected.open_current(&self.request(1), env, &settings, deadline), "S18_CAPTURE_CURRENT_OWNER")?;
            let snapshot = ck(state.wallet.store.capture_swap_recovery_state(&trade_id), "S18_COMPLETE_NATIVE_CHECKPOINT")?;
            need(snapshot.monitor.is_none() && snapshot.monitor_enrollment.is_none() && snapshot.commands.is_empty(),
                "S18_MONITOR_FREE_FIRST_CLAIM_CHECKPOINT")?;
            need(snapshot.owner == account.expected.owner, "S18_FULL_MASTER_SAME_OWNER")?;
            let trade = &snapshot.trade;
            let history = &snapshot.external;
            let (journal, _) = ck(cec_swap_core::store::EncryptedJournal::open(&history.directory, &history.keyring),
                "S18_EXTERNAL_SOLE_WRITER")?;
            let inputs = recovery::CaptureInputs {
                backend: recovery::Backend::Bitcoin, owner: trade.owner, trade: trade.id, role: trade.role,
                identity: trade.identity,
                signed_terms: ck(cec_api::decode(&trade.agreement, 32768), "S18_RETAINED_TERMS")?,
                expected_terms: ck(cec_api::decode(&trade.expected, 256), "S18_RETAINED_LOCAL_EXPECTATION")?,
                native_context: trade.native.clone(),
            };
            let selection = ck(selected.read(&history.selection_path, 32768), "S18_SELECTED_EXTERNAL_POLICY")?;
            let original: crate::swap_owner::ExternalSelection = ck(serde_json::from_slice(&selection), "S18_EXTERNAL_SELECTION")?;
            let crate::swap_owner::ExternalSelection::Bitcoin(_) = original else { return Err("S18_BITCOIN_ONLY".into()) };
            let mut runtime_selection: Value = ck(serde_json::from_slice(&selection), "S18_CHECKED_SELECTION_JSON")?;
            runtime_selection["signer_key"]["path"] = json!(self.root.join("restored/bob/swap-external-key"));
            save(&inputs_dir.join("external-runtime-selection.json"), &runtime_selection)?;
            let mut guard = ck(recovery::CaptureGuard::acquire_selected(
                &mut state.wallet.store, selected, account.account.path, trade_id, &journal,
                &history.selection_path, &history.signer_key_path,
            ), "S18_PROTECTED_NATIVE_EXTERNAL_CAPTURE_EXCLUSION")?;
            // Save this caller-selected cut before package publication, separately
            // from the ciphertext. Recovery receives independently pinned files.
            let cut = json!({"inputs":inputs,"selection_digest":hex::encode(Sha256::digest(&*selection)),
                "journal":ck(guard.external_checkpoint(),"S18_CHECKED_EXTERNAL_FLOOR")?,
                "native_checkpoint":hex::encode(ck(snapshot.checkpoint_identity(),"S18_NATIVE_FLOOR")?)});
            save(&self.root.join("checkpoints/swap-intended.json"), &cut)?;
            let intended = intended(self)?;
            let identity = x25519::Identity::generate();
            ck(setup::write_new(&inputs_dir.join("swap-opening-key"), identity.to_string().expose_secret().as_bytes()),
                "S18_RETAIN_SWAP_OPENING_FACTOR")?;
            let start = Instant::now();
            let captured = ck(recovery::capture(inputs, &intended, &identity.to_public(), &mut guard, &check), "S18_PROTECTED_CAPTURE")?;
            let saved = ck(recovery::export_saved(&captured, captured.preview(), &identity.to_public(), &identity,
                &intended, &check, &inputs_dir.join("swap-checkpoint.cec"), &mut guard), "S18_NO_CLOBBER_SAVED_EOF_RECHECK")?;
            save(&self.root.join("checkpoints/latest-swap-receipt.json"), saved.receipt())?;
            save(&self.root.join("package-capture.json"), &json!({"status":"PASS","elapsed_seconds":start.elapsed().as_secs_f64(),
                "native_checkpoint":saved.receipt().preview.native_checkpoint,"external_checkpoint":saved.receipt().preview.journal,
                "monitor_enrolled":false,"native_claim_admitted":false,"protected_master_package_also_required":true,
                "complete_external_history_and_factor":true,"source_rechecked_after_saved_eof":true}))
        })
    }
}

pub(super) fn attach_recovered(
    run: &Run,
    owner: &crate::protected_recovered_owner::RecoveredOwner,
    config: &crate::pndr_owner_runtime::OwnerRuntimeConfig,
    package: &InactivePackage,
) -> Check {
    let root = run.root.join("restored/bob");
    let trade = hex::encode(package.summary().trade);
    let runtime = ExternalActivation {
        selection: read(
            &run.root
                .join("recovery-inputs/external-runtime-selection.json"),
            32768,
        )?,
        selection_path: root.join("swap-external-selection.json"),
        signer_path: root.join("swap-external-key"),
        directory: root.join("swap-external").join(&trade),
        keyring: root.join("swap-external").join(format!("{trade}-keyring")),
    };
    ck(
        owner.attach_swap_recovery(
            package,
            &runtime,
            config,
            run.genesis.clone(),
            fees::phase_deadline()?,
        ),
        "S18_CURRENT_FENCED_EXTERNAL_RELOCATION",
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FenceProjection {
    schema: String,
    destination: PathBuf,
    certificate_b64: String,
}
fn selected_fence_projection(
    route: cec_core::pndr_swaps_s18_binding::Route,
    projection: &FenceProjection,
) -> bool {
    projection.schema == "cec-swaps-s18-retained-fence-v1"
        && projection.destination.as_os_str() == Path::new(route.restored).as_os_str()
}

#[test]
fn s18_fence_projection_cannot_cross_restored_routes() {
    use cec_core::pndr_swaps_s18_binding::{FRESH_R3, PRIMARY};
    for (selected, other) in [(PRIMARY, FRESH_R3), (FRESH_R3, PRIMARY)] {
        let mut projection = FenceProjection {
            schema: "cec-swaps-s18-retained-fence-v1".into(),
            destination: PathBuf::from(selected.restored),
            certificate_b64: String::new(),
        };
        assert!(selected_fence_projection(selected, &projection));
        assert!(!selected_fence_projection(other, &projection));
        projection.destination = projection.destination.join(".");
        assert!(!selected_fence_projection(selected, &projection));
    }
}

pub(super) fn project_recovered_fence(
    run: &Run,
    owner: &crate::protected_recovered_owner::RecoveredOwner,
) -> Check {
    let route = run.s18_route()?;
    need(
        owner.report().destination.as_os_str() == Path::new(route.restored).as_os_str(),
        "S18_RECOVERED_FENCE_SELECTED_ROUTE",
    )?;
    let certificate = ck(
        owner.recovery_fence_certificate(),
        "S18_AUTHENTICATED_RECOVERED_FENCE",
    )?;
    save(
        &run.root
            .join("recovery-results/retained-same-pair-fence.json"),
        &FenceProjection {
            schema: "cec-swaps-s18-retained-fence-v1".into(),
            destination: owner.report().destination.clone(),
            certificate_b64: cec_api::encode(&certificate),
        },
    )
}

pub(super) fn dispatch(run: &Run, phase: &str, target: u64) -> Check {
    match phase {
        "stale-source-refusal" => run.s18_stale_source_refusal(),
        "package-capture" => run.s18_capture_checkpoint(target),
        "package-import" => {
            let denial = source_denial(run)?;
            let package = import_package(run)?;
            save(
                &run.root.join("package-import.json"),
                &json!({"status":"PASS","source_denial":denial,
                "summary":package.summary(),"inactive":true,"fence_or_signature_or_dispatch":false}),
            )
        }
        _ => Err("S18_UNKNOWN_RECOVERY_PHASE".into()),
    }
}

impl Run {
    /// This phase runs outside the denied-source view. It deliberately avoids
    /// the fixture's offline short circuit and never opens a financial wallet.
    fn s18_stale_source_refusal(&self) -> Check {
        use super::swaps_s09_resident::{credential, meta, password, vault};
        use crate::protected_setup::ProtectedSetup;
        use cec_abci::pndr_publication::{Error, Transport};
        use cec_core::pndr_publication::{Committed, FENCE, Statement};
        need(self.swaps_s18_journey(), "S18_STALE_SOURCE_SCOPE")?;
        need(
            self.root.join("original-owner-offline.json").is_file(),
            "S18_STALE_SOURCE_AFTER_LOSS",
        )?;
        let config: crate::pndr_owner_runtime::OwnerRuntimeConfig = ck(
            serde_json::from_slice(&read(
                &self.root.join("checkpoints/native-runtime-template.json"),
                1024 * 1024,
            )?),
            "S18_STALE_SOURCE_SAVED_CONFIG",
        )?;
        let request = CreateWallet {
            directory: vault(&self.root, 1).join("account"),
            ..self.request(1)
        };
        need(
            config.owner_root == request.directory
                && config.services.endpoint_root == self.root.join("q"),
            "S18_STALE_SOURCE_ORIGINAL_BOB",
        )?;
        let deadline = fees::phase_deadline()?;
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
        let report = self.s09_with_environment(|env| {
            let pass = password(&self.root, 1)?;
            let m = meta(&self.root, 1)?;
            let id: Id = ck(serde_json::from_value(m["id"].clone()), "S18_STALE_SOURCE_VAULT_ID")?;
            let setup = ck(ProtectedSetup::open(&vault(&self.root, 1), id, credential(&pass)), "S18_STALE_SOURCE_PROTECTED_OPEN")?;
            let selected = ck(setup.selected_owner(credential(&pass), &self.s09_binding(1, env)?, &request, env),
                "S18_STALE_SOURCE_AUTHENTICATED_SELECTION")?;
            let _lease = ck(selected.setup_lease(), "S18_STALE_SOURCE_EXCLUSION")?;
            let before = source_control_metadata(&vault(&self.root, 1), &request.directory)?;
            let services = ck(crate::pndr_owner_setup::selected_services(&selected, env, &config.services),
                "S18_STALE_SOURCE_NORMAL_SERVICES")?;
            let enrollment = ck(services.read_record(&config.services.endpoint_root.join("enrollment"), 16384),
                "S18_STALE_SOURCE_ENROLLMENT")?;
            let (pair, _, _) = ck(crate::pndr_send_protection::enrollment_context(&enrollment), "S18_STALE_SOURCE_PAIR")?;
            let projected: FenceProjection = ck(serde_json::from_slice(&read(
                &self.root.join("recovery-results/retained-same-pair-fence.json"),
                pair.capacity.max_body() * 2) ?), "S18_STALE_SOURCE_FENCE_PROJECTION")?;
            need(selected_fence_projection(self.s18_route()?, &projected),
                "S18_STALE_SOURCE_FENCE_PROJECTION_SCOPE")?;
            let fence = ck(crate::pndr_owner_restore::committed(&ck(cec_api::decode(
                &projected.certificate_b64, pair.capacity.max_body()),
                "S18_STALE_SOURCE_FENCE_ENCODING")?, &pair),
                "S18_STALE_SOURCE_SIGNED_FENCE")?;
            let fence = fence.statement();
            need(fence.kind == FENCE, "S18_STALE_SOURCE_REAL_FENCE_REQUIRED")?;
            let authority = ck(services.connect(), "S18_STALE_SOURCE_NORMAL_AUTHORITY")?;
            ck(authority.check_retained_epoch(&request.directory.join("keyring")),
                "S18_STALE_SOURCE_RETAINED_ORIGINAL_EPOCH")?;
            need(authority.generation() == fence.generation && authority.session() == fence.session,
                "S18_STALE_SOURCE_EXACT_FENCED_PREDECESSOR")?;
            let transport = ck(services.transport(pair.capacity), "S18_STALE_SOURCE_TRANSPORT")?;
            let raw = ck(transport.current_publication(), "S18_STALE_SOURCE_LIVE_CERTIFICATE")?;
            let current = ck(Committed::verify(&pair,
                ck(Statement::parse_for_capacity(&raw.statement, pair.capacity), "S18_STALE_SOURCE_STATEMENT")?,
                raw.records.each_ref().map(|r| r.as_slice())), "S18_STALE_SOURCE_VERIFIED_CURRENT_CERTIFICATE")?;
            let current = current.statement();
            let (generation, session) = if current.kind == FENCE {
                (current.generation.checked_add(1).ok_or("S18_STALE_SOURCE_GENERATION_OVERFLOW")?, current.next_session)
            } else { (current.generation, current.session) };
            need(Some(generation) == fence.generation.checked_add(1) && session == fence.next_session,
                "S18_STALE_SOURCE_CURRENT_SUCCESSOR_REQUIRED")?;
            // check_current challenges both enrolled providers and verifies
            // signed snapshots. Only the native typed stale refusal qualifies;
            // transport, guard, protocol and ordinary fixture errors fail.
            need(matches!(authority.check_current(current.native.head), Err(Error::Stale)),
                "S18_STALE_SOURCE_NATIVE_STALE_REFUSAL_REQUIRED")?;
            need(before == source_control_metadata(&vault(&self.root, 1), &request.directory)?,
                "S18_STALE_SOURCE_CONTROL_METADATA_CHANGED")?;
            Ok(json!({"status":"PASS","source":"original-protected-bob",
                "refusal":"PNDR_CURRENT_WRITER_STALE","native_error":"Stale",
                "source_generation":authority.generation(),"current_generation":generation,
                "fence":hex::encode(ck(fence.identity(),"S18_STALE_SOURCE_FENCE_ID")?),
                "current_publication":hex::encode(ck(current.identity(),"S18_STALE_SOURCE_CURRENT_ID")?),
                "current_head":hex::encode(current.native.head),
                "signed_fence_verified":true,"live_current_writer_check":true,
                "source_control_metadata_unchanged":true,"financial_wallet_opened":false,
                "actor_started":false,"financial_operation":false}))
        })?;
        save(&self.root.join("stale-source-refusal.json"), &report)
    }
}

/// Metadata only: custody selection and the immediate wallet/keyring control
/// records. No journal/database content is read for this preservation check.
fn source_control_metadata(vault: &Path, account: &Path) -> Check<Value> {
    use std::os::unix::fs::MetadataExt;
    let mut paths = vec![vault.join("vault-v1/CURRENT")];
    for directory in [account.join("wallet"), account.join("keyring")] {
        paths.push(directory.clone());
        for entry in ck(
            std::fs::read_dir(&directory),
            "S18_STALE_SOURCE_CONTROL_DIRECTORY",
        )? {
            paths.push(ck(entry, "S18_STALE_SOURCE_CONTROL_ENTRY")?.path());
        }
    }
    paths.sort();
    let mut rows = Vec::new();
    for path in paths {
        let m = ck(
            std::fs::symlink_metadata(&path),
            "S18_STALE_SOURCE_CONTROL_METADATA",
        )?;
        rows.push(json!([
            path,
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.gid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec()
        ]));
    }
    Ok(json!(rows))
}
