//! Two isolated supporting checks. They share only the public native chain with
//! the monetary journey and never import its owner or validator private state.
use super::*;
use std::collections::BTreeSet;

pub(super) const OPPOSITE_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02";
pub(super) const MISSING_ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01";

fn enroll_empty(run: &Run) -> Check {
    need(
        [OPPOSITE_ROOT, MISSING_ROOT]
            .iter()
            .any(|root| run.root == Path::new(root)),
        "S30_CHECK_ISOLATED_ROOT",
    )?;
    for n in 1..=3 {
        setup_root(&run.a.owner(n))?;
        let env = SetupEnvironment {
            genesis: run.s30_genesis()?,
            history_helper: &run.a.f.helper,
            engine_genesis: &run.a.engine,
            history_blocks: &run.a.blocks,
            original_height: SETUP_HEIGHT,
            archive_worker: worker_pin(run.role("archive")?)?,
        };
        let status = check(
            pndr_owner_setup::create_wallet(&run.s30_setup(n), &env)
                .inspect_err(|error| eprintln!("S30_CHECK_SETUP owner={n} class={error}")),
            "S30_CHECK_FRESH_SETUP",
        )?;
        need(
            status.state == SetupState::AwaitingServiceProtection,
            "S30_CHECK_SETUP_STATE",
        )?;
        let mut owner = run.a.open(n)?;
        let (notes, locks) = check(
            owner.wallet.store.inspection_notes_and_locks(),
            "S30_CHECK_EMPTY_OWNER",
        )?;
        need(
            notes.is_empty() && locks.is_empty(),
            "S30_CHECK_NO_ISSUANCE",
        )?;
        drop(owner);
        if n == 1 {
            // Existing local setup consumes these ciphertext/public filenames.
            // No seed or another owner's recovery factor is copied.
            let root = run.a.owner(n);
            let original = pndr_recovery::Original(
                read_private(&root.join("original"), 160)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| "S30_CHECK_ORIGINAL")?,
            );
            for (role, name) in [(1, "receive-key.cipher"), (2, "change-key.cipher")] {
                let at = root.join(format!("role-{role}"));
                if at.exists() {
                    private_dir(&at)?;
                } else {
                    new_dir(&at)?;
                }
                let cipher = read_private(&root.join(name), 65536)?;
                let key = check(
                    run.a.archive.recover_delivery_key(
                        &original,
                        &root.join("recovery-backend"),
                        &cipher,
                        &root,
                    ),
                    "S30_CHECK_PUBLIC_KEYS",
                )?;
                let recovery_public = check(
                    run.a.archive.recovery_public_key(
                        &original,
                        &root.join("recovery-backend"),
                        &root,
                    ),
                    "S30_CHECK_RECOVERY_PUBLIC",
                )?;
                for (file, bytes) in [
                    ("key.cipher", cipher.as_slice()),
                    ("delivery.public", key.delivery_public()),
                    ("recovery.public", recovery_public.as_slice()),
                ] {
                    retain(&at.join(file), bytes)?;
                }
            }
        }
    }
    save(
        &run.root.join("enrollment-result.json"),
        &json!({"owners":3,"initial_balances":[0,0,0],"genesis_allocation_imported":false}),
    )
}

fn request() -> Check<crate::pndr_owner_restore::OwnerRestoreRequest> {
    Ok(crate::pndr_owner_restore::OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust: read_card(&restore_path("CEC_PNDR_S30_CARD")?)?,
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: restore_path("CEC_PNDR_S30_KIT")?,
            worker: restore_worker("CEC_PNDR_S30_ARCHIVE")?,
            workspace: restore_path("CEC_PNDR_S30_KIT_CHECK")?,
        },
        destination: restore_path("CEC_PNDR_S30_DESTINATION")?,
        coordinator: restore_path("CEC_PNDR_S30_COORDINATOR")?,
        archive_verifier: restore_worker("CEC_PNDR_S30_VERIFIER")?,
        envelope_worker: restore_worker("CEC_PNDR_S30_ENVELOPE")?,
        provider_worker: restore_worker("CEC_PNDR_S30_PROVIDER")?,
        history_helper: restore_worker("CEC_PNDR_S30_HELPER")?,
        engine_genesis: restore_path("CEC_PNDR_S30_ENGINE_GENESIS")?,
        clock: restore_path("CEC_PNDR_S30_CLOCK")?,
        archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::S28LocalV1,
        timeout_seconds: 1800,
    })
}

fn restored_config(run: &Run, report: &Value) -> Check<Value> {
    let inputs = PathBuf::from(
        report["original_inputs"]
            .as_str()
            .ok_or("S30_CHECK_INPUTS")?,
    );
    let endpoint = run.root.join("recovery/q");
    let mut config = read_json(&run.root.join("owner-2-config.json"))?;
    config["owner_root"] = json!(run.root);
    config["open_mode"] = json!("published");
    config["wallet_directory"] = report["indexed_wallet"].clone();
    config["restored_indexed_directory"] = report["indexed_wallet"].clone();
    config["keyring_directory"] = report["keyring"].clone();
    config["public_pages"] = report["public_pages"].clone();
    config["history_blocks"] = report["history_cache"].clone();
    config["history_target"] = Value::Null;
    let settings = &mut config["services"];
    settings["current_local_plan"] = Value::Null;
    settings["endpoint_root"] = json!(endpoint);
    settings["enrollment"] = json!(pin(&endpoint.join("enrollment"), 16384)?);
    settings["writer_context"] = json!(pin(
        Path::new(
            report["writer_context"]
                .as_str()
                .ok_or("S30_CHECK_WRITER")?
        ),
        40,
    )?);
    for (field, file, maximum) in [
        ("original", "original", 160),
        ("replacement_bootstrap", "replacement-bootstrap", 262144),
        ("recovery_backend", "software-backend", 16384),
        ("sender_key_cipher", "change-key-cipher", 65536),
        ("recipient_key_cipher", "receive-key-cipher", 65536),
        ("discovery_original", "receive-discovery", 16384),
        ("discovery_key_cipher", "receive-key-cipher", 65536),
    ] {
        settings[field] = json!(pin(&inputs.join(file), maximum)?);
    }
    Ok(config)
}

fn opposite_reopen(run: &Run) -> Check {
    need(
        run.root == Path::new(OPPOSITE_ROOT),
        "S30_CHECK_OPPOSITE_ROOT",
    )?;
    for scope in ["q/sb", "p/rb", "q/rb", "r/sb", "p/sb"] {
        need(
            std::os::unix::net::UnixStream::connect(run.root.join(scope).join("m.sock")).is_err(),
            "S30_CHECK_ORIGINAL_B_UNAVAILABLE",
        )?;
    }
    let destination = restore_path("CEC_PNDR_S30_DESTINATION")?;
    let report = read_json(&destination.join("s30-restore-report.json"))?;
    need(
        report["disk_reopened"] == true && report["available_received"] == 0,
        "S30_CHECK_RESTORED_EMPTY",
    )?;
    let inputs = PathBuf::from(
        report["original_inputs"]
            .as_str()
            .ok_or("S30_CHECK_INPUTS")?,
    );
    let original_raw = read_private(&inputs.join("enrollment"), 16384)?;
    let (original, _, _) = check(
        protection::enrollment_context(&original_raw),
        "S30_CHECK_PAIR",
    )?;
    let selected = check(
        crate::pndr_owner_replacement::selection(
            &inputs.join("replacement-bootstrap"),
            &run.root.join("recovery/q/c.sock"),
            &run.root.join("clock"),
        ),
        "S30_CHECK_AUTHENTIC_SELECTION",
    )?;
    need(
        selected.anchor.arrangement_generation() == 1
            && selected
                .anchor
                .pair()
                .domains
                .iter()
                .any(|d| d.service == original.domains[0].service)
            && selected
                .anchor
                .pair()
                .domains
                .iter()
                .all(|d| d.service != original.domains[1].service)
            && report["writer_generation"].as_u64()
                == selected.anchor.writer_generation().checked_add(1),
        "S30_CHECK_ACTUAL_B_ABSENT_FENCE",
    )?;
    let card = read_card(&restore_path("CEC_PNDR_S30_CARD")?)?;
    need(
        original.original == card.original,
        "S30_CHECK_ORIGINAL_IDENTITY",
    )?;
    let config = restored_config(run, &report)?;
    let mut dry = config.clone();
    dry["services"]["recipient_key_cipher"] = json!(pin(
        &run.root.join("service-inputs/owner-3/receive-key.cipher"),
        65536,
    )?);
    run.s30_dry_preflight(2, &dry)?;
    let mut nonce = [0; 8];
    OsRng.fill_bytes(&mut nonce);
    let actor_label = format!("opposite-reopen-{}", hex::encode(nonce));
    let observation_end = run
        .observation_deadline(30)?
        .min(Instant::now() + Duration::from_secs(30));
    run.actor(2, config.clone(), &actor_label, |client, _| {
        let status = loop {
            need(
                Instant::now() < observation_end,
                "S30_CHECK_OWNER_STATUS_TIMEOUT",
            )?;
            match client.status_details() {
                Ok(status) => {
                    need(
                        Instant::now() < observation_end,
                        "S30_CHECK_OWNER_STATUS_TIMEOUT",
                    )?;
                    break status;
                }
                Err(error) => {
                    transient_observation_error(error)?;
                    let remaining = observation_end.saturating_duration_since(Instant::now());
                    std::thread::sleep(Duration::from_millis(250).min(remaining));
                }
            }
        };
        need(
            Some(status.verified_height) == report["verified_height"].as_u64()
                && !status.seed_only_guard
                && !status.contradiction_guard
                && status.pending_commands == 0,
            "S30_CHECK_OWNER_STATUS",
        )
    })?;
    let mut reopened = run.s30_open(&config)?;
    let (notes, locks) = check(
        reopened.wallet.store.inspection_notes_and_locks(),
        "S30_CHECK_REOPENED_STATE",
    )?;
    need(
        notes.is_empty() && locks.is_empty(),
        "S30_CHECK_NO_CREDIT_OR_LOCKS",
    )?;
    need(
        check(reopened.wallet.store.joint_head(), "S30_CHECK_HEAD")?
            .wallet_identity()
            .map_err(|_| "S30_CHECK_IDENTITY")?
            .as_slice()
            == &card.original[128..],
        "S30_CHECK_PRESERVED_IDENTITY",
    )?;
    check(
        reopened.wallet.store.check_native_writable(),
        "S30_CHECK_WRITABLE",
    )?;
    drop(reopened);
    save(
        &run.root.join("opposite-result.json"),
        &json!({
            "result":"PASS","scope":"genuine_B_absent_original_kit_restore_FENCE_ordinary_owner_reopen",
            "native_spend":"NOT_RUN","zero_balance":true,"original_identity_preserved":true,
            "selected_service_funded_preflight":true,
        }),
    )
}

fn verify_missing_response(
    pair: &cec_core::pndr_publication::Pair,
    raw: &[u8],
    omitted: &[u8],
) -> Check<usize> {
    need(omitted.len() == 2 * (140 + 32), "S30_R2_NAMED_OMISSION")?;
    let mut r = pndr_recovery::Decoder::new(raw);
    need(
        check(r.take(10), "S30_R2_RESPONSE")? == b"PNDRS19RD\x02",
        "S30_R2_RESPONSE",
    )?;
    need(
        check(r.array::<32>(), "S30_R2_CAPACITY")? == pair.capacity.identity(),
        "S30_R2_CAPACITY",
    )?;
    let parse = |bytes: &[u8]| -> Check<cec_core::pndr_publication::Committed> {
        let p = check(
            cec_abci::pndr_transport::publication(bytes, pair.capacity),
            "S30_R2_PUBLICATION",
        )?;
        let s = check(
            cec_core::pndr_publication::Statement::parse_for_capacity(&p.statement, pair.capacity),
            "S30_R2_STATEMENT",
        )?;
        check(
            cec_core::pndr_publication::Committed::verify(
                pair,
                s,
                p.records.each_ref().map(Vec::as_slice),
            ),
            "S30_R2_AUTHENTIC_CLOSURE",
        )
    };
    let current = parse(check(r.blob(pair.capacity.max_body()), "S30_R2_CURRENT")?)?;
    let count = check(r.take(1), "S30_R2_HISTORY")?[0] as usize;
    need(
        count > 0 && count <= pair.capacity.max_transactions(),
        "S30_R2_HISTORY",
    )?;
    for _ in 0..count {
        parse(check(r.blob(pair.capacity.max_body()), "S30_R2_HISTORY")?)?;
    }
    let mut missing = Vec::new();
    for domain in 0..2 {
        let count = u16::from_be_bytes(check(r.array(), "S30_R2_OBJECTS")?) as usize;
        need(
            count > 0 && count <= pair.capacity.max_members(),
            "S30_R2_OBJECTS",
        )?;
        let mut supplied = BTreeSet::new();
        for _ in 0..count {
            let association: [u8; 140] = check(r.array(), "S30_R2_ASSOCIATION")?;
            let bytes = check(r.blob(pair.capacity.max_object()), "S30_R2_OBJECT")?;
            need(
                association[36..68] == Sha256::digest(bytes)[..],
                "S30_R2_OBJECT_BINDING",
            )?;
            supplied.insert(association);
        }
        let absent = current.statement().closure[domain]
            .members
            .iter()
            .filter(|member| !supplied.contains(*member))
            .map(|member| <[u8; 32]>::try_from(&member[36..68]).map_err(|_| "S30_R2_DIGEST"))
            .collect::<Check<BTreeSet<_>>>()?;
        need(absent.len() == 1, "S30_R2_MISSING_AUTHENTIC_DEPENDENCY")?;
        let at = domain * (140 + 32);
        let named: [u8; 140] = omitted[at..at + 140]
            .try_into()
            .map_err(|_| "S30_R2_NAMED_ASSOCIATION")?;
        need(
            current.statement().closure[domain].members.contains(&named)
                && !supplied.contains(&named)
                && named[36..68] == omitted[at + 140..at + 172],
            "S30_R2_EXACT_CRITICAL_ASSOCIATION",
        )?;
        missing.push(absent);
    }
    check(r.end(), "S30_R2_TRAILING")?;
    let shared = missing[0].intersection(&missing[1]).count();
    need(shared == 1, "S30_R2_ONE_NAMED_DEPENDENCY_BOTH_COPIES")?;
    Ok(shared)
}

fn missing_refusal(run: &Run) -> Check {
    need(run.root == Path::new(MISSING_ROOT), "S30_R2_ISOLATED_ROOT")?;
    let request = request()?;
    let probe_root = request.destination.parent().ok_or("S30_R2_OUTPUT_PARENT")?;
    let probe = check(
        crate::pndr_recovery_kit::SoftwareRecoveryKitV1::materialize(
            &crate::pndr_recovery_kit::KitImportRequest {
                check: KitCheckRequest {
                    trust: request.kit.trust.clone(),
                    factor: RecoveryFactor::SoftwareRecoveryKitV1,
                    kit: request.kit.kit.clone(),
                    worker: ArchiveWorkerPin {
                        path: request.kit.worker.path.clone(),
                        sha256: request.kit.worker.sha256,
                    },
                    workspace: probe_root.join("r2-probe-kit-check"),
                },
                destination: probe_root.join("r2-probe-original-inputs"),
            },
        ),
        "S30_R2_ORIGINAL_INPUTS",
    )?;
    let enrollment = read_private(&probe.path.join("enrollment"), 16384)?;
    let (pair, _, _) = check(
        protection::enrollment_context(&enrollment),
        "S30_R2_ORIGINAL_PAIR",
    )?;
    let response = check(
        protection::coordinator_request_for_capacity(&request.coordinator, 40, &[], pair.capacity),
        "S30_R2_ACTUAL_RESPONSE",
    )?;
    let bootstrap = read_private(&probe.path.join("replacement-bootstrap"), 262144)?;
    let (selected, objects) = check(
        crate::pndr_owner_replacement::decode_selection(&bootstrap, &response, run.now()?, true),
        "S30_R2_AUTHENTIC_SELECTION",
    )?;
    need(
        selected.anchor.arrangement_generation() == 1,
        "S30_R2_REPLACEMENT_PATH",
    )?;
    let missing = verify_missing_response(
        &pair,
        &objects.ok_or("S30_R2_OBJECT_RESPONSE")?,
        &read_private(
            &run.root
                .join("recovery/q/fault-output/missing-critical-dependency-associations"),
            2 * (140 + 32),
        )?,
    )?;
    let destination = request.destination.clone();
    let outcome = crate::pndr_owner_restore::restore(request);
    need(
        matches!(outcome, Err(crate::WalletError::Artifact))
            && destination.join("archive-work").is_dir(),
        "S30_R2_AUTHENTIC_ARCHIVE_COMPLETENESS_REFUSAL",
    )?;
    need(
        !destination.join("restore-complete").exists(),
        "S30_R2_NO_USABLE_COMPLETION",
    )?;
    let keyring = destination.join("restored/keyring");
    let guard = keyring.join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER);
    if keyring.join("pndr-publication-v1").exists() {
        let marker = read_private(&keyring.join("pndr-publication-v1"), 4096)?;
        need(
            marker.as_slice() == b"PNDR-NATIVE-GUARDED-v1\n" || guard.exists(),
            "S30_R2_RETAIN_GUARD",
        )?;
    }
    let mut config = read_json(&run.root.join("owner-2-config.json"))?;
    config["wallet_directory"] = json!(destination.join("restored/data"));
    config["restored_indexed_directory"] = json!(destination.join("restored/data"));
    config["keyring_directory"] = json!(keyring);
    config["open_mode"] = json!("published");
    let config: OwnerRuntimeConfig =
        check(serde_json::from_value(config), "S30_R2_RUNTIME_CONFIG")?;
    match OwnerRuntimeHandle::start(config) {
        Ok(actor) => {
            let _ = actor.stop();
            return Err("S30_R2_OWNER_MUST_REFUSE");
        }
        Err(_) => (),
    }
    save(
        &destination.join("s30-r2-result.json"),
        &json!({
            "result":"PASS","scope":"selected_response_omits_one_authentic_required_dependency_in_both_copies",
            "authenticated_missing_dependencies":missing,"ordinary_restore_refused":true,
            "ordinary_owner_refused":true,"usable_recovery":false,"fence_rolled_back":false,
        }),
    )
}

#[test]
#[ignore = "fresh isolated S30 supporting fixture and retained original-only restore interfaces required"]
fn supporting_phase() {
    let result = (|| -> Check {
        let run = load()?;
        match std::env::var("CEC_PNDR_S30_CHECK_PHASE")
            .map_err(|_| "S30_CHECK_PHASE")?
            .as_str()
        {
            "enroll-empty" => enroll_empty(&run),
            "opposite-reopen" => opposite_reopen(&run),
            "missing-refusal" => missing_refusal(&run),
            _ => Err("S30_CHECK_PHASE"),
        }
    })();
    if let Err(class) = result {
        eprintln!("S30_CHECK FAIL {class}");
    }
    assert!(result.is_ok(), "S30_CHECK_FAILED");
    println!("S30_CHECK PASS");
}
