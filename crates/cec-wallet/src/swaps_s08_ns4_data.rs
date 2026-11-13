// NS4 offline DATA intake preflight. This deliberately does not construct Run,
// call its recovery diagnostic, open a writer, or interpret an expired clock as
// authority. Existing guarded heads retain their exclusive read-only leases.
const NS4_ORIGINAL_COMMAND: &str = "a6a0443b3d4a5619071227d2dd45687e";
const NS4_ORIGINAL_NATIVE: &str =
    "ec00acd69fd5df4ecb2a19f691da54f41fb418eb946357f68e43323c2fae39ab";
const NS4_ORIGINAL_PREPARATION: &str =
    "f595332ee3f8dc5ff218dd20ec46f14e345128bdc0c6317b53bfd64953f7b811";
const NS4_ORIGINAL_TX: &str = "b8da696da80e8bf3b296b55dd1f0a66c6093483b29437b5378de3c68e8217592";
const NS4_NS3_SELECTION: &str = "e9bb66de54a95f435a12efd05287ec920e8fb2e531fd11295d4d32b976f357fc";

fn ns4_data_pending(keyring: &Path, selection: Id) -> Check<Value> {
    let mut rows = Vec::new();
    for kind in ["private", "history"] {
        let path = keyring.join(format!("pndr-prepared-{kind}-{}", hex::encode(selection)));
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("S08_NS4_PENDING_METADATA".into()),
            Ok(_) => rows.push(json!({"kind":kind,
                "sha256_hex":hex::encode(Sha256::digest(read(&path, 65 << 20)?)),
                "payload_authentication":"NOT_CHECKED_OFFLINE",
                "reconciliation":"EXACT_ORIGINAL_NORMAL_PATH_REQUIRED"})),
        }
    }
    Ok(json!(rows))
}

fn ns4_guarded_owner_data(
    root: &Path,
    genesis: &ApplicationGenesis,
    bob: bool,
) -> Check<(Value, cec_abci::joint_head::ProtectedReadLease)> {
    let owner = root.join(if bob { "restored/bob" } else { "w/p" });
    let indexed = owner.join(if bob {
        "restored/data"
    } else {
        "wallet/indexed-objects-v2"
    });
    let keyring = owner.join(if bob { "restored/keyring" } else { "keyring" });
    let head_path = keyring.join("current-head");
    let marker_path = keyring.join("pndr-publication-v1");
    let head_before = read(&head_path, 1 << 20)?;
    let marker_before = read(&marker_path, 65536)?;
    let wallet_before = read(&keyring.join("llwr-wallet-id"), 32)?;
    let wallet: Id = wallet_before
        .as_slice()
        .try_into()
        .map_err(|_| "S08_NS4_WALLET_ID")?;
    let c = genesis.ledger().context();
    let head = ck(
        cec_abci::joint_head::OpenedJointHead::open_guarded(
            &keyring,
            &indexed.join("objects"),
            cec_abci::joint_head::Context {
                network: c.network,
                config: c.config,
                profile: c.profile,
                genesis: genesis.ledger().genesis_hash(),
            },
            wallet,
        ),
        "S08_NS4_GUARDED_OPEN",
    )?;
    need(
        matches!(
            head.check_writable(),
            Err(cec_abci::joint_head::Error::Poisoned)
        ) && ck(head.selected_head_bytes(), "S08_NS4_HEAD")? == head_before,
        "S08_NS4_READ_ONLY_SELECTED_HEAD",
    )?;
    let selection = ck(head.selection_hash(), "S08_NS4_SELECTION")?;
    let generation = ck(head.generation(), "S08_NS4_GENERATION")?;
    let height = ck(head.replay_height(), "S08_NS4_HEIGHT")?;
    let lease = ck(head.protected_read_lease(), "S08_NS4_LEASE")?;
    let pending_before = ns4_data_pending(&keyring, selection)?;
    let pending_absent = match head.check_successor_handoff_source() {
        Ok(()) => true,
        Err(cec_abci::joint_head::Error::Poisoned) => false,
        Err(_) => return Err("S08_NS4_PENDING_CHECK".into()),
    };
    need(
        pending_absent == (pending_before == json!([])),
        "S08_NS4_PENDING_JOIN",
    )?;
    let mut store = ck(
        crate::wallet_store::WalletStore::open_joint(&indexed, head),
        "S08_NS4_AUTHENTICATED_STORE",
    )?;
    // Complete the unchanged-source checks even when a domain projection fails.
    let projection = (|| -> Check<Value> {
        ck(store.audit(), "S08_NS4_INDEX_AUDIT")?;
        let progress = ck(store.pndr_progress(), "S08_NS4_RECEIVE_PROGRESS")?;
        need(progress.delivered <= 65536, "S08_NS4_FRAME_BOUND")?;
        let mut frames = Vec::new();
        for sequence in 1..=progress.delivered {
            let frame = ck(store.pndr_delivery(sequence), "S08_NS4_DELIVERY")?;
            let state = ck(
                store.pndr_delivery_state(sequence),
                "S08_NS4_DELIVERY_STATE",
            )?;
            ck(
                cec_crypto::pndr_nd1::parse_frame(
                    &frame.frame,
                    cec_crypto::pndr_nd1::Purpose::Delivery,
                ),
                "S08_NS4_FRAME_SHAPE",
            )?;
            let association = state
                .nullifier
                .as_ref()
                .map(|nf| store.pndr_association(nf))
                .transpose()
                .map_err(|_| "S08_NS4_ASSOCIATION")?
                .flatten();
            let disposition = match state.disposition {
                crate::wallet_store::pndr_import::ImportDisposition::WaitingKey => "WaitingKey",
                crate::wallet_store::pndr_import::ImportDisposition::Pending => "Pending",
                crate::wallet_store::pndr_import::ImportDisposition::Imported => "Imported",
                crate::wallet_store::pndr_import::ImportDisposition::Refused => "Refused",
            };
            frames.push(json!({"sequence":sequence,
                "frame_sha256":hex::encode(Sha256::digest(&frame.frame)),
                "cursor_sha256":hex::encode(Sha256::digest(&frame.cursor)),
                "disposition":disposition,"next_payment":state.next_payment,
                "association_transaction":association.map(|row| hex::encode(row.tid))}));
        }
        let original = if bob {
            let amendment = read(
                &root.join(cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE),
                65536,
            )?;
            let target = ck(
                crate::wallet_store::pndr_workflow_store::contact_recovery_target(&amendment),
                "S08_NS4_ORIGINAL_TARGET",
            )?;
            need(
                hex::encode(target.command) == NS4_ORIGINAL_COMMAND
                    && hex::encode(target.native) == NS4_ORIGINAL_NATIVE,
                "S08_NS4_ORIGINAL_IDENTITIES",
            )?;
            let consumed = ck(
                store.pndr_contact_recovery(&target.native),
                "S08_NS4_CONSUMPTION_PAIR",
            )?
            .ok_or("S08_NS4_CONSUMPTION_MISSING")?;
            let preparation = ck(
                store.pndr_contact_recovery_preparation(target.command, target.native, &amendment),
                "S08_NS4_PREPARATION",
            )?;
            need(
                hex::encode(preparation) == NS4_ORIGINAL_PREPARATION
                    && consumed.grant.base.binding.command == target.command
                    && consumed.grant.base.binding.native_command == target.native
                    && consumed.grant.base.binding.preparation == preparation,
                "S08_NS4_CONSUMED_PREPARATION_JOIN",
            )?;
            let operation = ck(
                store.pndr_workflow_operation(&target.command),
                "S08_NS4_OPERATION",
            )?
            .ok_or("S08_NS4_OPERATION_MISSING")?;
            let status = ck(
                store.pndr_retained_contact_proof_status(&operation, &amendment),
                "S08_NS4_RETAINED_RESULT",
            )?;
            let crate::wallet_v2::pndr_send::ContactRetainedProofStatus::Complete {
                transaction,
                candidate_sha256,
            } = status
            else {
                return Err("S08_NS4_RETAINED_RESULT_INCOMPLETE".into());
            };
            let outbox = ck(store.pndr_outbox(&target.native), "S08_NS4_OUTBOX")?
                .ok_or("S08_NS4_OUTBOX_MISSING")?;
            let result_path = root.join("results/native-onward.json");
            let result = ck(
                cec_core::cj::parse_unique(&read(&result_path, 65536)?, 65536),
                "S08_NS4_RESULT",
            )?;
            let inputs = ck(
                cec_core::cj::parse_unique(
                    &read(&root.join("results/native-onward-inputs.json"), 65536)?,
                    65536,
                ),
                "S08_NS4_INPUTS",
            )?;
            need(
                hex::encode(transaction) == NS4_ORIGINAL_TX
                    && outbox.tx == transaction
                    && <Id>::from(Sha256::digest(&outbox.bytes)) == candidate_sha256
                    && result["schema"] == "cec-swaps-s08-transfer-result-v1"
                    && result["command"] == NS4_ORIGINAL_COMMAND
                    && result["transaction"] == NS4_ORIGINAL_TX
                    && result["amount"] == 39
                    && result["fee"] == 1
                    && result["asset_hex"] == hex::encode(cec_nam::note::NATIVE)
                    && result["required_input"] == hex::encode(target.input)
                    && inputs["transaction"] == NS4_ORIGINAL_TX
                    && inputs["candidate_sha256"] == hex::encode(candidate_sha256)
                    && inputs["required_input"] == hex::encode(target.input)
                    && inputs["inputs"] == json!([hex::encode(target.input)]),
                "S08_NS4_ORIGINAL_RESULT_JOIN",
            )?;
            json!({"owner_command":NS4_ORIGINAL_COMMAND,"native_command":NS4_ORIGINAL_NATIVE,
                "preparation_sha256":NS4_ORIGINAL_PREPARATION,"transaction":NS4_ORIGINAL_TX,
                "consumption_pair":"CONSUMED_MATCHING_PAIR",
                "consumed_record_sha256":hex::encode(Sha256::digest(ck(serde_json::to_vec(&consumed), "S08_NS4_CONSUMED_ENCODING")?)),
                "candidate_sha256":hex::encode(candidate_sha256),"result_sha256":pin(&result_path)?.sha256_hex,
                "public_inclusion":"NOT_CHECKED_OFFLINE"})
        } else {
            Value::Null
        };
        Ok(json!({"selected_head_sha256":hex::encode(selection),
            "publication_marker_sha256":hex::encode(Sha256::digest(&marker_before)),
            "generation":generation,"selected_replay_height":height,
            "pending_publication_absent":pending_absent,"pending_publications":pending_before,
            "receive_progress":{"delivered":progress.delivered,"reconciled":progress.reconciled,
                "completed":progress.completed,"cursor_sha256":hex::encode(Sha256::digest(&progress.cursor))},
            "delivery_frames":frames,"original":original,
            "receiving_eligibility":"NOT_CHECKED_OFFLINE","spendability":"NOT_CHECKED_OFFLINE"}))
    })();
    let head = ck(store.joint_head(), "S08_NS4_HEAD")?;
    let pending_after = match head.check_successor_handoff_source() {
        Ok(()) => true,
        Err(cec_abci::joint_head::Error::Poisoned) => false,
        Err(_) => return Err("S08_NS4_PENDING_CHECK".into()),
    };
    need(
        pending_after == pending_absent
            && ns4_data_pending(&keyring, selection)? == pending_before
            && ck(head.selection_hash(), "S08_NS4_SELECTION")? == selection
            && ck(head.selected_head_bytes(), "S08_NS4_HEAD")? == head_before
            && ck(head.generation(), "S08_NS4_GENERATION")? == generation
            && read(&head_path, 1 << 20)? == head_before
            && read(&marker_path, 65536)? == marker_before
            && read(&keyring.join("llwr-wallet-id"), 32)? == wallet_before
            && matches!(
                store.check_native_writable(),
                Err(crate::WalletError::PersistenceUncertain)
            ),
        "S08_NS4_UNCHANGED_READ_ONLY_SOURCE",
    )?;
    ck(lease.check_current(), "S08_NS4_LEASE")?;
    Ok((projection?, lease))
}

#[test]
#[ignore = "NS4 offline retained DATA only; no clock, services, writer, proof or publication"]
fn swaps_s08_ns4_guarded_data_preflight() {
    let result = (|| -> Check {
        use cec_core::pndr_swaps_s08_extension::{
            OperationalExecutionPaths, VerifiedReaderAdoption,
        };
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S08_ROOT").ok_or("S08_NS4_ROOT")?);
        need(
            root == Path::new(cec_core::pndr_swaps_s08_extension::RUN_ROOT)
                && std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION").is_none()
                && std::env::var_os("CEC_SWAPS_S08_TAIL_SDK_CORRECTION_SHA256").is_none(),
            "S08_NS4_EXACT_DATA_ROOT",
        )?;
        let report = PathBuf::from(
            std::env::var_os("CEC_SWAPS_S08_NS4_DATA_REPORT").ok_or("S08_NS4_REPORT")?,
        );
        let scratch = root.parent().ok_or("S08_NS4_REPORT")?.join("ns4");
        need(
            report.parent() == Some(scratch.as_path())
                && !report.exists()
                && ck(std::fs::canonicalize(&scratch), "S08_NS4_REPORT_PARENT")? == scratch,
            "S08_NS4_NEW_PRIVATE_REPORT_ONLY",
        )?;
        ck(
            setup::private_directory(&scratch),
            "S08_NS4_PRIVATE_REPORT_PARENT",
        )?;
        let paths = ck(
            OperationalExecutionPaths::for_ordinal(14),
            "S08_NS4_HISTORICAL_SLOT",
        )?;
        let _permit = TestEnvironment::set(
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION",
            &root.join(paths.permit_file()),
        );
        let _selection = TestEnvironment::set(
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_SELECTION",
            &root.join(&paths.selection),
        );
        let _clock = TestEnvironment::set(
            "CEC_SWAPS_S08_OPERATIONAL_EXTENSION_CLOCK",
            &root.join(&paths.clock),
        );
        let mut sources = Vec::new();
        for relative in [
            "runtime.json",
            "native/manifest.json",
            "native/engine-genesis.json",
            "native/pndr-local-authorization.json",
            paths.selection.as_str(),
            paths.roles.as_str(),
            paths.reader_adoption.as_str(),
            paths.permit_file(),
            cec_core::pndr_swaps_s08_extension::CONTACT_MASTER_FILE,
            "results/native-onward.json",
            "results/native-onward-inputs.json",
        ] {
            sources.push(pin(&root.join(relative))?);
        }
        need(
            pin(&root.join(&paths.selection))?.sha256_hex == NS4_NS3_SELECTION,
            "S08_NS4_INSTALLED_NS3_SELECTION",
        )?;
        let input = ck(
            cec_core::cj::parse_unique(&read(&root.join("runtime.json"), 65536)?, 65536),
            "S08_NS4_RUNTIME",
        )?;
        let native = root.join("native");
        need(
            input["schema"] == "cec-swaps-s08-runtime-v1"
                && input["native_directory"].as_str() == native.to_str(),
            "S08_NS4_RUNTIME_CONTEXT",
        )?;
        let manifest = ck(
            cec_core::cj::parse_unique(&read(&native.join("manifest.json"), 4 << 20)?, 4 << 20),
            "S08_NS4_MANIFEST",
        )?;
        let (extension, selected) =
            swaps_s08_operational_selection(&root)?.ok_or("S08_NS4_SELECTION")?;
        let roles_pin = ck(
            serde_json::from_value(selected["roles"].clone()),
            "S08_NS4_ROLES_PIN",
        )?;
        let roles = sdk_pinned_json(&roles_pin, &root.join(&paths.roles), 1 << 20)?;
        check_swaps_s08_operational_retained_roles(&input["roles"], &roles, &selected)?;
        let adoption_pin: PinnedFile = ck(
            serde_json::from_value(roles["_build_metadata"]["reader_adoption"].clone()),
            "S08_NS4_ADOPTION_PIN",
        )?;
        need(
            adoption_pin.path == root.join(&paths.reader_adoption),
            "S08_NS4_ADOPTION_PATH",
        )?;
        let adoption = ck(
            VerifiedReaderAdoption::verify(
                &ck(adoption_pin.private_bytes(16384), "S08_NS4_ADOPTION")?,
                &extension,
            ),
            "S08_NS4_ADOPTION",
        )?;
        ck(adoption.check_current(), "S08_NS4_HISTORICAL_READER_CHAIN")?;
        let helper = sdk_worker_role(
            &root,
            &native,
            &manifest,
            &input["roles"],
            &roles,
            "helper",
            Some(&paths),
        )?;
        let profile = ck(
            cec_abci::cli::NamProfileFiles::load(&native.join("profile")),
            "S08_NS4_PROFILE",
        )?;
        let genesis = ck(
            ApplicationGenesis::load_swaps_s08_local_with_cancel(
                &helper.path,
                &native.join("engine-genesis.json"),
                hash(
                    manifest["engine_genesis_sha256"]
                        .as_str()
                        .ok_or("S08_NS4_ENGINE")?,
                )?,
                hash(
                    manifest["config_hash_hex"]
                        .as_str()
                        .ok_or("S08_NS4_CONFIG")?,
                )?,
                profile.artifacts(),
                profile.trust(),
                &read(&native.join("pndr-local-authorization.json"), 262144)?,
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(120),
            ),
            "S08_NS4_GENESIS",
        )?;
        let genesis = ck(
            genesis.with_operational_extension(extension),
            "S08_NS4_EXTENSION_DATA",
        )?;
        for owner in ["restored/bob/restored/keyring", "w/p/keyring"] {
            for name in ["current-head", "pndr-publication-v1", "llwr-wallet-id"] {
                sources.push(pin(&root.join(owner).join(name))?);
            }
        }
        // Both exclusive locks remain held through final source checks and report
        // publication; one owner's projection cannot race the other's reader.
        let (bob, bob_lease) = ns4_guarded_owner_data(&root, &genesis, true)?;
        let (alice, alice_lease) = ns4_guarded_owner_data(&root, &genesis, false)?;
        for source in &sources {
            need(
                pin(&source.path)?.sha256_hex == source.sha256_hex,
                "S08_NS4_SOURCE_CHANGED",
            )?;
        }
        ck(bob_lease.check_current(), "S08_NS4_BOB_FINAL_LEASE")?;
        ck(alice_lease.check_current(), "S08_NS4_ALICE_FINAL_LEASE")?;
        let original = bob["original"].clone();
        ck(
            setup::write_new(
                &report,
                &ck(
                    serde_json::to_vec(&json!({
            "schema":"cec-swaps-s08-ns4-guarded-data-v1","status":"PASS",
            "scope":"AUTHENTICATED_LOCAL_SELECTED_DATA_ONLY","ns3_selection_sha256":NS4_NS3_SELECTION,
            "original":original,"bob":bob,"alice":alice,"sources":sources,
            "source_unchanged":true,"financial_authority":false,"services_started":false,
            "actor_started":false,"selected_state_writes":false,
            "proof_generation":false,"publication":false,"live_clock_authority":false,
            "public_inclusion":"NOT_CHECKED_OFFLINE","final_replay":"NOT_RUN"})),
                    "S08_NS4_REPORT_ENCODING",
                )?,
            ),
            "S08_NS4_REPORT_WRITE",
        )?;
        eprintln!(
            "S08_NS4_GUARDED_DATA_PASS source_unchanged=true services_started=false selected_state_writes=false financial_authority=false"
        );
        Ok(())
    })();
    assert!(result.is_ok(), "{}", result.err().unwrap_or_default());
}
