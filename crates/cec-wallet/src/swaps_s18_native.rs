//! One exact S18 host. Normal protected owners and financial APIs own effects;
//! this adapter supplies only private fixture selection and finite scheduling.
use super::*;

fn identity(root: &Path) -> Check {
    super::swaps_s09_resident::identity(root)?;
    let input = root.join("identity-input.json");
    save(
        &input,
        &json!({"schema":"cec-swaps-s18-identity-v1","root":root}),
    )?;
    let result = ck(
        crate::dpos_genesis::run("identity", &input, &root.join("identities.json")),
        "S18_IDENTITY",
    )?;
    save(&root.join("owners.json"), &result["owners"])?;
    save(
        &root.join("limits.json"),
        &json!({"max_native_height":4096,"funded_seconds":604800}),
    )
}

impl Run {
    /// The three owners must already have completed intake at the caller's one
    /// signed cut and stopped. Opening supplies the actual custody and FENCE;
    /// one checked view serves balance projection and trade closure together.
    pub(super) fn s18_snapshot(&self, target: u64) -> Check {
        need(self.swaps_s18_journey(), "S18_SNAPSHOT_EXACT_SCOPE")?;
        let n = std::env::var("CEC_SWAPS_S18_OWNER")
            .map_err(|_| "S18_SNAPSHOT_OWNER")?
            .parse::<usize>()
            .map_err(|_| "S18_SNAPSHOT_OWNER")?;
        let label = std::env::var("CEC_SWAPS_S18_LABEL").map_err(|_| "S18_SNAPSHOT_LABEL")?;
        need(
            n < 3
                && super::swaps_s09_resident::valid_label(&label)
                && std::env::var("CEC_SWAPS_S18_HEIGHT")
                    .ok()
                    .and_then(|h| h.parse::<u64>().ok())
                    == Some(target),
            "S18_SNAPSHOT_EXPLICIT_OWNER_CUT",
        )?;
        let restored = n == 1 && self.s18_restored_selected();
        need(
            UnixStream::connect(self.owner(n).join("owner.sock")).is_err(),
            "S18_SNAPSHOT_OWNER_MUST_BE_STOPPED",
        )?;
        let config = self.config(n, target, false)?;
        let mut owner = self.published(n, &config)?;
        need(
            owner.root == self.owner(n),
            "S18_SNAPSHOT_ACTUAL_SELECTED_OWNER",
        )?;
        let generation = owner
            .wallet
            .store
            .joint_head()
            .map_err(|_| "S18_SNAPSHOT_CURRENT_HEAD")?
            .publication_authority()
            .ok_or("S18_SNAPSHOT_CURRENT_PUBLICATION_AUTHORITY")?
            .generation();
        need(
            !restored || generation > 0,
            "S18_SNAPSHOT_REQUIRES_ACTUAL_CURRENT_FENCE",
        )?;
        let actual = ck(
            crate::swap_owner::native_context(&owner.view),
            "S18_SNAPSHOT_NATIVE_CONTEXT",
        )?;
        ck(
            owner.wallet.store.audit_swap_owner(),
            "S18_SNAPSHOT_TRADE_CLOSURE",
        )?;
        ck(
            owner.wallet.store.audit_swap_native_context(&actual),
            "S18_SNAPSHOT_TRADE_CONTEXT",
        )?;
        ck(
            crate::wallet_store::pndr_recovery::audit_swap_native_history(
                &mut owner.wallet.store,
                &mut owner.view,
                self.genesis.ledger().descriptor(),
            ),
            "S18_SNAPSHOT_NATIVE_ESCROW_HISTORY",
        )?;
        let ids = ck(
            owner.wallet.store.swap_trade_ids(),
            "S18_SNAPSHOT_TRADE_IDS",
        )?;
        let basename = format!("s18-{label}-reopened-owner-{n}-snapshot.json");
        let snapshot_path = if restored {
            self.swap_result_directory(n).join(&basename)
        } else {
            self.root.join(&basename)
        };
        let projection = self.snapshot_value_with_owner(
            n,
            target,
            &format!("s18-{label}-reopened-owner-{n}"),
            &mut owner,
        )?;
        new_dir(&self.swap_result_directory(n))?;
        save(&snapshot_path, &projection)?;
        save(
            &self
                .swap_result_directory(n)
                .join(format!("state-{label}-{n}.json")),
            &json!({"height":owner.view.height(),"consensus_time":owner.view.consensus_time(),
                "native_context":actual,"disk_reopened":true,"restored":restored,
                "writer_generation":generation,"snapshot":snapshot_path,
                "trade_ids":ids.iter().map(hex::encode).collect::<Vec<_>>(),"trade_closure_audited":true}),
        )
    }

    /// An independently pinned pre-loss cut chooses the trade. Current protected
    /// originals, signed Terms and native notes establish its actual closure.
    pub(super) fn s18_onward_inputs(&self, target: u64) -> Check<Value> {
        fn exact_hash(value: &str) -> Check<Id> {
            let digest = hash(value)?;
            need(
                hex::encode(digest) == value,
                "S18_CANONICAL_FINAL_SELECTION_HASH",
            )?;
            Ok(digest)
        }
        need(
            self.s18_restored_selected(),
            "S18_ONWARD_RECOVERED_OWNER_REQUIRED",
        )?;
        let path = self.root.join("recovery-inputs/final-selection.json");
        let raw = read(&path, 16384)?;
        let selected = std::env::var("CEC_SWAPS_S18_FINAL_SELECTION_SHA256")
            .map_err(|_| "S18_INDEPENDENT_FINAL_SELECTION_PIN")?;
        need(
            <Id>::from(Sha256::digest(&raw)) == exact_hash(&selected)?,
            "S18_FINAL_SELECTION_SHA256",
        )?;
        let selection = ck(
            cec_core::cj::parse_unique(&raw, 16384),
            "S18_FINAL_SELECTION_CODEC",
        )?;
        ck(
            cec_core::cj::exact_fields(
                &selection,
                &[
                    "schema",
                    "root",
                    "terms_digest_hex",
                    "native_checkpoint_hex",
                    "swap_intended_sha256",
                ],
            ),
            "S18_FINAL_SELECTION_FIELDS",
        )?;
        need(
            selection["schema"] == "cec-swaps-s18-final-selection-v1"
                && selection["root"] == json!(self.root),
            "S18_FINAL_SELECTION_SCOPE",
        )?;
        let terms = exact_hash(
            selection["terms_digest_hex"]
                .as_str()
                .ok_or("S18_FINAL_TERMS_DIGEST")?,
        )?;
        let checkpoint = exact_hash(
            selection["native_checkpoint_hex"]
                .as_str()
                .ok_or("S18_FINAL_NATIVE_CHECKPOINT")?,
        )?;
        let intended_hash = exact_hash(
            selection["swap_intended_sha256"]
                .as_str()
                .ok_or("S18_FINAL_SWAP_EXPECTATION")?,
        )?;
        let intended_raw = read(&self.root.join("checkpoints/swap-intended.json"), 262144)?;
        need(
            <Id>::from(Sha256::digest(&intended_raw)) == intended_hash,
            "S18_PRELOSS_SWAP_EXPECTATION_SHA256",
        )?;
        let intended = ck(
            cec_core::cj::parse_unique(&intended_raw, 262144),
            "S18_PRELOSS_SWAP_EXPECTATION",
        )?;
        ck(
            cec_core::cj::exact_fields(
                &intended,
                &["inputs", "selection_digest", "journal", "native_checkpoint"],
            ),
            "S18_PRELOSS_SWAP_EXPECTATION_FIELDS",
        )?;
        need(
            exact_hash(
                intended["native_checkpoint"]
                    .as_str()
                    .ok_or("S18_PRELOSS_NATIVE_CHECKPOINT")?,
            )? == checkpoint,
            "S18_INDEPENDENT_PRELOSS_CHECKPOINT",
        )?;
        let inputs: crate::swap_recovery::CaptureInputs = ck(
            serde_json::from_value(intended["inputs"].clone()),
            "S18_PRELOSS_CAPTURE_INPUTS",
        )?;
        let signed = ck(
            cec_swap_core::nam_terms::SignedTerms::from_canonical(&inputs.signed_terms),
            "S18_PRELOSS_SIGNED_TERMS",
        )?;
        need(
            inputs.backend == crate::swap_recovery::Backend::Bitcoin
                && inputs.role == cec_swap_core::nam_terms::Role::ExternalContributor
                && ck(signed.verify(), "S18_PRELOSS_TERMS_SIGNATURES")? == terms
                && signed.offer.terms.beneficiaries.native_claim == inputs.owner,
            "S18_INDEPENDENT_SELECTED_BOB_TRADE",
        )?;
        let outputs = self.swap_result_directory(1);
        let result: Value = ck(
            serde_json::from_slice(&read(&outputs.join("onward.json"), 32768)?),
            "S18_ONWARD_RESULT",
        )?;
        let claim: Value = ck(
            serde_json::from_slice(&read(&outputs.join("native-claim-financial.json"), 32768)?),
            "S18_ORIGINAL_CLAIM_CAPTURE",
        )?;
        need(
            claim["trade_id"] == hex::encode(inputs.trade),
            "S18_CHECKPOINT_ORIGINAL_CLAIM_TRADE",
        )?;
        let mut result =
            self.swaps_claim_onward_inputs(target, &result, &claim, terms, 29, Some(inputs.owner))?;
        result["preloss_native_checkpoint"] = hex::encode(checkpoint).into();
        result["final_selection_sha256"] = selected.into();
        result["terms_digest"] = hex::encode(terms).into();
        result["retained_bob_fee_change"] = 29.into();
        Ok(result)
    }

    /// Join genuine eligible owner notes to the authenticated initial commitments.
    /// S18 has independent buyer fee capital; S09's zero-buyer/bootstrap claim is
    /// deliberately absent. Validator financial custody belongs to other roots.
    pub(super) fn s18_genesis_inputs(&self, target: u64) -> Check<Value> {
        need(self.swaps_s18_journey(), "S18_GENESIS_SCOPE")?;
        let genesis = self.genesis.ledger().descriptor().nam_genesis();
        let mut selected = serde_json::Map::new();
        for (index, name, expected) in [
            (0, "alice", vec![1000]),
            (1, "bob", vec![30]),
            (2, "carol", vec![30, 40]),
        ] {
            let mut owner = self.published(index, &self.config(index, target, false)?)?;
            let notes = ck(owner.wallet.store.nam_notes(None, 128), "S18_GENESIS_NOTES")?;
            let mut rows = Vec::new();
            for note in notes {
                let opening = ck(note.opening(), "S18_GENESIS_OPENING")?;
                need(
                    opening.asset == cec_nam::note::NATIVE,
                    "S18_NATIVE_ACTOR_STOCK_ONLY",
                )?;
                ck(
                    owner.wallet.pndr_eligible(&mut owner.view, note.nullifier),
                    "S18_INITIAL_NOTE_ELIGIBLE",
                )?;
                need(
                    genesis
                        .commitments()
                        .get(note.position as usize)
                        .map(|c| c.bytes())
                        == Some(note.commitment),
                    "S18_AUTHENTICATED_GENESIS_COMMITMENT",
                )?;
                rows.push((opening.amount, note.nullifier, note.commitment));
            }
            rows.sort();
            need(
                rows.iter().map(|r| r.0).collect::<Vec<_>>() == expected,
                "S18_EXACT_INITIAL_ACTOR_INVENTORY",
            )?;
            selected.insert(name.into(), json!(rows.iter().map(|(amount,nf,cm)|
                json!({"amount":amount,"nullifier":hex::encode(nf),"commitment":hex::encode(cm)})).collect::<Vec<_>>()));
        }
        selected.insert("selected_initial_atoms".into(), 1100.into());
        selected.insert(
            "genesis_issued".into(),
            genesis
                .allocations()
                .native()
                .genesis_issued
                .to_string()
                .into(),
        );
        Ok(Value::Object(selected))
    }
}

#[test]
#[ignore = "exact S18 controller, matching artifacts and actual native/Core services required"]
fn native_swaps_s18_phase() {
    let result = (|| -> Check {
        // Only this selected owner consumes the inherited scheduling channel.
        // Genesis/history loading may spawn helpers before the later handoff.
        if let Ok(fd) = std::env::var("CEC_NAM_NATIVE_READY_FD") {
            native_ready_fd_cloexec(fd.parse().map_err(|_| "NATIVE_READY_FD")?)?;
        }
        let root = PathBuf::from(std::env::var_os("CEC_SWAPS_S18_ROOT").ok_or("S18_ROOT")?);
        need(
            cec_core::pndr_swaps_s18_binding::is_fixture_root(&root),
            "S18_EXACT_ROOT",
        )?;
        ck(
            crate::pndr_owner_backend::bitcoin::seal_inherited_core_process_descriptors(),
            "S18_EARLY_CORE_DESCRIPTOR_SEAL",
        )?;
        let _selected = TestEnvironment::set("CEC_NAM_PAYMENTS_ROOT", &root);
        let phase = std::env::var("CEC_SWAPS_S18_PHASE").map_err(|_| "S18_PHASE")?;
        if phase == "identity" {
            return identity(&root);
        }
        let run = Run::load()?;
        need(
            run.swaps_s18_journey()
                && run.genesis.ledger().descriptor().swaps_s18_local()
                && run
                    .genesis
                    .ledger()
                    .staking()
                    .ok_or("S18_STAKING")?
                    .config()
                    .epoch_blocks()
                    == 5,
            "S18_AUTHENTICATED_PROFILE_AND_FIVE_BLOCK_EPOCH",
        )?;
        if phase == "validate-profile" {
            return Ok(());
        }
        let target = std::env::var("CEC_SWAPS_S18_HEIGHT")
            .unwrap_or_else(|_| "1".into())
            .parse::<u64>()
            .map_err(|_| "S18_HEIGHT")?;
        match phase.as_str() {
            "native-context" => save(
                &root.join("native-context.json"),
                &ck(
                    crate::swap_owner::native_context_for_descriptor(
                        run.genesis.ledger().descriptor(),
                    ),
                    "S18_NATIVE_CONTEXT",
                )?,
            ),
            "create" => run.create(),
            "continue-create" => run.s18_continue_create(),
            "prepare-retention" => super::swaps_s18_retention::prepare_offline(&run),
            "protect" => run.protect(),
            "contacts" => run.contacts(),
            "config" => {
                let n = std::env::var("CEC_SWAPS_S18_OWNER")
                    .map_err(|_| "S18_OWNER")?
                    .parse::<usize>()
                    .map_err(|_| "S18_OWNER")?;
                need(n < run.protected_owner_count(), "S18_OWNER_SCOPE")?;
                save(
                    &root.join(format!("owner-{n}-config.json")),
                    &run.config(n, target, false)?,
                )
            }
            "trade-requests" => run.s09_trade_requests(target),
            "genesis-inputs" => save(
                &root.join("genesis-inputs.json"),
                &run.s18_genesis_inputs(target)?,
            ),
            "onward-inputs" => save(
                &run.swap_result_directory(1).join("onward-inputs.json"),
                &run.s18_onward_inputs(target)?,
            ),
            "capture-command" => {
                let path = PathBuf::from(
                    std::env::var_os("CEC_SWAPS_S18_REQUEST").ok_or("S18_CAPTURE_REQUEST")?,
                );
                let request: Value = ck(
                    serde_json::from_slice(&read(&path, 65536)?),
                    "S18_CAPTURE_REQUEST",
                )?;
                let label = request["label"].as_str().ok_or("S18_CAPTURE_LABEL")?;
                need(
                    !label.is_empty()
                        && label.len() <= 80
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                    "S18_CAPTURE_LABEL",
                )?;
                let owner = request["owner"]
                    .as_u64()
                    .filter(|n| *n < 3)
                    .ok_or("S18_CAPTURE_OWNER")? as usize;
                need(
                    path == root
                        .join(if run.s18_restored_selected() {
                            "recovery-inputs/requests"
                        } else {
                            "requests"
                        })
                        .join(format!("{label}.json"))
                        && request["schema"] == "cec-swaps-s18-capture-v1",
                    "S18_CAPTURE_SCOPE",
                )?;
                run.swaps_command_capture(
                    owner,
                    target,
                    label,
                    request["command"].as_str().ok_or("S18_CAPTURE_COMMAND")?,
                    request.get("native_observation"),
                )
            }
            "snapshot" => run.s18_snapshot(target),
            "retain-services" => super::swaps_s18_retention::retain(&run),
            // No legacy one-shot financial actor or S09 exception controller.
            "resident-bob" if run.s18_restored_selected() => {
                super::swaps_s18_recovered_resident::run(&run, target)
            }
            "service-bootstrap"
            | "resident-alice"
            | "resident-bob"
            | "resident-carol"
            | "resident-validator3" => super::swaps_s09_resident::dispatch(&run, &phase, target),
            "capture-native-master" | "import-native-master" | "activate-native-master" => {
                super::swaps_s18_master::dispatch(&run, &phase, target)
            }
            "dpos-prepare" | "dpos-submit" | "dpos-capture" => {
                super::swaps_s18_dpos::dispatch(&run, &phase, target)
            }
            _ => super::swaps_s18_recovery::dispatch(&run, &phase, target),
        }
    })();
    if let Err(class) = &result {
        eprintln!("SWAPS_S18_PHASE_FAIL class={class}");
    }
    assert!(result.is_ok(), "SWAPS_S18_PHASE_FAILED");
    println!("SWAPS_S18_PHASE_PASS");
}
