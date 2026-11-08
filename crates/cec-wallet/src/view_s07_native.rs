//! One genuine protected-owner S07 journey; no alternative financial API.
use super::*;
use crate::pndr_disclosure::{DisclosureRole, DisclosureSelector};
use crate::pndr_snapshot::{SnapshotMode, SnapshotPreview, SnapshotRequest};

fn env(name: &str) -> Check<String> {
    std::env::var(name).map_err(|_| format!("VIEW_S07_{name}"))
}
fn number(name: &str) -> Check<u64> {
    env(name)?.parse().map_err(|_| "VIEW_S07_INTEGER".into())
}

impl Run {
    fn view_s07_scope(&self) -> Check {
        need(
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS
                .iter()
                .any(|root| self.root == Path::new(root)),
            "VIEW_S07_EXACT_ROOT",
        )?;
        need(
            self.genesis
                .ledger()
                .staking()
                .ok_or("VIEW_S07_STAKING")?
                .config()
                .epoch_blocks()
                == 5,
            "VIEW_S07_ACTUAL_FIVE_BLOCK_EPOCH",
        )
    }
    pub(super) fn view_s07_profile(&self) -> Check {
        self.view_s07_scope()?;
        let c = self.genesis.ledger().context();
        let control_profile = ck(
            cec_disclosure::control::profile_identity(),
            "VIEW_S07_CONTROL_PROFILE",
        )?;
        need(
            self.genesis
                .ledger()
                .registry()
                .tokens()
                .contains_key(&[1; 32]),
            "VIEW_S07_TOKEN_ADMITTED",
        )?;
        save(
            &self.root.join("results/view-s07-profile.json"),
            &json!({
                "status":"PASS","profile":"DposS06Local","epoch_blocks":5,
                "network":hex::encode(c.network),"config":hex::encode(c.config),
                "proof_profile":hex::encode(c.profile),"genesis":hex::encode(self.genesis.ledger().genesis_hash()),
                "control_profile":hex::encode(control_profile),
                "engine_genesis_sha256":hex::encode(self.genesis.engine_sha256()),
                "native_asset":hex::encode([0;32]),"token_asset":hex::encode([1;32])
            }),
        )
    }
    fn view_s07_workflow(&self, label: &str) -> Check<[u8; 16]> {
        let saved: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("requests/{label}-approval.json")),
                16384,
            )?),
            "VIEW_S07_APPROVAL",
        )?;
        ck(
            hex::decode(saved["command"].as_str().ok_or("VIEW_S07_COMMAND")?),
            "VIEW_S07_COMMAND",
        )?
        .try_into()
        .map_err(|_| "VIEW_S07_COMMAND".into())
    }
    /// Read only after the driver's ordinary sync/import has settled. Full
    /// selected durable DATA includes recovery/protection rows as well as the
    /// financial metadata, locks, intents, outboxes and workflow dispositions.
    fn view_s07_financial(
        &self,
        n: usize,
        target: u64,
    ) -> Check<(
        crate::wallet_store::pndr_recovery::NativeFinancialData,
        Value,
    )> {
        let mut owner = self.published(n, &self.config(n, target, n == 0)?)?;
        let metadata = ck(owner.wallet.store.metadata(), "VIEW_S07_METADATA")?;
        let counts = json!({"operation_count":metadata.operation_count,
            "receipt_count":metadata.receipt_count,"intent_count":metadata.intent_count,
            "active_ordinary":metadata.active_ordinary,"event_count":metadata.event_count});
        let locks = ck(owner.wallet.store.inspection_locks(), "VIEW_S07_LOCKS")?;
        let operations = ck(
            owner.wallet.store.pndr_workflow_operations(None, 32),
            "VIEW_S07_OPERATIONS",
        )?;
        need(operations.len() < 32, "VIEW_S07_OBSERVATION_BOUND")?;
        let commands = ck(
            owner.wallet.store.pndr_send_commands(32),
            "VIEW_S07_SEND_COMMANDS",
        )?;
        need(commands.len() < 32, "VIEW_S07_OBSERVATION_BOUND")?;
        let mut digest = Sha256::new();
        digest.update(
            ck(
                owner.wallet.store.financial_metadata_bytes(),
                "VIEW_S07_METADATA",
            )?
            .as_slice(),
        );
        digest.update(ck(serde_json::to_vec(&locks), "VIEW_S07_LOCK_ENCODING")?);
        digest.update(ck(
            serde_json::to_vec(&operations),
            "VIEW_S07_OPERATION_ENCODING",
        )?);
        for command in &commands {
            digest.update(command);
            digest.update(ck(
                owner.wallet.store.pndr_send_local_state(command),
                "VIEW_S07_SEND_STATE",
            )?);
            if let Some(outbox) = ck(owner.wallet.store.pndr_outbox(command), "VIEW_S07_OUTBOX")? {
                digest.update(Sha256::digest(&outbox.bytes));
                digest.update(ck(
                    serde_json::to_vec(&ck(
                        owner.wallet.store.state_data(&outbox.tx),
                        "VIEW_S07_DISPOSITION",
                    )?),
                    "VIEW_S07_STATE_ENCODING",
                )?);
            }
        }
        let selected = ck(
            crate::wallet_store::pndr_recovery::selected_financial_data(&mut owner.wallet.store),
            "VIEW_S07_DURABLE_DATA",
        )?;
        let observation = json!({"owner":n,"counts":counts,"lock_count":locks.len(),
            "workflow_count":operations.len(),"send_command_count":commands.len(),
            "financial_digest":hex::encode(digest.finalize()),"generation":selected.generation,
            "selected_head":hex::encode(selected.head),"recovery_protection_rows_included":true});
        Ok((selected, observation))
    }
    fn view_s07_cli(&self, wallet: &Path, args: &[String]) -> Check<Value> {
        let output = ck(
            std::process::Command::new(wallet)
                .args(args)
                .env_clear()
                .output(),
            "VIEW_S07_CLI_START",
        )?;
        // Never print captured output: preview contains intentionally selected
        // private disclosure information. Diagnostics remain bounded classes.
        need(
            output.stdout.len() <= 65536 && output.stderr.len() <= 65536,
            "VIEW_S07_CLI_OUTPUT_BOUND",
        )?;
        need(output.status.success(), "VIEW_S07_CLI_FAILED")?;
        ck(serde_json::from_slice(&output.stdout), "VIEW_S07_CLI_JSON")
    }
    pub(super) fn view_s07_export(&self, target: u64) -> Check {
        self.view_s07_scope()?;
        let label = env("CEC_VIEW_S07_LABEL")?;
        need(label == "F1" || label == "F2", "VIEW_S07_LABEL")?;
        let cut = number("CEC_VIEW_S07_CUT")?;
        let creation = number("CEC_VIEW_S07_CREATE_HEIGHT")?;
        let anchor = cut.checked_add(1).ok_or("VIEW_S07_ANCHOR")?;
        need(
            target >= anchor && creation > 0 && creation <= cut,
            "VIEW_S07_FROZEN_TARGET",
        )?;
        let challenge = hash(&env("CEC_VIEW_S07_CHALLENGE")?)?;
        let blocks = PathBuf::from(env("CEC_VIEW_S07_BLOCKS")?);
        need(
            blocks == self.root.join(format!("history-{label}")),
            "VIEW_S07_PREFIX_PATH",
        )?;
        ck(
            setup::private_directory(&blocks),
            "VIEW_S07_PREFIX_DIRECTORY",
        )?;
        let wallet = PathBuf::from(env("CEC_VIEW_S07_WALLET")?);
        need(
            wallet.is_absolute() && pin(&wallet)?.sha256_hex == env("CEC_VIEW_S07_WALLET_SHA256")?,
            "VIEW_S07_WALLET_PIN",
        )?;
        let payment_request: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/view-payment.json"), 16384)?),
            "VIEW_S07_FIRST_PAYMENT_REQUEST",
        )?;
        need(
            payment_request["owner"] == 0
                && payment_request["recipient"] == 1
                && payment_request["amount"] == 5
                && payment_request["fee"] == 1
                && payment_request["additional_asset_hex"] == hex::encode([1; 32]),
            "VIEW_S07_EXACT_FIRST_PAYMENT",
        )?;
        let workflow = self.view_s07_workflow("view-payment")?;
        let (tx, mut rows, change_count) = {
            let mut payer = self.published(0, &self.config(0, target, true)?)?;
            let operation = ck(
                payer.wallet.store.pndr_workflow_operation(&workflow),
                "VIEW_S07_OPERATION",
            )?
            .ok_or("VIEW_S07_OPERATION")?;
            let outbox = ck(
                payer.wallet.store.pndr_outbox(&operation.native_command),
                "VIEW_S07_OUTBOX",
            )?
            .ok_or("VIEW_S07_OUTBOX")?;
            let descriptor = self.genesis.ledger().descriptor();
            let verifier = ck(
                cec_nam::proof::Verifier::new(
                    descriptor.nam_context().clone(),
                    descriptor.nam_artifacts(),
                ),
                "VIEW_S07_CREATE_MONEY_VERIFIER",
            )?;
            let checked = ck(
                verifier.verify(&outbox.bytes),
                "VIEW_S07_GENUINE_CREATION_PROOF",
            )?;
            need(
                checked.identity() == outbox.tx && checked.body().fee == 1,
                "VIEW_S07_CREATION_FEE_ONE",
            )?;
            let mut rows = Vec::new();
            let mut change_count = 0;
            for output in &outbox.outputs {
                let payload = ck(
                    cec_nam::private::Payload::decode(&output.payload),
                    "VIEW_S07_RETAINED_OPENING",
                )?;
                if output.role == 2 {
                    need(payload.opening.amount > 0, "VIEW_S07_POSITIVE_CHANGE")?;
                    change_count += 1;
                } else {
                    need(
                        output.role == 1 && payload.opening.amount == 5,
                        "VIEW_S07_RECIPIENT_AMOUNT",
                    )?;
                    rows.push((payload.output_index, payload.opening.asset));
                }
            }
            need(
                ck(payer.view.applied(&outbox.tx), "VIEW_S07_CREATING_POSITION")?.map(|v| v.0)
                    == Some(creation),
                "VIEW_S07_CREATION_HEIGHT",
            )?;
            (outbox.tx, rows, change_count)
        };
        rows.sort_by_key(|r| r.1);
        need(
            rows.len() == 2 && rows[0].1 == [0; 32] && rows[1].1 == [1; 32] && change_count > 0,
            "VIEW_S07_TWO_ROWS_EXCLUDING_CHANGE",
        )?;
        let destination = self.root.join(format!("disclosures-{label}"));
        new_dir(&destination)?;
        let grants = self.root.join(format!("grants-{label}"));
        let keys = self.root.join(format!("audit-keys-{label}"));
        need(
            !grants.exists() && !keys.exists(),
            "VIEW_S07_FRESH_EXPORT_DIRECTORIES",
        )?;
        new_dir(&grants)?;
        new_dir(&keys)?;
        let grant = grants.join("snapshot.cecg");
        let key = keys.join("snapshot.agekey");
        let before = [
            self.view_s07_financial(0, target)?,
            self.view_s07_financial(1, target)?,
        ];
        let mut records = Vec::new();
        for &(index, asset) in &rows {
            let payer_file = destination.join(format!("payer-{index}.cecv"));
            let file = destination.join(format!("recipient-{index}.cecv"));
            self.actor(
                0,
                target,
                true,
                &format!("view-s07-{label}-payer-{index}"),
                |client, _| {
                    let selection = DisclosureSelector::Outgoing {
                        workflow_id: workflow,
                        output_index: index,
                        include_change: false,
                    };
                    let preview = ck(
                        client.disclosure_preview(selection.clone()),
                        "VIEW_S07_PAYER_PREVIEW",
                    )?;
                    need(
                        preview.transaction_id == tx
                            && preview.asset_id == asset
                            && preview.atomic_amount == "5"
                            && preview.role == DisclosureRole::OutgoingRecipient,
                        "VIEW_S07_PAYER_SELECTION",
                    )?;
                    ck(
                        client.disclosure_export(selection, preview.preview_digest, &payer_file),
                        "VIEW_S07_PAYER_EXPORT",
                    )
                },
            )?;
            // Recipient receipts and snapshot execute in separate clean actors;
            // there is exactly one legitimate snapshot proof job below.
            self.actor(
                1,
                target,
                false,
                &format!("view-s07-{label}-recipient-{index}"),
                |client, _| {
                    let selection = DisclosureSelector::Incoming {
                        transaction_id: tx,
                        output_index: index,
                        include_change: false,
                    };
                    let preview = ck(
                        client.disclosure_preview(selection.clone()),
                        "VIEW_S07_RECIPIENT_PREVIEW",
                    )?;
                    need(
                        preview.transaction_id == tx
                            && preview.asset_id == asset
                            && preview.atomic_amount == "5"
                            && preview.role == DisclosureRole::IncomingOutput,
                        "VIEW_S07_RECIPIENT_SELECTION",
                    )?;
                    ck(
                        client.disclosure_export(selection, preview.preview_digest, &file),
                        "VIEW_S07_RECIPIENT_EXPORT",
                    )
                },
            )?;
            let bytes = read(&payer_file, 274)?;
            need(
                bytes.len() == 274 && bytes == read(&file, 274)?,
                "VIEW_S07_IDENTICAL_274_BYTES",
            )?;
            records.push(json!({"index":index,"asset":hex::encode(asset),"quantity":5,"file":file,"payer_file":payer_file,"bytes":274,"sha256":hex::encode(Sha256::digest(&bytes))}));
        }
        if label == "F1" {
            need(
                !self.root.join("requests/view-spend-approval.json").exists(),
                "VIEW_S07_FIRST_CUT_PRECEDES_SPEND",
            )?;
        } else {
            let first: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join("results/view-s07-expected-F1.json"),
                    65536,
                )?),
                "VIEW_S07_FIRST_EXPECTATION",
            )?;
            let spent: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join("results/view-s07-spend.json"),
                    16384,
                )?),
                "VIEW_S07_SPEND_RESULT",
            )?;
            need(
                first["transaction"] == hex::encode(tx)
                    && first["creation_height"] == creation
                    && first["records"]
                        == json!(
                            records
                                .iter()
                                .map(
                                    |r| json!({"asset":r["asset"],"index":r["index"],"quantity":5})
                                )
                                .collect::<Vec<_>>()
                        )
                    && first["cut"].as_u64().is_some_and(|f| {
                        spent["height"].as_u64().is_some_and(|h| f < h && h <= cut)
                    }),
                "VIEW_S07_SAME_ORIGINAL_ROWS_AFTER_SPEND",
            )?;
        }
        let request = SnapshotRequest {
            selectors: rows
                .iter()
                .map(|&(output_index, _)| DisclosureSelector::Incoming {
                    transaction_id: tx,
                    output_index,
                    include_change: false,
                })
                .collect(),
            assets: vec![[0; 32], [1; 32]],
            creation_start: creation,
            creation_end: creation,
            cut_height: cut,
            mode: SnapshotMode::Nullifier,
            challenge: Some(challenge),
            owner_asserted: false,
        };
        let mut options = vec![
            "--socket".into(),
            self.root.join("owner-1.sock").display().to_string(),
            "--selectors".into(),
            rows.iter()
                .map(|(index, _)| format!("incoming:{}:{index}:false", hex::encode(tx)))
                .collect::<Vec<_>>()
                .join(","),
            "--assets".into(),
            format!("{},{}", hex::encode([0; 32]), hex::encode([1; 32])),
            "--creation-start".into(),
            creation.to_string(),
            "--creation-end".into(),
            creation.to_string(),
            "--cut".into(),
            cut.to_string(),
            "--mode".into(),
            "nullifier".into(),
            "--challenge".into(),
            hex::encode(challenge),
            "--coverage".into(),
            "selected-records".into(),
        ];
        let actor_label = format!("view-s07-{label}-snapshot");
        let mut approved = Value::Null;
        self.actor(1,target,false,&actor_label,|_,_|{
            let mut args = vec!["snapshot-preview".into()]; args.extend(options.clone());
            let mut raw = self.view_s07_cli(&wallet,&args)?;
            let manifest = hash(raw["manifest_digest"].as_str().ok_or("VIEW_S07_MANIFEST")?)?;
            let consent = hash(raw["preview_digest"].as_str().ok_or("VIEW_S07_CONSENT")?)?;
            // CLI hex presentation is converted back to the typed preview.
            for extra in ["status", "coverage_notice", "encrypted_delivery_notice"] {
                raw.as_object_mut().ok_or("VIEW_S07_PREVIEW_OBJECT")?.remove(extra);
            }
            raw["manifest_digest"] = json!(manifest); raw["preview_digest"] = json!(consent);
            let preview: SnapshotPreview = ck(serde_json::from_value(raw),"VIEW_S07_PREVIEW_CODEC")?;
            need(preview.valid_for(&request) && preview.selections.iter().all(|p|p.transaction_id == tx && p.atomic_amount == "5" && p.role == DisclosureRole::IncomingOutput)
                && preview.cuts.iter().all(|c|c.committed_height == creation && c.anchor_height == anchor)
                && preview.selections.iter().all(|p|p.network == self.genesis.ledger().context().network && p.config == self.genesis.ledger().context().config && p.profile == self.genesis.ledger().context().profile && p.genesis == self.genesis.ledger().genesis_hash()),"VIEW_S07_INDEPENDENT_PREVIEW_APPROVAL")?;
            approved = json!({"status":"APPROVED","cut":cut,"replay_height":anchor,"expected_manifest":hex::encode(manifest),"mode":"nullifier","challenge":hex::encode(challenge),"creation_height":creation,"transaction":hex::encode(tx),"records":records.iter().map(|r|json!({"asset":r["asset"],"index":r["index"],"quantity":5})).collect::<Vec<_>>(),"blocks":blocks});
            // Approval is retained BEFORE any encrypted artifact is received.
            save(&self.root.join(format!("results/view-s07-expected-{label}.json")),&approved)?;
            save(&self.root.join(format!("results/view-s07-preview-{label}.json")),&preview)?;
            options.extend(["--preview-digest".into(),hex::encode(consent),"--out".into(),grant.display().to_string(),"--audit-key-out".into(),key.display().to_string()]);
            let mut args = vec!["snapshot-generate-encrypted".into()]; args.extend(options.clone());
            self.view_s07_cli(&wallet,&args)?;
            Ok(())
        })?;
        let report: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join(format!("{actor_label}-actor.json")),
                65536,
            )?),
            "VIEW_S07_REPORT",
        )?;
        need(
            report["terminal_error"].is_null()
                && report["proof_jobs_started"] == 1
                && report["network_jobs_started"] == 0
                && report["worker_failures"] == 0,
            "VIEW_S07_ONE_PROOF_ZERO_PAYMENT_JOBS",
        )?;
        for &(index, _) in &rows {
            for role in ["payer", "recipient"] {
                let actor: Value = ck(
                    serde_json::from_slice(&read(
                        &self
                            .root
                            .join(format!("view-s07-{label}-{role}-{index}-actor.json")),
                        65536,
                    )?),
                    "VIEW_S07_RECEIPT_REPORT",
                )?;
                need(
                    actor["terminal_error"].is_null()
                        && actor["proof_jobs_started"] == 0
                        && actor["network_jobs_started"] == 0
                        && actor["worker_failures"] == 0,
                    "VIEW_S07_RECEIPT_ZERO_WORK",
                )?;
            }
        }
        let after = [
            self.view_s07_financial(0, target)?,
            self.view_s07_financial(1, target)?,
        ];
        need(
            before[0].0 == after[0].0
                && before[1].0 == after[1].0
                && before[0].1 == after[0].1
                && before[1].1 == after[1].1,
            "VIEW_S07_FINANCIAL_NONMUTATION",
        )?;
        use std::os::unix::fs::MetadataExt;
        for file in [&grant, &key] {
            let metadata = ck(std::fs::symlink_metadata(file), "VIEW_S07_OUTPUT_METADATA")?;
            need(
                metadata.is_file() && metadata.mode() & 0o777 == 0o600,
                "VIEW_S07_NEW0600_OUTPUT",
            )?;
        }
        save(
            &self
                .root
                .join(format!("results/view-s07-export-{label}.json")),
            &json!({
                "status":"PASS","actual_owner_ipc":true,"grant_file":grant,"audit_key_file":key,
                "records":records,"transaction":hex::encode(tx),"creation_height":creation,"cut":cut,"replay_height":anchor,
                "expected_manifest":approved["expected_manifest"],"challenge":hex::encode(challenge),"unexported_positive_change_count":change_count,
                "financial_nonmutation":true,"financial_before":[before[0].1,before[1].1],"financial_after":[after[0].1,after[1].1],
                "proof_jobs_started":1,"network_jobs_started":0,"worker_failures":0,"owner_verified_target":target
            }),
        )
    }
    pub(super) fn view_s07_spend_check(&self, target: u64) -> Check {
        self.view_s07_scope()?;
        let original = self.view_s07_workflow("view-payment")?;
        let tx = {
            let mut payer = self.published(0, &self.config(0, target, true)?)?;
            let operation = ck(
                payer.wallet.store.pndr_workflow_operation(&original),
                "VIEW_S07_ORIGINAL_WORKFLOW",
            )?
            .ok_or("VIEW_S07_ORIGINAL_WORKFLOW")?;
            ck(
                payer.wallet.store.pndr_outbox(&operation.native_command),
                "VIEW_S07_ORIGINAL_OUTBOX",
            )?
            .ok_or("VIEW_S07_ORIGINAL_OUTBOX")?
            .tx
        };
        let mut bob = self.published(1, &self.config(1, target, false)?)?;
        let notes = ck(bob.wallet.store.nam_notes(None, 128), "VIEW_S07_NOTES")?;
        need(notes.len() < 128, "VIEW_S07_NOTE_BOUND")?;
        let mut selected = None;
        let mut total = 0u64;
        let mut count = 0usize;
        for note in &notes {
            let opening = ck(note.opening(), "VIEW_S07_OPENING")?;
            if opening.asset != [0; 32] {
                continue;
            }
            if note.origin == tx && opening.amount == 5 {
                need(selected.is_none(), "VIEW_S07_UNIQUE_ORIGINAL_NOTE")?;
                let association = ck(
                    bob.wallet.store.pndr_association(&note.nullifier),
                    "VIEW_S07_ASSOCIATION",
                )?
                .ok_or("VIEW_S07_ASSOCIATION")?;
                need(
                    association.tid == tx
                        && association.commitment == note.commitment
                        && association.nullifier == note.nullifier,
                    "VIEW_S07_ORIGINAL_ASSOCIATION",
                )?;
                selected = Some(note.nullifier);
            }
            if bob
                .wallet
                .pndr_eligible(&mut bob.view, note.nullifier)
                .is_ok()
            {
                total = total
                    .checked_add(opening.amount)
                    .ok_or("VIEW_S07_ELIGIBLE_OVERFLOW")?;
                count += 1;
            }
        }
        let selected = selected.ok_or("VIEW_S07_SELECTED_NOTE_REQUIRED")?;
        if !self.root.join("requests/view-spend-approval.json").exists() {
            need(
                count > 0
                    && count <= 3
                    && total > 1
                    && bob.wallet.pndr_eligible(&mut bob.view, selected).is_ok(),
                "VIEW_S07_FORCE_SELECTED_INPUT_PLAN",
            )?;
            return save(
                &self.root.join("results/view-s07-spend-plan.json"),
                &json!({"status":"PASS","eligible_total":total,"eligible_native_count":count,"amount":total-1,"fee":1,"selected_input":hex::encode(selected),"selected_note_eligible":true,"height":target}),
            );
        }
        let workflow = self.view_s07_workflow("view-spend")?;
        let operation = ck(
            bob.wallet.store.pndr_workflow_operation(&workflow),
            "VIEW_S07_SPEND_OPERATION",
        )?
        .ok_or("VIEW_S07_SPEND_OPERATION")?;
        let intent = ck(
            bob.wallet.store.intent_data(&operation.native_command),
            "VIEW_S07_SPEND_INTENT",
        )?;
        need(
            intent.inputs.contains(&selected),
            "VIEW_S07_RETAINED_SELECTED_INPUT",
        )?;
        let outbox = ck(
            bob.wallet.store.pndr_outbox(&operation.native_command),
            "VIEW_S07_SPEND_OUTBOX",
        )?
        .ok_or("VIEW_S07_SPEND_OUTBOX")?;
        need(
            ck(bob.view.spend(&selected), "VIEW_S07_AUTHENTICATED_SPEND")? == Some(outbox.tx),
            "VIEW_S07_EXACT_AUTHENTICATED_CONSUMER",
        )?;
        let position = ck(bob.view.applied(&outbox.tx), "VIEW_S07_SPEND_POSITION")?
            .ok_or("VIEW_S07_SPEND_POSITION")?;
        let mut committed_payment = None;
        let payment_count = bob.view.payment_count();
        need(payment_count <= 128, "VIEW_S07_COMMITTED_PAYMENT_BOUND")?;
        for index in 0..payment_count {
            let row = ck(bob.view.payment(index), "VIEW_S07_AUTHENTICATED_PAYMENT")?;
            if row.tx == outbox.tx {
                need(
                    committed_payment.is_none()
                        && (row.height, row.index) == position
                        && row.payment == outbox.bytes,
                    "VIEW_S07_COMMITTED_PAYMENT_JOIN",
                )?;
                committed_payment = Some(row.payment);
            }
        }
        let committed_payment = committed_payment.ok_or("VIEW_S07_COMMITTED_PAYMENT_REQUIRED")?;
        let descriptor = self.genesis.ledger().descriptor();
        let verifier = ck(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts(),
            ),
            "VIEW_S07_MONEY_VERIFIER",
        )?;
        let checked = ck(
            verifier.verify(&committed_payment),
            "VIEW_S07_GENUINE_SPEND_PROOF",
        )?;
        need(
            checked.identity() == outbox.tx
                && checked
                    .body()
                    .nullifiers
                    .iter()
                    .any(|nf| nf.bytes() == selected),
            "VIEW_S07_ACCEPTED_SELECTED_NULLIFIER",
        )?;
        let plan: Value = ck(
            serde_json::from_slice(&read(
                &self.root.join("results/view-s07-spend-plan.json"),
                16384,
            )?),
            "VIEW_S07_PLAN",
        )?;
        let request: Value = ck(
            serde_json::from_slice(&read(&self.root.join("requests/view-spend.json"), 16384)?),
            "VIEW_S07_SPEND_REQUEST",
        )?;
        need(
            request["amount"] == plan["amount"]
                && request["fee"] == 1
                && request["owner"] == 1
                && request["recipient"] == 2,
            "VIEW_S07_EXACT_ORDINARY_SPEND",
        )?;
        save(
            &self.root.join("results/view-s07-spend.json"),
            &json!({"status":"PASS","height":position.0,"transaction_index":position.1,"transaction":hex::encode(outbox.tx),"selected_input":hex::encode(selected),"retained_input_membership":true,"authenticated_consumer_join":true,"genuine_money_proof":true,"input_count":intent.inputs.len()}),
        )
    }
}
