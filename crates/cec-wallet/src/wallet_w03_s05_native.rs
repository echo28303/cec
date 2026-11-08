//! Exact S05 owner adapters. The independent observer never calls these paths.
//! Package export is selected Q authority; control jobs disclose only the two
//! independently observed CEC records explicitly approved by this fixture.
use super::*;
use crate::{
    account_view,
    dpos_genesis::w03_fixture,
    pndr_control::{ControlMode, ControlRequest},
    pndr_disclosure::{DisclosureRole, DisclosureSelector},
    wallet_accounts::{AccountBinding, AccountContext},
};
use cec_disclosure::account_view::{PinnedHelpers, Preview, Recipient};
use cec_wallet_catalog::BackendReference;
use std::str::FromStr;

fn exact_scope(run: &Run) -> Check {
    need(
        cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS
            .iter()
            .any(|root| run.root == Path::new(root)),
        "S05_EXACT_ROOT",
    )?;
    need(
        run.genesis
            .ledger()
            .staking()
            .ok_or("S05_STAKING")?
            .config()
            .epoch_blocks()
            == 5,
        "S05_ACTUAL_FIVE_BLOCK_EPOCH",
    )
}
fn binding(run: &Run) -> AccountBinding {
    let c = run.genesis.ledger().context();
    AccountBinding {
        context: AccountContext {
            network: c.network,
            configuration: c.config,
            profile: c.profile,
            genesis: run.genesis.ledger().genesis_hash(),
        },
        backend: BackendReference {
            opaque_id: [0x92; 32],
            version: 1,
            genesis: run.genesis.ledger().genesis_hash(),
            configuration: c.config,
            profile: c.profile,
        },
    }
}
fn preview_record(p: &Preview) -> Value {
    json!({"schema":"cec-account-view-independent-expectations-v1",
        "owner":hex::encode(p.owner),"network":hex::encode(p.context.network),
        "configuration":hex::encode(p.context.configuration),"profile":hex::encode(p.context.profile),
        "genesis":hex::encode(p.context.genesis),"content_digest":hex::encode(p.content_digest),
        "recipient_commitment":hex::encode(p.recipient_commitment),"limitations":p.limitations(),"field_classes":p.disclosed_field_classes(),
        "deliveries":p.deliveries.iter().map(|d|json!({"role":d.role,"generation":d.generation,"contact_root":hex::encode(d.contact_root)})).collect::<Vec<_>>(),
        "scopes":p.scopes.iter().map(|s|json!({"role":s.role,"domain":s.domain,"generation":s.generation,"max_events":s.max_events,
            "service":hex::encode(s.service),"public_key":hex::encode(s.public_key),"failure_domain":hex::encode(s.failure_domain),
            "namespace":hex::encode(s.namespace),"catalog":hex::encode(s.catalog),
            "read_digest":hex::encode(s.read_digest),"discover_digest":hex::encode(s.discover_digest),
            "object_right":s.object_right,"capacity_version":s.capacity_version,"object_grant":hex::encode(s.object_grant),
            "max_object":s.max_object,"max_bytes":s.max_bytes,"max_objects":s.max_objects,
            "discover_right":s.discover_right,"discover_grant":hex::encode(s.discover_grant),"max_page":s.max_page})).collect::<Vec<_>>()})
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportInput {
    output_root: PathBuf,
    crypto: PinnedFile,
    scopes: PinnedFile,
    recipient: PathBuf,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlInput {
    schema: String,
    records: Vec<ObservedRecord>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedRecord {
    transaction: String,
    output_index: u16,
    amount: u64,
    commitment: String,
    challenge: String,
}
impl Run {
    pub(super) fn w03_s05_export(&self) -> Check {
        exact_scope(self)?;
        let path = PathBuf::from(std::env::var_os("CEC_W03_S05_EXPORT").ok_or("S05_EXPORT_INPUT")?);
        need(
            path == self.root.join("requests/account-view-export.json"),
            "S05_EXPORT_INPUT_PATH",
        )?;
        let input: ExportInput = ck(
            serde_json::from_slice(&read(&path, 16384)?),
            "S05_EXPORT_INPUT",
        )?;
        let output = self.root.join("observer-input");
        need(input.output_root == output, "S05_EXPORT_OUTPUT_SCOPE")?;
        new_dir(&output)?;
        need(
            !output.join("account.cecav").exists() && !output.join("approved.json").exists(),
            "S05_SINGLE_FRESH_EXPORT",
        )?;
        let helpers = ck(
            PinnedHelpers::pin(
                &input.crypto.path,
                hash(&input.crypto.sha256_hex)?,
                &input.scopes.path,
                hash(&input.scopes.sha256_hex)?,
            ),
            "S05_PIN_HELPERS",
        )?;
        let raw = read(&input.recipient, 256)?;
        let recipient = ck(
            Recipient::from_str(ck(std::str::from_utf8(&raw), "S05_RECIPIENT")?.trim_end()),
            "S05_RECIPIENT",
        )?;
        let history_helper = self.input_helper();
        let history = self.root.join("history");
        let archive = self.role("archive")?;
        let env = SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &history_helper,
            engine_genesis: &self.engine,
            history_blocks: &history,
            original_height: 1,
            archive_worker: ArchiveWorkerPin {
                path: archive.path,
                sha256: hash(&archive.sha256_hex)?,
            },
        };
        let settings: ServiceSettings = ck(
            serde_json::from_value(self.settings_value(1, false, true)?),
            "S05_SETTINGS",
        )?;
        let request = self.request(1);
        let selected = binding(self);
        let trust = self.owner(1).join("history-trust");
        w03_fixture::with_selected(&self.root, 1, false, |catalog, account| {
            let preview = ck(
                account_view::preview(
                    account, catalog, &selected, &request, &env, &settings, &trust, &recipient,
                    &helpers,
                ),
                "S05_Q_OWNER_PREVIEW",
            )?;
            need(
                preview.owner == ck(account.owner(), "S05_Q_OWNER")?
                    && preview.deliveries.len() == 2
                    && preview.deliveries.iter().all(|d| d.generation == 1)
                    && preview.scopes.len() == 4
                    && preview.scopes.iter().all(|s| s.generation == 1)
                    && preview.scopes.iter().filter(|s| s.role == 1).all(|s| {
                        s.max_objects == 8 && s.max_object == 65536 && s.max_bytes == 524288
                    }),
                "S05_ORIGINAL_Q_INVENTORY",
            )?;
            let card: Value = ck(
                serde_json::from_slice(&read(&self.owner(1).join("recovery-card.json"), 4096)?),
                "S05_Q_CONTACT_ROOTS",
            )?;
            need(
                card["receive_root"] == hex::encode(preview.deliveries[0].contact_root)
                    && card["change_root"] == hex::encode(preview.deliveries[1].contact_root),
                "S05_Q_APPROVED_CONTACT_ROOTS",
            )?;
            // Retain the exact independent consent before protected bytes exist.
            save(&output.join("approved.json"), &preview_record(&preview))?;
            ck(
                account_view::export(
                    account,
                    catalog,
                    &selected,
                    &request,
                    &env,
                    &settings,
                    &trust,
                    &recipient,
                    &preview,
                    &helpers,
                    &output.join("account.cecav"),
                ),
                "S05_Q_PROTECTED_EXPORT",
            )?;
            let package = read(&output.join("account.cecav"), 65536)?;
            save(
                &self.root.join("results/w03-s05-export.json"),
                &json!({"status":"PASS","account_index":1,
                "owner":hex::encode(preview.owner),"content_digest":hex::encode(preview.content_digest),
                "package_sha256":hex::encode(Sha256::digest(package)),"delivery_generations":[1,1],"signed_scope_records":4}),
            )
        })
    }

    pub(super) fn w03_s05_accounting(&self, target: u64) -> Check {
        exact_scope(self)?;
        let mut state = self.published(1, &self.config(1, target, false)?)?;
        let descriptor = self.genesis.ledger().descriptor();
        let verifier = ck(
            cec_nam::proof::Verifier::new(
                descriptor.nam_context().clone(),
                descriptor.nam_artifacts(),
            ),
            "S05_MONEY_VERIFIER",
        )?;
        let mut payments = Vec::new();
        let mut outgoing_nullifiers = Vec::new();
        let mut outgoing_tx = [0; 32];
        for label in ["incoming1", "incoming2", "later-spend"] {
            let result: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("results/{label}.json")),
                    16384,
                )?),
                "S05_ORIGINAL_PAYMENT",
            )?;
            let tx = hash(result["transaction"].as_str().ok_or("S05_TRANSACTION")?)?;
            let mut found = None;
            for i in 0..state.view.payment_count() {
                let row = ck(state.view.payment(i), "S05_AUTHENTICATED_PAYMENT")?;
                if row.tx != tx {
                    continue;
                }
                need(found.is_none(), "S05_UNIQUE_PAYMENT")?;
                let checked = ck(verifier.verify(&row.payment), "S05_REAL_PAYMENT_PROOF")?;
                need(
                    checked.identity() == tx
                        && checked.body().fee == 1
                        && matches!(&checked.body().kind, cec_nam::operation::Kind::Transfer)
                        && ck(state.view.applied(&tx), "S05_APPLIED")?
                            == Some((row.height, row.index))
                        && row.height < target,
                    "S05_EXACT_PAYMENT_AND_SIGNED_SUCCESSOR",
                )?;
                let nullifiers = checked
                    .body()
                    .nullifiers
                    .iter()
                    .map(|n| n.bytes())
                    .collect::<Vec<_>>();
                if label == "later-spend" {
                    outgoing_nullifiers = nullifiers.clone();
                    outgoing_tx = tx;
                }
                found = Some(
                    json!({"label":label,"transaction":hex::encode(tx),"height":row.height,"index":row.index,
                    "fee":1,"nullifiers":nullifiers.iter().map(hex::encode).collect::<Vec<_>>(),
                    "output_commitments":checked.body().outputs.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>()}),
                );
            }
            payments.push(found.ok_or("S05_PAYMENT_NOT_AUTHENTICATED")?);
        }
        let mut watched = Vec::new();
        let mut actual_inputs = Vec::new();
        let mut actual_change = Vec::new();
        let mut input_total = 0u128;
        let mut change_total = 0u128;
        for note in ck(
            state.wallet.store.nam_notes(None, 128),
            "S05_RETAINED_Q_NOTES",
        )? {
            let opening = ck(note.opening(), "S05_Q_OPENING")?;
            if opening.asset != [0; 32] {
                continue;
            }
            let row = json!({"transaction":hex::encode(note.origin),"index":note.output_index,
                "nullifier":hex::encode(note.nullifier),"commitment":hex::encode(note.commitment),
                "position":note.position,"amount":opening.amount.to_string(),"internal":note.internal});
            if outgoing_nullifiers.contains(&note.nullifier) {
                need(
                    ck(state.view.spend(&note.nullifier), "S05_ACTUAL_INPUT_SPEND")?
                        == Some(outgoing_tx),
                    "S05_EXACT_OUTGOING_CONSUMER",
                )?;
                input_total += u128::from(opening.amount);
                actual_inputs.push(row.clone());
            }
            if note.origin == outgoing_tx {
                need(note.internal, "S05_Q_OUTGOING_IS_CHANGE")?;
                change_total += u128::from(opening.amount);
                actual_change.push(row.clone());
            }
            if payments[..2]
                .iter()
                .any(|p| p["transaction"] == hex::encode(note.origin))
            {
                watched.push(json!({"record":row,"consumed_by_outgoing":outgoing_nullifiers.contains(&note.nullifier)}));
            }
        }
        need(
            watched.len() == 2
                && watched.iter().any(|n| n["consumed_by_outgoing"] == true)
                && actual_inputs.len() == outgoing_nullifiers.len()
                && input_total > 30
                && input_total.checked_sub(36) == Some(change_total)
                && !actual_change.is_empty(),
            "S05_WATCHED_INPUT_AND_ACTUAL_CHANGE_ACCOUNTING",
        )?;
        save(
            &self.root.join("results/w03-s05-accounting.json"),
            &json!({"status":"PASS","payments":payments,
            "watched_cec":watched,"actual_inputs":actual_inputs,"input_cec":input_total.to_string(),
            "actual_change":actual_change,"change_cec":change_total.to_string(),"outgoing_cec":35,
            "total_cec_fees":3,"authenticated_height":target,"cut_height":target-1,"signed_anchor":target}),
        )
    }

    pub(super) fn w03_s05_controls(&self, target: u64) -> Check {
        exact_scope(self)?;
        let path =
            PathBuf::from(std::env::var_os("CEC_W03_S05_CONTROLS").ok_or("S05_CONTROLS_INPUT")?);
        need(
            path == self.root.join("requests/controls.json"),
            "S05_CONTROLS_INPUT_PATH",
        )?;
        let input: ControlInput = ck(
            serde_json::from_slice(&read(&path, 16384)?),
            "S05_CONTROLS_INPUT",
        )?;
        need(
            input.schema == "cec-wallet-w03-s05-controls-v1" && input.records.len() == 2,
            "S05_EXACT_TWO_CEC_RECORDS",
        )?;
        let txs = input
            .records
            .iter()
            .map(|r| hash(&r.transaction))
            .collect::<Check<Vec<_>>>()?;
        let challenges = input
            .records
            .iter()
            .map(|r| hash(&r.challenge))
            .collect::<Check<Vec<_>>>()?;
        need(
            txs[0] != txs[1]
                && challenges[0] != challenges[1]
                && challenges.iter().all(|c| *c != [0; 32])
                && input.records.iter().map(|r| r.amount).collect::<Vec<_>>() == [5, 7],
            "S05_ORIGINAL_DISTINCT_RECORDS_AND_CHALLENGES",
        )?;
        need(
            !self
                .root
                .join("requests/later-spend-approval.json")
                .exists(),
            "S05_BOTH_PROOFS_BEFORE_OUTGOING_APPROVAL",
        )?;
        let selected = std::env::var("CEC_W03_S05_CONTROL_INDEX")
            .ok()
            .map(|v| v.parse::<usize>().map_err(|_| "S05_CONTROL_INDEX"))
            .transpose()?;
        need(selected.is_none_or(|n| n < 2), "S05_CONTROL_INDEX")?;
        let output = self.root.join("observer-input");
        ck(
            setup::private_directory(&output),
            "S05_OBSERVER_INPUT_PRIVATE",
        )?;
        let c = self.genesis.ledger().context();
        let owner = w03_fixture::selected_owner(&self.root, 1, false)?;
        for (index, record) in input.records.iter().enumerate() {
            if selected.is_some_and(|n| n != index) {
                continue;
            }
            let commitment = hash(&record.commitment)?;
            let request = ControlRequest {
                selector: DisclosureSelector::Incoming {
                    transaction_id: txs[index],
                    output_index: record.output_index,
                    include_change: false,
                },
                mode: ControlMode::Nullifier,
                challenge: challenges[index],
            };
            need(request.valid(), "S05_VALID_CONTROL_SELECTION")?;
            let prefix = format!("control-{index}");
            let approved = output.join(format!("{prefix}-approved.json"));
            let attachment = output.join(format!("{prefix}.cecc"));
            need(
                !approved.exists() && !attachment.exists(),
                "S05_NO_RENEW_ORIGINAL_CONTROL_APPROVAL",
            )?;
            let label = self.unused_label(&format!("w03-s05-control-{index}"))?;
            let parent = fees::phase_deadline()?;
            self.actor_until(1,target,false,&label,Some(parent),None,|_, actor| {
                let end = parent.min(Instant::now() + crate::pndr_control::CONTROL_LIFETIME);
                let socket = self.root.join("owner-1.sock");
                let preview = ck(crate::runtime_client::control_preview(&socket, request.clone()), "S05_CONTROL_PREVIEW")?;
                let s = &preview.selection;
                need(!actor.is_finished() && Instant::now()<end && preview.valid_for(&request)
                    && s.transaction_id == txs[index] && s.output_index == record.output_index
                    && s.asset_id == [0;32] && s.atomic_amount == record.amount.to_string()
                    && s.commitment == commitment && s.owner_field == owner && s.role == DisclosureRole::IncomingOutput
                    && s.network == c.network && s.config == c.config && s.profile == c.profile
                    && s.genesis == self.genesis.ledger().genesis_hash()
                    && preview.cut.engine_genesis_sha256 == self.genesis.engine_sha256()
                    && preview.cut.cut_height.checked_add(1) == Some(preview.cut.anchor_height)
                    && preview.cut.anchor_height <= target, "S05_INDEPENDENT_EXACT_CONTROL_APPROVAL")?;
                save(&output.join(format!("{prefix}-preview.json")), &preview)?;
                save(&approved,&json!({"schema":"cec-wallet-w03-s05-control-approval-v1","record_index":index,
                    "owner":hex::encode(owner),"transaction":record.transaction,"output_index":record.output_index,
                    "asset":hex::encode([0;32]),"amount":record.amount.to_string(),"commitment":record.commitment,
                    "mode":"nullifier","challenge":record.challenge,"preview_digest":hex::encode(preview.preview_digest),
                    "statement_digest":hex::encode(preview.statement_digest),"cut":preview.cut,
                    "history_prefix":self.root.join(format!("history-control-{index}")),
                    "disclosure_notice":preview.disclosure_notice}))?;
                let _control_scope = cec_abci::pndr_transport::request_deadline_scope(end);
                // The enclosing actor and transport scopes clip the existing
                // 120-second preview/job budget to the original live deadline.
                ck(crate::runtime_client::control_generate(&socket,request.clone(),preview.preview_digest,&attachment), "S05_CONTROL_GENERATE")?;
                need(Instant::now()<end, "S05_ORIGINAL_CONTROL_PARENT")?;
                let bytes = read(&attachment,cec_disclosure::control::MAX_ATTACHMENT_BYTES)?;
                let decoded = ck(cec_disclosure::control::Attachment::decode(&bytes),"S05_CONTROL_ATTACHMENT")?;
                need(decoded.mode() == cec_disclosure::control::Mode::Nullifier
                    && decoded.statement_digest() == preview.statement_digest
                    && decoded.profile_identity() == preview.proof_profile,"S05_EXACT_ORIGINAL_ATTACHMENT")?;
                save(&self.root.join(format!("results/w03-s05-control-{index}.json")),&json!({"status":"PASS",
                    "record_index":index,"original_cut":preview.cut,"attachment":attachment,
                    "attachment_sha256":hex::encode(Sha256::digest(bytes)),"mode":"nullifier","original_challenge":record.challenge}))
            })?;
            let report: Value = ck(
                serde_json::from_slice(&read(
                    &self.root.join(format!("{label}-actor.json")),
                    65536,
                )?),
                "S05_CONTROL_ACTOR_REPORT",
            )?;
            need(
                report["terminal_error"].is_null()
                    && report["proof_jobs_started"] == 1
                    && report["network_jobs_started"] == 0
                    && report["worker_failures"] == 0,
                "S05_ONE_CONTROL_PROOF_ZERO_PAYMENT_JOBS",
            )?;
        }
        Ok(())
    }
}

#[test]
#[ignore = "exact S05 controller, protected derived owners and signed native history required"]
fn native_w03_s05_phase() {
    let root = PathBuf::from(std::env::var_os("CEC_DPOS_S06_ROOT").expect("S05_ROOT"));
    assert!(
        cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS
            .iter()
            .any(|r| root == Path::new(r)),
        "S05_EXACT_ROOT"
    );
    let phase = std::env::var("CEC_DPOS_S06_PHASE").expect("S05_PHASE");
    assert!(
        [
            "identity",
            "create",
            "protect",
            "recovery-authority-preflight",
            "recovery-save-kit",
            "contacts",
            "transfer",
            "snapshot",
            "w03-profile",
            "w03-s05-export",
            "w03-s05-controls",
            "w03-s05-accounting"
        ]
        .contains(&phase.as_str()),
        "S05_PHASE_SCOPE"
    );
    let end = fees::phase_deadline().expect("S05_ORIGINAL_PARENT");
    let _scope = cec_abci::pndr_transport::request_deadline_scope(end);
    dpos_s06::native_s06_phase();
    println!("W03_S05_PHASE_PASS");
}
