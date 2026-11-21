//! Normal selected-owner verification of the S02 local export path.
use super::*;
use cec_wallet::{
    native_network::{
        NativeActivityExportAction, NativeActivityExportPreview, NativeActivityExportSaved,
        NativeHistoryExportFormat, NativeHistoryExportScope,
    },
    native_session::WireAuthorization,
};

struct ExportPreview {
    details: Value,
    destination: PathBuf,
    sha256: Id,
    byte_len: usize,
    attempt_id: Id,
}

fn capture_export(preview: NativeActivityExportPreview<'_>) -> ExportPreview {
    assert!(!preview.warnings.is_empty());
    assert!(!preview.destination.exists());
    ExportPreview {
        details: preview.details.clone(),
        destination: preview.destination.into(),
        sha256: preview.sha256,
        byte_len: preview.byte_len,
        attempt_id: preview.attempt_id,
    }
}

struct ExportWindow<'a> {
    owner: &'a Owner,
    client: &'a RuntimeClient,
    personal: Option<&'a PersonalRecords>,
    window: &'a NativeActivityWindow,
}

impl<'a> ExportWindow<'a> {
    fn new(
        owner: &'a Owner,
        client: &'a RuntimeClient,
        personal: Option<&'a PersonalRecords>,
        window: &'a NativeActivityWindow,
    ) -> Self {
        Self {
            owner,
            client,
            personal,
            window,
        }
    }

    fn history(
        &self,
        scope: &NativeHistoryExportScope,
        format: NativeHistoryExportFormat,
        path: &Path,
    ) -> cec_wallet::Result<(NativeActivityExportAction, ExportPreview)> {
        let owner = self.owner;
        owner.network.preview_history_export(
            &owner.wallet,
            &owner.session,
            &owner.account,
            self.client,
            self.personal,
            self.window,
            scope,
            format,
            path,
            capture_export,
        )
    }

    fn plain(
        &self,
        key: &NativeActivityKey,
        index: u16,
        path: &Path,
    ) -> cec_wallet::Result<(NativeActivityExportAction, ExportPreview)> {
        let owner = self.owner;
        owner.network.preview_plain_receipt(
            &owner.wallet,
            &owner.session,
            &owner.account,
            self.client,
            self.personal,
            self.window,
            key,
            index,
            "intended recipient",
            path,
            capture_export,
        )
    }

    fn authorize(&self, action: &NativeActivityExportAction) -> WireAuthorization {
        self.owner
            .wallet
            .authorize_sensitive(
                &self.owner.session,
                action.authorization_preview(),
                credential(),
            )
            .unwrap()
    }

    fn save(
        &self,
        action: NativeActivityExportAction,
        grant: &WireAuthorization,
    ) -> cec_wallet::Result<NativeActivityExportSaved> {
        let owner = self.owner;
        owner.network.save_activity_export(
            &owner.wallet,
            &owner.session,
            &owner.account,
            self.client,
            self.personal,
            self.window,
            action,
            grant,
        )
    }

    fn save_and_reopen(
        &self,
        (action, preview): (NativeActivityExportAction, ExportPreview),
    ) -> (ExportPreview, Vec<u8>) {
        let grant = self.authorize(&action);
        let saved = self.save(action, &grant).unwrap();
        assert_eq!(saved.sha256, preview.sha256);
        assert_eq!(saved.byte_len, preview.byte_len);
        assert_eq!(saved.attempt_id, preview.attempt_id);
        let metadata = fs::symlink_metadata(&preview.destination).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        let bytes = fs::read(&preview.destination).unwrap();
        let digest: Id = Sha256::digest(&bytes).into();
        assert_eq!(digest, preview.sha256);
        assert_eq!(bytes.len(), preview.byte_len);
        (preview, bytes)
    }

    fn pending(
        &self,
        scope: &NativeHistoryExportScope,
        name: &Path,
    ) -> (NativeActivityExportAction, WireAuthorization) {
        let (action, _) = self
            .history(scope, NativeHistoryExportFormat::Json, name)
            .unwrap();
        let grant = self.authorize(&action);
        (action, grant)
    }
}

fn output_result(preview: &ExportPreview) -> Value {
    json!({
        "sha256": hex::encode(preview.sha256),
        "bytes": preview.byte_len,
        "mode": "0600",
        "attempt_id": hex::encode(preview.attempt_id),
    })
}

fn no_plaintext_history_leaks(bytes: &[u8], finality: &Value) {
    let encoded = std::str::from_utf8(bytes).unwrap();
    for text in [LABEL, NOTE, UPDATE, "PRIVATE EXPORT TEST", "S05 LOCAL ONLY"] {
        assert!(!encoded.contains(text));
    }
    for part in finality["parts"].as_array().unwrap() {
        for nullifier in part["actual_input_nullifiers"].as_array().unwrap() {
            assert!(!encoded.contains(nullifier.as_str().unwrap()));
        }
    }
}

fn validate_history_rows(history: &Value, finality: &Value, split: bool) {
    let metadata = &history["metadata"];
    let rows = history["rows"].as_array().unwrap();
    assert_eq!(metadata["schema"], "cec_activity_history");
    assert_eq!(metadata["version"], 1);
    assert_eq!(metadata["counts"]["selected_top_level_activities"], "1");
    assert_eq!(metadata["counts"]["records"], rows.len().to_string());
    assert_eq!(metadata["coverage"]["status"], "partial");
    assert_eq!(metadata["coverage"]["incoming_partial"], true);
    assert_eq!(
        metadata["coverage"]["unsupported_families"],
        json!({
            "staking": "staking_owner_unavailable",
            "swaps": "swap_owner_unavailable",
            "supply": "supply_owner_unavailable",
        })
    );
    for row in rows {
        assert!(row["authenticated_settlement_time_seconds"].is_null());
        assert!(row["authenticated_settlement_time_nanos"].is_null());
        assert!(row["retained_at_local_unix"].is_null());
    }
    let group = if split {
        assert_eq!(rows.len(), 7);
        let first = &rows[0];
        assert_eq!(first["record_type"], "group");
        assert!(first["collected_fee_atoms"].is_null());
        assert!(first["amount_atoms"].is_null());
        Some(first)
    } else {
        assert_eq!(rows.len(), 5);
        None
    };
    for original in finality["parts"].as_array().unwrap() {
        let fee = rows
            .iter()
            .find(|row| row["original_id"] == original["original_id"])
            .unwrap();
        assert_eq!(
            fee["record_type"],
            if split { "child" } else { "operation" }
        );
        let records: Vec<_> = rows
            .iter()
            .filter(|row| row["activity_key"] == fee["activity_key"])
            .collect();
        assert_eq!(records.len(), if split { 3 } else { 5 });
        assert!(fee["amount_atoms"].is_null());
        assert_eq!(fee["collected_fee_atoms"], "1");
        assert_eq!(fee["fee_asset_id"], hex::encode(NATIVE));
        assert_eq!(fee["transaction_id"], original["committed_transaction_id"]);
        assert_eq!(
            fee["authenticated_height"],
            original["verified_height"].as_u64().unwrap().to_string()
        );
        assert!(fee["observed_at_local_unix"].as_str().is_some());
        let mut amounts = BTreeMap::new();
        for (index, leg) in records
            .iter()
            .filter(|row| row["record_type"] == "leg")
            .enumerate()
        {
            assert_eq!(leg["recipient_index"], index.to_string());
            assert!(leg["collected_fee_atoms"].is_null());
            assert_eq!(leg["activity_key"], fee["activity_key"]);
            let amount = leg["amount_atoms"].as_str().unwrap();
            let atomic: u128 = amount.parse().unwrap();
            assert_eq!(amount, atomic.to_string());
            *amounts
                .entry(leg["asset_id"].as_str().unwrap())
                .or_insert(0) += atomic;
        }
        assert_eq!(amounts.len(), 2);
        assert_eq!(
            amounts[hex::encode(NATIVE).as_str()],
            if split { 10 } else { 6 }
        );
        assert_eq!(
            amounts[hex::encode([0x31u8; 32]).as_str()],
            if split { 30 } else { 22 }
        );
        if let Some(group) = group {
            for record in records {
                assert_eq!(record["split_group_key"], group["activity_key"]);
                assert_eq!(record["split_batch_id"], group["split_batch_id"]);
            }
        }
    }
}

fn exact_history_scope(owner: &Owner, key: NativeActivityKey) -> NativeHistoryExportScope {
    NativeHistoryExportScope {
        exact_key: Some(key),
        filter: NativeActivityFilter {
            context: Some(owner.binding.context),
            ..Default::default()
        },
    }
}

fn history_refusals(view: &ExportWindow<'_>, scope: &NativeHistoryExportScope, exports: &Path) {
    let cancelled = exports.join("cancelled.json");
    let (action, _) = view
        .history(scope, NativeHistoryExportFormat::Json, &cancelled)
        .unwrap();
    drop(action);
    assert!(!cancelled.exists());

    let raced = exports.join("late-collision.json");
    let (action, grant) = view.pending(scope, &raced);
    put(&raced, b"existing bytes");
    assert!(view.save(action, &grant).is_err());
    assert_eq!(fs::read(&raced).unwrap(), b"existing bytes");
    assert!(
        view.history(scope, NativeHistoryExportFormat::Json, &raced)
            .is_err()
    );
    fs::remove_file(raced).unwrap();

    let symlink = exports.join("link.json");
    std::os::unix::fs::symlink(exports.join("unwritten.json"), &symlink).unwrap();
    assert!(
        view.history(scope, NativeHistoryExportFormat::Json, &symlink)
            .is_err()
    );
    assert!(fs::symlink_metadata(&symlink).unwrap().is_symlink());
    assert!(!exports.join("unwritten.json").exists());
    fs::remove_file(symlink).unwrap();

    let parent = exports.join("replaceable-parent");
    let old_parent = exports.join("former-parent");
    mkdir(&parent);
    let destination = parent.join("pending.json");
    let (action, grant) = view.pending(scope, &destination);
    fs::rename(&parent, &old_parent).unwrap();
    mkdir(&parent);
    assert!(view.save(action, &grant).is_err());
    assert!(!destination.exists());
    assert!(!old_parent.join("pending.json").exists());
    fs::remove_dir(parent).unwrap();
    fs::remove_dir(old_parent).unwrap();

    let path = exports.join("wrong-context.json");
    let wrong_context = NativeHistoryExportScope {
        exact_key: scope.exact_key,
        filter: NativeActivityFilter {
            context: Some(AccountContext {
                configuration: FOREIGN,
                ..view.owner.binding.context
            }),
            ..Default::default()
        },
    };
    assert!(
        view.history(&wrong_context, NativeHistoryExportFormat::Json, &path)
            .is_err()
    );
    assert!(!path.exists());

    let date_filtered = NativeHistoryExportScope {
        exact_key: scope.exact_key,
        filter: NativeActivityFilter {
            local_from_unix: Some(1),
            ..Default::default()
        },
    };
    let path = exports.join("unknown-local-date.json");
    let (action, preview) = view
        .history(&date_filtered, NativeHistoryExportFormat::Json, &path)
        .unwrap();
    assert_eq!(preview.details["counts"]["records"], "0");
    assert_eq!(
        preview.details["counts"]["excluded_unknown_local_retention_date"],
        "1"
    );
    assert_eq!(preview.details["coverage"]["status"], "partial");
    drop(action);
    assert!(!path.exists());
}

fn plain_export(
    view: &ExportWindow<'_>,
    exports: &Path,
    key: &NativeActivityKey,
    finality: &Value,
) -> Value {
    let part = &finality["parts"][0];
    let (asset, amount, recipient) = detail(
        view.owner,
        view.client,
        view.personal,
        view.window,
        key,
        |detail| {
            let NativeActivityBody::Outgoing(operation) = &detail.body else {
                panic!("receipt source must be a payment");
            };
            let leg = &operation.recipients[0];
            (
                leg.asset.clone(),
                leg.amount.exact().unwrap().atomic().0.to_string(),
                leg.recipient_root.clone(),
            )
        },
    );
    let receipt_path = exports.join("plain-receipt.json");
    let (primary, _) = view.plain(key, 0, &receipt_path).unwrap();
    let wrong_index = exports.join("wrong-index.json");
    assert!(view.plain(key, u16::MAX, &wrong_index).is_err());
    assert!(!wrong_index.exists());

    let wrong_approval = exports.join("wrong-approval.json");
    let grant = view.authorize(&primary);
    let (sibling, _) = view.plain(key, 1, &wrong_approval).unwrap();
    assert!(view.save(sibling, &grant).is_err());
    assert!(!wrong_approval.exists());

    let (preview, bytes) = view.save_and_reopen(view.plain(key, 0, &receipt_path).unwrap());
    no_plaintext_history_leaks(&bytes, finality);
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(receipt["schema"], "cec-activity-plain-receipt-v1");
    assert_eq!(
        receipt["claim"],
        "local_summary_not_independently_verifiable"
    );
    assert_eq!(receipt["transaction_id"], part["committed_transaction_id"]);
    assert_eq!(receipt["original_id"], part["original_id"]);
    assert_eq!(receipt["selection"], "approved_recipient_leg");
    assert_eq!(receipt["selected_index"], 0);
    assert_eq!(receipt["asset_id"], asset);
    assert_eq!(receipt["atomic_amount"], amount);
    assert!(receipt["approved_recipient_root"] == recipient);
    assert_eq!(
        receipt["included_height"],
        part["verified_height"].as_u64().unwrap().to_string()
    );
    assert!(receipt["signed_settlement_time"].is_null());
    for field in [
        "recipients",
        "siblings",
        "change",
        "opening",
        "intended_audience",
    ] {
        assert!(receipt.get(field).is_none());
    }
    let mut approved = preview.details.clone();
    assert_eq!(approved["intended_audience"], "intended recipient");
    let fields = approved.as_object_mut().unwrap().remove("fields").unwrap();
    assert!(fields.as_array().is_some_and(|fields| !fields.is_empty()));
    approved
        .as_object_mut()
        .unwrap()
        .remove("intended_audience");
    assert!(approved == receipt);
    output_result(&preview)
}

fn cec_view_export(
    view: &ExportWindow<'_>,
    env: &SetupEnvironment<'_>,
    exports: &Path,
    key: &NativeActivityKey,
    finality: &Value,
    signed: &Value,
    replay: &VerifiedReplay,
) -> Value {
    let owner = view.owner;
    let retained = owner
        .wallet
        .open_retained_activity_owner(&owner.session, &env.genesis)
        .unwrap();
    let receipt = |history, index, path: &Path| {
        owner.network.preview_retained_cec_view_receipt(
            &owner.wallet,
            &owner.session,
            &owner.account,
            view.client,
            view.personal,
            view.window,
            &retained,
            history,
            key,
            index,
            "intended recipient",
            path,
            capture_export,
        )
    };
    let wrong_index = exports.join("wrong-proof-output.json");
    assert!(receipt(Some(replay), u16::MAX, &wrong_index).is_err());
    assert!(!wrong_index.exists());
    let missing_history = exports.join("missing-proof-history.json");
    assert!(matches!(
        receipt(None, 0, &missing_history),
        Err(cec_wallet::WalletError::VerifiableReceiptUnavailable(
            cec_wallet::VerifiableReceiptReason::IndependentHistoryRequired
        ))
    ));
    assert!(!missing_history.exists());
    let (preview, bytes) = view.save_and_reopen(
        receipt(Some(replay), 0, &exports.join("selected-output.cecvsp")).unwrap(),
    );
    let disclosure = &preview.details["disclosure"];
    let part = &finality["parts"][0];
    assert_eq!(
        preview.details["claim"],
        "selected_output_requires_independent_verification"
    );
    assert_eq!(
        preview.details["cut_height"],
        signed["height"].as_u64().unwrap().to_string()
    );
    assert_eq!(preview.details["cut_state_hash"], signed["state"]);
    assert_eq!(
        preview.details["successor_height"],
        signed["follow_on"].as_u64().unwrap().to_string()
    );
    assert_eq!(preview.details["successor_hash"], signed["follow_on_hash"]);
    let tx: Id = serde_json::from_value(disclosure["transaction_id"].clone()).unwrap();
    assert_eq!(
        hex::encode(tx),
        part["committed_transaction_id"].as_str().unwrap()
    );
    assert_eq!(disclosure["output_index"], 0);
    assert_eq!(disclosure["complete_opening_disclosed"], true);
    assert_eq!(
        disclosure["disclosed_fields"],
        json!(["asset", "amount", "owner", "rho"])
    );
    assert!(disclosure.get("rho").is_none());
    assert_eq!(bytes.len(), 274);
    assert!(bytes.starts_with(b"CECVSP01"));
    output_result(&preview)
}

fn changed_head_refusal(
    view: &ExportWindow<'_>,
    scope: &NativeHistoryExportScope,
    destination: &Path,
) {
    let (action, grant) = view.pending(scope, destination);
    let keyring = view.owner.request.directory.join("keyring");
    let head = keyring.join("current-head");
    let original = keyring.join("s02-disposable-head-test-original");
    let mut damaged = fs::read(&head).unwrap();
    damaged[0] ^= 1;
    fs::rename(&head, &original).unwrap();
    put(&head, &damaged);
    let refused = view.save(action, &grant).is_err();
    fs::rename(&original, &head).unwrap();
    assert!(refused);
    assert!(!destination.exists());
}

pub(super) fn run(env: &SetupEnvironment<'_>, evidence: &Path, finality: &Value, split: bool) {
    let (signed, replay) = verify_history(env, finality, true);
    let exports = evidence.join("exports");
    mkdir(&exports);

    let mut owner = open(env, Role::Payer);
    let client = managed(&owner);
    let wallet_directory = owner.request.directory.parent().unwrap();
    if !split {
        // As in S01, initializing PERSONAL in another method session changes
        // the vault CURRENT while a legitimate, already approved export waits.
        let window = acquire(&owner, env, &client, None);
        let (key, _) = financial_row(&owner, &client, None, &window, finality);
        let scope = exact_history_scope(&owner, key);
        let view = ExportWindow::new(&owner, &client, None, &window);
        let path = exports.join("stale-current.json");
        let (action, grant) = view.pending(&scope, &path);
        let (mut methods, method_session) = NativeWallet::begin_open(wallet_directory, owner.vault)
            .unwrap()
            .open_methods(credential())
            .unwrap();
        assert!(
            methods
                .open_retained_activity_owner(&method_session, &env.genesis)
                .is_err()
        );
        drop(
            methods
                .open_personal_records(&method_session, credential())
                .unwrap(),
        );
        assert!(view.save(action, &grant).is_err());
        assert!(!path.exists());
        methods.close().unwrap();
        assert_eq!(client.financial_dispatch_counts(), (0, 0));
        owner.wallet.close().unwrap();
        owner = open(env, Role::Payer);
    }
    let client = managed(&owner);
    let personal = if split {
        None
    } else {
        Some(
            owner
                .wallet
                .open_personal_records(&owner.session, credential())
                .unwrap(),
        )
    };
    let window = acquire(&owner, env, &client, personal.as_ref());
    let (key, _) = financial_row(&owner, &client, personal.as_ref(), &window, finality);
    let scope = exact_history_scope(&owner, key);
    let window = if let Some(personal) = &personal {
        let edit_annotation = ActivityAnnotationEdit {
            request_id: random(),
            expected_revision: None,
            value: Some(ActivityAnnotationText {
                friendly_label: Some("=PRIVATE EXPORT TEST".into()),
                note: "\t+PRIVATE EXPORT TEST, \"é\"\n@not exported".into(),
            }),
        };
        edit(&owner, &client, personal, &window, &key, &edit_annotation).unwrap();
        acquire(&owner, env, &client, Some(personal))
    } else {
        window
    };
    let view = ExportWindow::new(&owner, &client, personal.as_ref(), &window);
    let (csv, csv_bytes) = view.save_and_reopen(
        view.history(
            &scope,
            NativeHistoryExportFormat::Csv,
            &exports.join("history.csv"),
        )
        .unwrap(),
    );
    let (json, json_bytes) = view.save_and_reopen(
        view.history(
            &scope,
            NativeHistoryExportFormat::Json,
            &exports.join("history.json"),
        )
        .unwrap(),
    );
    assert_eq!(csv.details["format"], "csv");
    assert_eq!(json.details["format"], "json");
    for field in [
        "wallet_id",
        "account_id",
        "context",
        "scope",
        "coverage",
        "known_dates",
        "counts",
        "fields",
        "exclusions",
    ] {
        assert_eq!(csv.details[field], json.details[field]);
    }
    no_plaintext_history_leaks(&csv_bytes, finality);
    no_plaintext_history_leaks(&json_bytes, finality);
    let history: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(history["metadata"], json.details);
    validate_history_rows(&history, finality, split);

    let mut refused = Vec::new();
    let (plain, proof) = if split {
        let path = exports.join("split-parent-receipt.json");
        assert!(view.plain(&key, 0, &path).is_err());
        assert!(!path.exists());
        refused.push("split_parent_receipt");
        (Value::Null, Value::Null)
    } else {
        history_refusals(&view, &scope, &exports);
        refused.extend([
            "cancelled",
            "occupied_destination",
            "symlink",
            "replaced_parent",
            "foreign_context",
            "external_current",
            "wrong_receipt_index",
            "sibling_approval",
        ]);
        let plain = plain_export(&view, &exports, &key, finality);
        let proof = cec_view_export(&view, env, &exports, &key, finality, &signed, &replay);
        refused.extend(["wrong_proof_output_index", "missing_proof_history"]);
        (plain, proof)
    };
    let final_names = if split {
        vec!["history.csv", "history.json"]
    } else {
        vec![
            "history.csv",
            "history.json",
            "plain-receipt.json",
            "selected-output.cecvsp",
        ]
    };
    if !split {
        let personal_records = personal.as_ref().unwrap();
        let foreign = open(env, Role::Recipient);
        let foreign_client = managed(&foreign);
        let path = exports.join("foreign-account.json");
        let (action, grant) = view.pending(&scope, &path);
        assert!(
            owner
                .network
                .save_activity_export(
                    &owner.wallet,
                    &owner.session,
                    &foreign.account,
                    &client,
                    Some(personal_records),
                    &window,
                    action,
                    &grant
                )
                .is_err()
        );
        assert!(!path.exists());
        let path = exports.join("foreign-wallet.json");
        let (action, grant) = view.pending(&scope, &path);
        assert!(
            owner
                .network
                .save_activity_export(
                    &foreign.wallet,
                    &foreign.session,
                    &foreign.account,
                    &foreign_client,
                    Some(personal_records),
                    &window,
                    action,
                    &grant
                )
                .is_err()
        );
        assert!(!path.exists());
        assert_eq!(foreign_client.financial_dispatch_counts(), (0, 0));
        foreign.wallet.close().unwrap();

        let path = exports.join("missing-personal.json");
        let (action, grant) = view.pending(&scope, &path);
        let missing_personal = ExportWindow {
            personal: None,
            ..view
        };
        assert!(missing_personal.save(action, &grant).is_err());
        assert!(!path.exists());
        let path = exports.join("stale-personal.json");
        let (action, grant) = view.pending(&scope, &path);
        let revision = detail(
            &owner,
            &client,
            Some(personal_records),
            &window,
            &key,
            |detail| {
                let Some(ActivityAnnotation::Present { revision, .. }) =
                    detail.annotation.exact().and_then(Option::as_ref)
                else {
                    panic!("protected test annotation missing");
                };
                *revision
            },
        );
        let changed_annotation = ActivityAnnotationEdit {
            request_id: random(),
            expected_revision: Some(revision),
            value: None,
        };
        edit(
            &owner,
            &client,
            personal_records,
            &window,
            &key,
            &changed_annotation,
        )
        .unwrap();
        assert!(view.save(action, &grant).is_err());
        assert!(!path.exists());

        let window = acquire(&owner, env, &client, Some(personal_records));
        let view = ExportWindow::new(&owner, &client, Some(personal_records), &window);
        let path = exports.join("stale-selection.json");
        let (action, grant) = view.pending(&scope, &path);
        owner.network.select(random(), FOREIGN).unwrap();
        owner.network.select(random(), PRIMARY).unwrap();
        let view = ExportWindow::new(&owner, &client, Some(personal_records), &window);
        assert!(view.save(action, &grant).is_err());
        assert!(!path.exists());
        let window = acquire(&owner, env, &client, Some(personal_records));
        let view = ExportWindow::new(&owner, &client, Some(personal_records), &window);
        let path = exports.join("busy-writer.json");
        let (action, grant) = view.pending(&scope, &path);
        let writer = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(owner.request.directory.join("keyring/writer.lock"))
            .unwrap();
        writer.try_lock().unwrap();
        assert!(view.save(action, &grant).is_err());
        assert!(!path.exists());
        drop(writer);
        changed_head_refusal(&view, &scope, &exports.join("stale-head.json"));
        let window = acquire(&owner, env, &client, Some(personal_records));
        let (restored_key, _) =
            financial_row(&owner, &client, Some(personal_records), &window, finality);
        assert!(restored_key == key);

        let view = ExportWindow::new(&owner, &client, Some(personal_records), &window);
        let path = exports.join("after-lock.json");
        let (action, grant) = view.pending(&scope, &path);
        assert!(owner.wallet.lock().unwrap().is_none());
        let view = ExportWindow::new(&owner, &client, Some(personal_records), &window);
        assert!(view.save(action, &grant).is_err());
        assert!(!path.exists());
        refused.extend([
            "foreign_account",
            "foreign_wallet",
            "missing_personal",
            "stale_personal",
            "selection_a_b_a",
            "financial_writer_lock_held",
            "changed_financial_head",
            "after_lock",
        ]);
    }
    assert_eq!(client.financial_dispatch_counts(), (0, 0));
    assert!(owner.wallet.close().unwrap().is_none());
    let mut names: Vec<_> = fs::read_dir(&exports)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, final_names);
    serial_result(
        evidence,
        if split {
            "split-export.json"
        } else {
            "atomic-export.json"
        },
        &json!({
            "pid": std::process::id(),
            "signed": signed,
            "csv": output_result(&csv),
            "json": output_result(&json),
            "plain_receipt": plain,
            "cec_view_receipt": proof,
            "refused": refused,
            "undated_rows_remain_unknown_under_local_date_filter": !split,
            "financial_dispatch_attempts_and_writes": [0, 0],
            "no_runtime_actor": true,
        }),
    );
}
