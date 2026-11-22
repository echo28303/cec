//! Deliberate exact export of the selected, verified outgoing original.
use super::*;
use cec_wallet::native_network::{
    NativeActivityBody, NativeActivityFilter, NativeActivityKey, NativeActivityWindow,
    NativeHistoryExportFormat, NativeHistoryExportScope,
};
use std::os::unix::fs::symlink;

struct History<'a> {
    owner: &'a Owner,
    client: &'a RuntimeClient,
    window: &'a NativeActivityWindow,
    original: &'a str,
    key: NativeActivityKey,
}

impl History<'_> {
    fn preview(
        &self,
        path: &Path,
    ) -> cec_wallet::Result<(
        cec_wallet::native_network::NativeActivityExportAction,
        (Id, Id, usize),
    )> {
        let o = self.owner;
        o.network.preview_history_export(
            &o.wallet,
            &o.session,
            &o.account,
            self.client,
            None,
            self.window,
            &NativeHistoryExportScope {
                exact_key: Some(self.key),
                ..Default::default()
            },
            NativeHistoryExportFormat::Json,
            path,
            |preview| {
                assert_eq!(preview.destination, path);
                assert!(!preview.warnings.is_empty());
                assert_eq!(
                    preview.details["counts"]["selected_top_level_activities"],
                    "1"
                );
                (preview.attempt_id, preview.sha256, preview.byte_len)
            },
        )
    }

    fn write(&self, dir: &Path) -> Value {
        let o = self.owner;
        let canceled = dir.join("canceled.json");
        drop(self.preview(&canceled).unwrap());
        assert!(!canceled.exists());
        let link = dir.join("symlink.json");
        symlink(&canceled, &link).unwrap();
        assert!(self.preview(&link).is_err());
        assert!(!canceled.exists());

        let path = dir.join("selected-history.json");
        let (action, (attempt, digest, size)) = self.preview(&path).unwrap();
        assert!(!path.exists());
        let grant = o
            .wallet
            .authorize_sensitive(&o.session, action.authorization_preview(), credential())
            .unwrap();
        let saved = o
            .network
            .save_activity_export(
                &o.wallet,
                &o.session,
                &o.account,
                self.client,
                None,
                self.window,
                action,
                &grant,
            )
            .unwrap();
        assert_eq!(
            (saved.attempt_id, saved.sha256, saved.byte_len),
            (attempt, digest, size)
        );
        assert!(self.preview(&path).is_err());
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file());
        assert_eq!((meta.mode() & 0o7777, meta.nlink()), (0o600, 1));
        assert_eq!(meta.uid(), fs::metadata(dir).unwrap().uid());
        assert_eq!(meta.len(), size as u64);
        let bytes = fs::read(&path).unwrap();
        assert_eq!(<Id>::from(Sha256::digest(&bytes)), digest);
        let data: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(data["metadata"]["schema"], "cec_activity_history");
        assert_eq!(
            data["metadata"]["counts"]["selected_top_level_activities"],
            "1"
        );
        let rows = data["rows"].as_array().unwrap();
        let [operation, leg] = rows.as_slice() else {
            panic!("expected exactly one operation and one recipient leg");
        };
        assert_eq!(operation["record_type"], "operation");
        assert_eq!(operation["original_id"], self.original);
        assert_eq!(operation["status"], "confirmed");
        assert_eq!(operation["approved_fee_atoms"], "1");
        assert_eq!(operation["collected_fee_atoms"], "1");
        assert_eq!(leg["record_type"], "leg");
        assert_eq!(leg["activity_key"], operation["activity_key"]);
        assert!(leg["original_id"].is_null());
        assert_eq!(leg["amount_role"], "confirmed_payment_recipient");
        assert_eq!(leg["amount_atoms"], "500");
        assert_eq!(leg["asset_id"], hex::encode(NATIVE));
        for row in rows {
            for private in [
                "recipient_root",
                "annotation",
                "private_note",
                "opening",
                "signature",
            ] {
                assert!(row.get(private).is_none());
            }
        }
        json!({"sha256": hex::encode(digest), "bytes": size, "rows": rows.len(),
            "mode": "0600", "attempt": hex::encode(attempt),
            "canceled_existing_symlink_refused": true})
    }
}

pub(super) fn observe(
    owner: &Owner,
    client: &RuntimeClient,
    window: &NativeActivityWindow,
    originals: &Value,
    cold: bool,
) -> Value {
    let original = originals["confirmed"][0].as_str().unwrap();
    let filter = NativeActivityFilter::default();
    let wrong = NativeActivityFilter {
        account: Some(random()),
        ..Default::default()
    };
    let page = |filter: &NativeActivityFilter| {
        owner.network.publish_logical_activity_page(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            window,
            filter,
            16,
            None,
            |page| {
                page.rows
                    .into_iter()
                    .find(|row| row.original_id.as_deref() == Some(original))
                    .map(|row| (row.key, row.status, json!(page.coverage)))
            },
        )
    };
    assert!(page(&wrong).is_err());
    let (key, status, coverage) = page(&filter).unwrap().unwrap();
    assert_eq!(status, NativeLogicalActivityStatus::Confirmed);
    let detail = owner
        .network
        .publish_logical_activity_detail(
            &owner.wallet,
            &owner.session,
            &owner.account,
            client,
            None,
            window,
            &key,
            |detail| {
                let NativeActivityBody::Outgoing(body) = &detail.body else {
                    panic!("expected outgoing detail")
                };
                assert_eq!(hex::encode(body.request_hash), originals["confirmed"][1]);
                assert_eq!(body.recipients.len(), 1);
                assert_eq!(body.recipients[0].asset, hex::encode(NATIVE));
                assert_eq!(body.recipients[0].amount.exact().unwrap().atomic().0, 500);
                assert_eq!(body.fees.approved_cec.exact().unwrap().atomic().0, 1);
                json!({
                    "original": original, "key": key, "transaction": detail.row.transaction_id,
                    "observation": body.observation, "status": detail.row.status,
                    "initial_protection": body.initial_protection,
                    "current_protection_health": body.current_protection_health,
                    "coverage": coverage,
                })
            },
        )
        .unwrap();
    let export = if cold {
        Value::Null
    } else {
        History {
            owner,
            client,
            window,
            original,
            key,
        }
        .write(&evidence())
    };
    json!({"detail": detail, "export": export, "wrong_scope_refused": true})
}

pub(super) fn assert_preview_refused(
    owner: &Owner,
    client: &RuntimeClient,
    window: &NativeActivityWindow,
    case: &str,
) {
    let path = evidence().join(format!("{case}-export.json"));
    assert!(
        owner
            .network
            .preview_history_export(
                &owner.wallet,
                &owner.session,
                &owner.account,
                client,
                None,
                window,
                &NativeHistoryExportScope::default(),
                NativeHistoryExportFormat::Json,
                &path,
                |_| panic!("invalid capture exposed an export preview"),
            )
            .is_err()
    );
    assert!(!path.exists());
}
