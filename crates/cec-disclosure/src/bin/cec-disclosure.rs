//! Independent, public-material-only selected-output verification client.
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_disclosure::{
    SELECTED_OUTPUT_DISCLOSURE_V1_LEN, SelectedOutputDisclosureV1, SpentStatus,
    control::{Attachment, MAX_ATTACHMENT_BYTES, Mode},
    snapshot, verify_control, verify_receipt,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const HELP: &str = "cec-disclosure verify --disclosure FILE --profile DIR --native-helper FILE \
--genesis FILE --genesis-sha256 HEX --config-hash HEX --blocks DIR --height R \
[--local-authorization FILE] \
[--control-proof FILE --challenge HEX --control-mode control-only|nullifier]\n\n\
Uses independently selected public initialization and signed history. R >= 2; \
the selected Transfer must be included by F = R - 1. No wallet or owner service \
is required. The 274-byte file alone is not a consensus proof.\n\n\
Receipt-only verifies the monetary-checked output through F. The optional group \
requires a separate owner-knowledge proof and an independently expected 32-byte \
challenge. Nullifier mode additionally checks selected-note spent status through \
F. Invalid or incomplete required evidence refuses without downgrade. Knowledge \
is at proof generation, not historical ownership. No identity, exclusivity, \
spendability, balances, completeness, provenance or freshness after F is proved.";
const SNAPSHOT_HELP: &str = "cec-disclosure verify-snapshot --snapshot FILE --expected-manifest HEX32 \
--mode receipt-only|control-only|nullifier [--challenge HEX32] \
--profile DIR --native-helper FILE --genesis FILE --genesis-sha256 HEX32 \
--config-hash HEX32 --blocks DIR --height R [--local-authorization FILE]\n\n\
Requires an independently expected manifest digest and required uniform mode. \
Proof modes require an independently expected auditor challenge; receipt-only \
accepts no challenge. One signed replay authenticates every selected row at \
F=R-1. Limits: 4 rows, 4 full asset IDs, 1625 manifest bytes, 18473 bundle bytes.\n\n\
Totals describe selected outputs only, with checked per-asset integer accounting. \
Only nullifier mode supplies spent/unspent-at-F totals. Creating-component public \
CEC fees are separate, counted once, and do not identify the fee payer. Selected \
output totals are not net flow, complete holdings or available-to-spend. A receipt \
manifest digest establishes exact content agreement, not owner authorship. Owner \
coverage is an assertion; completeness is not independently verified. Snapshots \
are plaintext. Nullifier disclosure permits lasting spend linkability.";
const SNAPSHOT_FLAGS: &[&str] = &[
    "--snapshot",
    "--expected-manifest",
    "--mode",
    "--profile",
    "--native-helper",
    "--genesis",
    "--genesis-sha256",
    "--config-hash",
    "--blocks",
    "--height",
    "--local-authorization",
    "--challenge",
];
const FLAGS: &[&str] = &[
    "--disclosure",
    "--profile",
    "--native-helper",
    "--genesis",
    "--genesis-sha256",
    "--config-hash",
    "--blocks",
    "--height",
    "--local-authorization",
    "--control-proof",
    "--challenge",
    "--control-mode",
];

fn options(
    mut args: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, String>, &'static str> {
    if args.next().as_deref() != Some("verify") {
        return Err("ARGUMENTS");
    }
    let mut values = BTreeMap::new();
    while let Some(key) = args.next() {
        if !FLAGS.contains(&key.as_str()) {
            return Err("ARGUMENTS");
        }
        let value = args
            .next()
            .filter(|v| !v.is_empty() && v.len() <= 4096)
            .ok_or("ARGUMENTS")?;
        if values.insert(key, value).is_some() {
            return Err("ARGUMENTS");
        }
    }
    if FLAGS[..8].iter().any(|k| !values.contains_key(*k)) {
        return Err("ARGUMENTS");
    }
    let control_count = ["--control-proof", "--challenge", "--control-mode"]
        .iter()
        .filter(|key| values.contains_key(**key))
        .count();
    if control_count != 0 && control_count != 3 {
        return Err("CONTROL_ARGUMENTS");
    }
    if values
        .get("--control-mode")
        .is_some_and(|m| !matches!(m.as_str(), "control-only" | "nullifier"))
    {
        return Err("CONTROL_MODE");
    }
    if let Some(challenge) = values.get("--challenge") {
        id(challenge)?;
    }
    Ok(values)
}
fn id(value: &str) -> Result<[u8; 32], &'static str> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("IDENTITY");
    }
    hex::decode(value)
        .map_err(|_| "IDENTITY")?
        .try_into()
        .map_err(|_| "IDENTITY")
}
fn read_bounded(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "INPUT")?;
    let metadata = file.metadata().map_err(|_| "INPUT")?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err("INPUT_LENGTH");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "INPUT")?;
    if bytes.len() > limit {
        return Err("INPUT_LENGTH");
    }
    Ok(bytes)
}
fn load_history(
    values: &BTreeMap<String, String>,
) -> Result<(ApplicationGenesis, VerifiedReplay), String> {
    let height = values["--height"].parse::<u64>().map_err(|_| "HEIGHT")?;
    if height == 0 || height > i64::MAX as u64 || height.to_string() != values["--height"] {
        return Err("HEIGHT".into());
    }
    let engine_sha = id(&values["--genesis-sha256"])?;
    let config = id(&values["--config-hash"])?;
    let authorization = values
        .get("--local-authorization")
        .map(|p| read_bounded(Path::new(p), 64 * 1024))
        .transpose()?;
    let profile = NamProfileFiles::load(Path::new(&values["--profile"])).map_err(|_| "PROFILE")?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let helper = Path::new(&values["--native-helper"]);
    let engine = Path::new(&values["--genesis"]);
    let genesis = profile
        .load_application(
            helper,
            engine,
            engine_sha,
            config,
            authorization.as_ref().map(|v| v.as_slice()),
            deadline,
        )
        .map_err(|_| "TRUST")?;
    let replay = VerifiedReplay::replay_until(
        &genesis,
        helper,
        engine,
        Path::new(&values["--blocks"]),
        height,
        deadline,
    )
    .map_err(|_| "HISTORY")?;
    Ok((genesis, replay))
}
fn snapshot_options(
    mut args: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, String>, &'static str> {
    if args.next().as_deref() != Some("verify-snapshot") {
        return Err("ARGUMENTS");
    }
    let mut values = BTreeMap::new();
    while let Some(key) = args.next() {
        if !SNAPSHOT_FLAGS.contains(&key.as_str()) {
            return Err("ARGUMENTS");
        }
        let value = args
            .next()
            .filter(|v| !v.is_empty() && v.len() <= 4096)
            .ok_or("ARGUMENTS")?;
        if values.insert(key, value).is_some() {
            return Err("ARGUMENTS");
        }
    }
    if SNAPSHOT_FLAGS[..10]
        .iter()
        .any(|k| !values.contains_key(*k))
    {
        return Err("ARGUMENTS");
    }
    let mode = snapshot_mode(&values["--mode"])?;
    id(&values["--expected-manifest"])?;
    match (mode, values.get("--challenge")) {
        (snapshot::Mode::ReceiptOnly, None) => {}
        (snapshot::Mode::ControlOnly | snapshot::Mode::Nullifier, Some(challenge)) => {
            id(challenge)?;
        }
        _ => return Err("SNAPSHOT_CHALLENGE"),
    }
    Ok(values)
}
fn snapshot_mode(value: &str) -> Result<snapshot::Mode, &'static str> {
    match value {
        "receipt-only" => Ok(snapshot::Mode::ReceiptOnly),
        "control-only" => Ok(snapshot::Mode::ControlOnly),
        "nullifier" => Ok(snapshot::Mode::Nullifier),
        _ => Err("SNAPSHOT_MODE"),
    }
}
fn verify(values: BTreeMap<String, String>) -> Result<serde_json::Value, String> {
    let bytes = read_bounded(
        Path::new(&values["--disclosure"]),
        SELECTED_OUTPUT_DISCLOSURE_V1_LEN,
    )?;
    SelectedOutputDisclosureV1::decode(&bytes).map_err(|e| e.to_string())?;
    let control_input = values
        .get("--control-proof")
        .map(|path| {
            let attachment = read_bounded(Path::new(path), MAX_ATTACHMENT_BYTES)?;
            Attachment::decode(&attachment).map_err(|_| "CONTROL_ENCODING")?;
            let mode = match values["--control-mode"].as_str() {
                "control-only" => Mode::ControlOnly,
                "nullifier" => Mode::Nullifier,
                _ => return Err("CONTROL_MODE"),
            };
            Ok::<_, &'static str>((attachment, mode, id(&values["--challenge"])?))
        })
        .transpose()?;
    let (genesis, replay) = load_history(&values)?;
    let controlled = control_input
        .as_ref()
        .map(|(attachment, mode, challenge)| {
            verify_control(&bytes, attachment, *mode, *challenge, &replay, &genesis)
                .map_err(|e| e.to_string())
        })
        .transpose()?;
    let receipt_only = if controlled.is_none() {
        Some(verify_receipt(&bytes, &replay, &genesis).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let receipt = controlled
        .as_ref()
        .map(|c| c.receipt())
        .or(receipt_only.as_ref())
        .ok_or("RECEIPT")?;
    let record = receipt.disclosure();
    let context = receipt.context();
    let mut report = json!({
        "schema":"cec-authenticated-receipt-report-v1", "status":"AUTHENTICATED_RECEIPT",
        "asset_id":hex::encode(record.opening.asset), "atomic_amount":record.opening.amount.to_string(),
        "transaction_id":hex::encode(record.transaction), "output_index":record.output_index,
        "commitment":hex::encode(receipt.commitment()),
        "inclusion_height":receipt.committed_height().to_string(), "transaction_index":receipt.transaction_index(),
        "append_position":receipt.position().to_string(),
        "cut_height":receipt.cut_height().to_string(), "cut_state_hash":hex::encode(receipt.cut_state_hash()),
        "anchor_height":receipt.anchor_height().to_string(), "anchor_hash":hex::encode(receipt.anchor_block_hash()),
        "network":hex::encode(context.network), "configuration":hex::encode(context.config), "profile":hex::encode(context.profile),
        "engine_genesis_sha256":hex::encode(receipt.engine_genesis_sha256()),
        "nam_context":{"bootstrap":hex::encode(record.context.bootstrap), "genesis":hex::encode(record.context.genesis),
            "proof":hex::encode(record.context.proof), "policy":hex::encode(record.context.policy)},
        "claim":"selected monetary-checked ordinary Transfer output accepted through cut F, covered by authenticated native successor R",
        "unchecked":["identity","owner_control","unspent_status","spendability","balance","completeness","provenance","freshness_after_cut"]
    });
    if let Some(checked) = controlled {
        let proof = checked.control();
        let spent = spent_report(checked.spent_status());
        report["schema"] = json!("cec-authenticated-control-report-v1");
        report["status"] = json!("AUTHENTICATED_CONTROL");
        report["receipt_status"] = json!("AUTHENTICATED_RECEIPT");
        report["owner_control"] = json!({"status":"KNOWLEDGE_AT_PROOF_GENERATION", "mode":values["--control-mode"],
            "statement_digest":hex::encode(proof.statement_digest()), "challenge":values["--challenge"]});
        report["nullifier_binding"] = match proof.bound_nullifier() {
            None => json!({"status":"NOT_DISCLOSED"}),
            Some(bound) => {
                json!({"status":"VERIFIED", "nullifier":hex::encode(bound.nullifier().bytes())})
            }
        };
        report["spent_status"] = spent;
        report["claim"] = json!(
            "selected authenticated receipt through F and owner-secret knowledge at proof generation; optional proven nullifier status through the same F"
        );
        report["unchecked"] = json!([
            "identity",
            "historical_ownership",
            "exclusive_control",
            "spendability",
            "balance",
            "completeness",
            "provenance",
            "freshness_after_cut"
        ]);
    }
    Ok(report)
}
fn spent_report(status: SpentStatus) -> serde_json::Value {
    match status {
        SpentStatus::NotChecked => json!({"status":"NOT_CHECKED"}),
        SpentStatus::Unspent { cut_height } => {
            json!({"status":"UNSPENT_AT_CUT", "cut_height":cut_height.to_string()})
        }
        SpentStatus::Spent {
            cut_height,
            height,
            transaction_index,
            transaction,
        } => json!({
            "status":"SPENT_AT_CUT", "cut_height":cut_height.to_string(), "height":height.to_string(),
            "transaction_index":transaction_index, "transaction_id":hex::encode(transaction)
        }),
    }
}
fn verify_snapshot(values: BTreeMap<String, String>) -> Result<serde_json::Value, String> {
    let bytes = read_bounded(Path::new(&values["--snapshot"]), snapshot::MAX_BUNDLE_BYTES)?;
    // Strict bounded grammar before loading trust or doing expensive replay work.
    snapshot::Bundle::decode(&bytes).map_err(|e| e.to_string())?;
    let expected_manifest = id(&values["--expected-manifest"])?;
    let mode = snapshot_mode(&values["--mode"])?;
    let challenge = values.get("--challenge").map(|s| id(s)).transpose()?;
    let (genesis, replay) = load_history(&values)?;
    let checked = snapshot::verify(
        &bytes,
        expected_manifest,
        mode,
        challenge,
        &replay,
        &genesis,
    )
    .map_err(|e| e.to_string())?;
    let manifest = checked.manifest();
    let assets = checked
        .totals()
        .iter()
        .map(|total| {
            json!({
                "asset_id":hex::encode(total.asset),
                "selected_output_total":total.selected_output_total.to_string(),
                "selected_unspent_at_cut":total.selected_unspent_at_cut.map(|v| v.to_string()),
                "selected_spent_by_cut":total.selected_spent_by_cut.map(|v| v.to_string())
            })
        })
        .collect::<Vec<_>>();
    let fees = checked
        .fees()
        .iter()
        .map(|fee| {
            json!({
                "transaction_id":hex::encode(fee.transaction), "public_cec_fee":fee.fee.to_string()
            })
        })
        .collect::<Vec<_>>();
    let rows = checked.rows().iter().map(|row| {
        let receipt = row.receipt();
        let record = receipt.disclosure();
        let role = match row.role() {
            snapshot::Role::OutgoingRecipient => "outgoing_recipient",
            snapshot::Role::IncomingOutput => "incoming_output",
            snapshot::Role::Change => "change",
        };
        json!({"transaction_id":hex::encode(record.transaction), "output_index":record.output_index,
            "asset_id":hex::encode(record.opening.asset), "atomic_amount":record.opening.amount.to_string(),
            "inclusion_height":receipt.committed_height().to_string(), "transaction_index":receipt.transaction_index(),
            "append_position":receipt.position().to_string(), "asserted_role":role,
            "spent_status":spent_report(row.spent_status())})
    }).collect::<Vec<_>>();
    let coverage = match manifest.coverage {
        snapshot::Coverage::SelectedRecords => "SelectedRecords",
        snapshot::Coverage::OwnerAssertedSnapshot => "OwnerAssertedSnapshot",
    };
    Ok(json!({
        "schema":"cec-authenticated-snapshot-report-v1", "status":"AUTHENTICATED_SNAPSHOT",
        "mode":values["--mode"], "manifest_digest":hex::encode(checked.digest()),
        "coverage":coverage, "verified_coverage":"SelectedRecords",
        "coverage_assertion_status":if manifest.coverage == snapshot::Coverage::OwnerAssertedSnapshot {
            "owner asserted, completeness not independently verified"
        } else { "exact independently expected selected inventory" },
        "origin_scope":"ordinary Transfer outputs", "plaintext":true,
        "cut_height":manifest.cut_height.to_string(), "cut_state_hash":hex::encode(manifest.cut_state_hash),
        "anchor_height":manifest.anchor_height.to_string(), "anchor_hash":hex::encode(manifest.anchor_block_hash),
        "creation_start":manifest.creation_start.to_string(), "creation_end":manifest.creation_end.to_string(),
        "network":hex::encode(manifest.context.network), "configuration":hex::encode(manifest.context.config),
        "profile":hex::encode(manifest.context.profile), "engine_genesis_sha256":hex::encode(manifest.engine_genesis_sha256),
        "nam_context":{"bootstrap":hex::encode(manifest.nam_context.bootstrap), "genesis":hex::encode(manifest.nam_context.genesis),
            "proof":hex::encode(manifest.nam_context.proof), "policy":hex::encode(manifest.nam_context.policy)},
        "owner_control":if mode == snapshot::Mode::ReceiptOnly { "NOT_CHECKED" } else { "KNOWLEDGE_AT_PROOF_GENERATION" },
        "spent_totals_status":if mode == snapshot::Mode::Nullifier { "CHECKED_AT_CUT" } else { "NOT_CHECKED" },
        "assets":assets, "rows":rows, "represented_creation_components":fees,
        "public_cec_fee_total":checked.public_cec_fee_total().to_string(),
        "limits":{"rows":snapshot::MAX_ROWS,"assets":snapshot::MAX_ASSETS,
            "manifest_bytes":snapshot::MAX_MANIFEST_BYTES,"bundle_bytes":snapshot::MAX_BUNDLE_BYTES},
        "claim":"every exact selected output authenticated at one cut; proof modes bind owner knowledge to the whole manifest",
        "limitations":["selected output totals are not net flow, income or complete holdings",
            "unspent-at-cut is not available-to-spend", "public fees do not identify their payer",
            "role labels are exporter assertions", "a receipt manifest digest does not prove owner authorship",
            "nullifiers permit lasting spend linkability"],
        "unchecked":["identity","historical_ownership","exclusive_control","spendability","complete_wallet_coverage",
            "provenance","freshness_after_cut"]
    }))
}
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{HELP}\n\n{SNAPSHOT_HELP}");
        return;
    }
    let result = if args.first().map(String::as_str) == Some("verify-snapshot") {
        snapshot_options(args.into_iter())
            .map_err(str::to_owned)
            .and_then(verify_snapshot)
    } else {
        options(args.into_iter())
            .map_err(str::to_owned)
            .and_then(verify)
    };
    match result {
        Ok(report) => println!("{report}"),
        Err(class) => {
            eprintln!("VERIFICATION_FAILED {class}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_arguments_and_identities() {
        assert!(
            options(
                ["verify", "--trusted", "yes"]
                    .map(str::to_owned)
                    .into_iter()
            )
            .is_err()
        );
        assert!(
            options(
                ["verify", "--height", "3", "--height", "4"]
                    .map(str::to_owned)
                    .into_iter()
            )
            .is_err()
        );
        assert!(id(&"A".repeat(64)).is_err());
        assert_eq!(id(&"01".repeat(32)).unwrap(), [1; 32]);
    }
    #[test]
    fn control_input_group_requires_independent_challenge_and_exact_mode() {
        let base = [
            "verify",
            "--disclosure",
            "r",
            "--profile",
            "p",
            "--native-helper",
            "h",
            "--genesis",
            "g",
            "--genesis-sha256",
            "00",
            "--config-hash",
            "00",
            "--blocks",
            "b",
            "--height",
            "2",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(options(base.clone().into_iter()).is_ok());
        for suffix in [
            vec!["--control-proof", "c"],
            vec!["--challenge", "00"],
            vec!["--control-proof", "c", "--challenge", "00"],
        ] {
            let mut args = base.clone();
            args.extend(suffix.into_iter().map(str::to_owned));
            assert!(options(args.into_iter()).is_err());
        }
        for mode in ["control-only", "nullifier", "unknown"] {
            let mut args = base.clone();
            args.extend(
                [
                    "--control-proof",
                    "c",
                    "--control-mode",
                    mode,
                    "--challenge",
                ]
                .map(str::to_owned),
            );
            args.push("ab".repeat(32));
            assert_eq!(options(args.into_iter()).is_ok(), mode != "unknown");
        }
    }
    #[test]
    fn snapshot_requires_independent_digest_mode_and_challenge() {
        let mut base = vec![
            "verify-snapshot".into(),
            "--snapshot".into(),
            "s".into(),
            "--expected-manifest".into(),
            "ab".repeat(32),
            "--mode".into(),
            "receipt-only".into(),
            "--profile".into(),
            "p".into(),
            "--native-helper".into(),
            "h".into(),
            "--genesis".into(),
            "g".into(),
            "--genesis-sha256".into(),
            "00".repeat(32),
            "--config-hash".into(),
            "00".repeat(32),
            "--blocks".into(),
            "b".into(),
            "--height".into(),
            "2".into(),
        ];
        assert!(snapshot_options(base.clone().into_iter()).is_ok());
        let mut missing_digest = base.clone();
        missing_digest.drain(3..5);
        assert!(snapshot_options(missing_digest.into_iter()).is_err());
        let mut supplied_challenge = base.clone();
        supplied_challenge.extend(["--challenge".into(), "cd".repeat(32)]);
        assert!(snapshot_options(supplied_challenge.into_iter()).is_err());
        for mode in ["control-only", "nullifier"] {
            base[6] = mode.into();
            assert!(snapshot_options(base.clone().into_iter()).is_err());
            let mut proof = base.clone();
            proof.extend(["--challenge".into(), "cd".repeat(32)]);
            assert!(snapshot_options(proof.clone().into_iter()).is_ok());
            proof.extend(["--control-proof".into(), "unbound".into()]);
            assert!(snapshot_options(proof.into_iter()).is_err());
        }
        base[6] = "unknown".into();
        assert!(snapshot_options(base.into_iter()).is_err());
    }
    #[test]
    fn nonregular_input_refuses_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let path = std::env::temp_dir().join(format!("cec-disclosure-fifo-{}", std::process::id()));
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(read_bounded(&path, 274).err(), Some("INPUT_LENGTH"));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn bounded_record_read_refuses_extra_and_decode_refuses_short() {
        let path = std::env::temp_dir().join(format!("cec-disclosure-read-{}", std::process::id()));
        fs::write(&path, vec![0; SELECTED_OUTPUT_DISCLOSURE_V1_LEN + 1]).unwrap();
        assert!(read_bounded(&path, SELECTED_OUTPUT_DISCLOSURE_V1_LEN).is_err());
        fs::write(&path, vec![0; SELECTED_OUTPUT_DISCLOSURE_V1_LEN - 1]).unwrap();
        let short = read_bounded(&path, SELECTED_OUTPUT_DISCLOSURE_V1_LEN).unwrap();
        assert!(SelectedOutputDisclosureV1::decode(&short).is_err());
        fs::remove_file(path).unwrap();
    }
}
