//! Independent, public-material-only selected-output verification client.
use cec_abci::{cli::NamProfileFiles, genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_disclosure::{
    SELECTED_OUTPUT_DISCLOSURE_V1_LEN, SelectedOutputDisclosureV1, SpentStatus,
    control::{Attachment, MAX_ATTACHMENT_BYTES, Mode},
    grant, snapshot, verify_control, verify_receipt,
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
[--local-authorization FILE [--swaps-s18-local] | --swaps-freshness-component] \
[--control-proof FILE --challenge HEX --control-mode control-only|nullifier]\n\n\
Uses independently selected public initialization and signed history. R >= 2; \
the selected Transfer or native Swap payout0 must be included by F = R - 1. No wallet or owner service \
is required. The 274-byte file alone is not a consensus proof.\n\n\
S18 local verification requires --swaps-s18-local plus its exact independently \
selected --local-authorization permit and the matching compiled S18 observer. \
Its signed-history height is bounded by the authenticated S18 local profile. \
This selects normal live-run history verification; it grants no wallet or service effects.\n\n\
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
const GRANT_HELP: &str = "cec-disclosure verify-grant --grant FILE --audit-key-file ABS \
--expected-manifest HEX32 --mode receipt-only|control-only|nullifier [--challenge HEX32] \
--profile DIR --native-helper FILE --genesis FILE --genesis-sha256 HEX32 \
--config-hash HEX32 --blocks DIR --height R [--local-authorization FILE]\n\n\
Decrypts one CECVAG01 grant using only the separate native X25519 audit key, \
then applies the same full snapshot verification and independent expectations \
as verify-snapshot. No owner socket, wallet database, seed or recovery key is \
required. The key file contains one canonical native X25519 identity line in an \
absolute private directory, regular owned mode0600, at most 256 bytes. Grant \
limit 32768 bytes; authenticated payload 18485 bytes; bundle 18473 bytes.\n\n\
Confirm approved M and mode independently; use the auditor's challenge in proof \
modes. Transfer the ciphertext and public verification inputs separately from \
the key, which requires a separately controlled confidential channel. The audit \
key opens all approved snapshot fields. Copies of keys, ciphertexts and this \
sensitive plaintext report can be retained indefinitely and cannot be revoked. \
A data interval or cut is not key expiry. Wallet recovery cannot recreate an \
independent audit key. Fresh export keys do not undo disclosed nullifier linkage.\n\n\
Envelope authentication proves no sender signature, owner identity, provenance \
or recipient exclusivity. Receipt/control/nullifier claims and selected-coverage \
limits are unchanged. The public tag, age framing and ciphertext size reveal \
format/recipient types and may suggest row count or mode; filenames and transfer \
metadata can reveal more. No padding, anonymity or complete-wallet claim. No \
decrypted file or persistent viewer cache is created.";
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
    "--swaps-freshness-component",
    "--swaps-s18-local",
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
        let value = if matches!(
            key.as_str(),
            "--swaps-freshness-component" | "--swaps-s18-local"
        ) {
            "true".to_owned()
        } else {
            args.next()
                .filter(|v| !v.is_empty() && v.len() <= 4096)
                .ok_or("ARGUMENTS")?
        };
        if values.insert(key, value).is_some() {
            return Err("ARGUMENTS");
        }
    }
    if FLAGS[..8].iter().any(|k| !values.contains_key(*k)) {
        return Err("ARGUMENTS");
    }
    if (values.contains_key("--swaps-freshness-component")
        && (values.contains_key("--local-authorization")
            || values.contains_key("--swaps-s18-local")))
        || (values.contains_key("--swaps-s18-local")
            && !values.contains_key("--local-authorization"))
    {
        return Err("TRUST_SELECTION");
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
fn replay_height(values: &BTreeMap<String, String>) -> Result<u64, &'static str> {
    let height = values["--height"].parse::<u64>().map_err(|_| "HEIGHT")?;
    if height == 0 || height > i64::MAX as u64 || height.to_string() != values["--height"] {
        return Err("HEIGHT");
    }
    if values.contains_key("--swaps-s18-local")
        && !(2..=cec_core::pndr_s28_capacity::SwapsS18Local::MAX_NATIVE_HEIGHT).contains(&height)
    {
        return Err("HEIGHT");
    }
    Ok(height)
}
fn load_history(
    values: &BTreeMap<String, String>,
) -> Result<(ApplicationGenesis, VerifiedReplay), String> {
    let height = replay_height(values)?;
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
    let genesis = if values.contains_key("--swaps-freshness-component") {
        if authorization.is_some() {
            return Err("TRUST_SELECTION".into());
        }
        // Explicit closed read-only fixture selection; the exact descriptor,
        // compiled profile material and helper/genesis pins remain independently
        // checked. This factory creates no local effect or admission grant.
        ApplicationGenesis::load_swaps_freshness_component(
            helper,
            engine,
            engine_sha,
            config,
            profile.artifacts(),
            profile.trust(),
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            deadline,
        )
        .map_err(|_| "TRUST")?
    } else if values.contains_key("--swaps-s18-local") {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            // All trust inputs come from the verifier's own explicit selection.
            // The normal loader checks the exact S18 descriptor, permit, genesis,
            // proof material and distinct native observer before signed replay.
            ApplicationGenesis::load_swaps_s18_local_with_cancel(
                helper,
                engine,
                engine_sha,
                config,
                profile.artifacts(),
                profile.trust(),
                authorization.as_ref().ok_or("TRUST_SELECTION")?.as_slice(),
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                deadline,
            )
            .map_err(|_| "TRUST")?
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            return Err("S18_LOCAL_FEATURE_REQUIRED".into());
        }
    } else {
        profile
            .load_application(
                helper,
                engine,
                engine_sha,
                config,
                authorization.as_ref().map(|v| v.as_slice()),
                deadline,
            )
            .map_err(|_| "TRUST")?
    };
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
    args: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, String>, &'static str> {
    snapshot_input_options(args, false)
}
fn grant_options(
    args: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, String>, &'static str> {
    snapshot_input_options(args, true)
}
fn snapshot_input_options(
    mut args: impl Iterator<Item = String>,
    encrypted: bool,
) -> Result<BTreeMap<String, String>, &'static str> {
    let command = if encrypted {
        "verify-grant"
    } else {
        "verify-snapshot"
    };
    if args.next().as_deref() != Some(command) {
        return Err("ARGUMENTS");
    }
    let mut values = BTreeMap::new();
    while let Some(key) = args.next() {
        let allowed = if encrypted {
            SNAPSHOT_FLAGS[1..].contains(&key.as_str())
                || matches!(key.as_str(), "--grant" | "--audit-key-file")
        } else {
            SNAPSHOT_FLAGS.contains(&key.as_str())
        };
        if !allowed {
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
    if SNAPSHOT_FLAGS[1..10]
        .iter()
        .any(|k| !values.contains_key(*k))
        || if encrypted {
            !values.contains_key("--grant") || !values.contains_key("--audit-key-file")
        } else {
            !values.contains_key("--snapshot")
        }
    {
        return Err("ARGUMENTS");
    }
    if encrypted && !Path::new(&values["--audit-key-file"]).is_absolute() {
        return Err("AUDIT_KEY_PATH");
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
        "origin":receipt.origin().as_str(), "origin_scope":"selected-historical-receipt",
        "commitment":hex::encode(receipt.commitment()),
        "inclusion_height":receipt.committed_height().to_string(), "transaction_index":receipt.transaction_index(),
        "append_position":receipt.position().to_string(),
        "cut_height":receipt.cut_height().to_string(), "cut_state_hash":hex::encode(receipt.cut_state_hash()),
        "anchor_height":receipt.anchor_height().to_string(), "anchor_hash":hex::encode(receipt.anchor_block_hash()),
        "network":hex::encode(context.network), "configuration":hex::encode(context.config), "profile":hex::encode(context.profile),
        "engine_genesis_sha256":hex::encode(receipt.engine_genesis_sha256()),
        "nam_context":{"bootstrap":hex::encode(record.context.bootstrap), "genesis":hex::encode(record.context.genesis),
            "proof":hex::encode(record.context.proof), "policy":hex::encode(record.context.policy)},
        "claim":"selected monetary-checked ordinary output accepted through cut F, covered by authenticated native successor R; origin identifies Transfer or receipt-only native Swap payout; no current spendability or external delivery claim",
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
    verify_snapshot_bytes(&values, &bytes, false)
}
fn verify_grant(values: BTreeMap<String, String>) -> Result<serde_json::Value, String> {
    // Reject private-key file/grammar and grant authentication failures before
    // expensive history work. Never persist or render decrypted untrusted bytes.
    let key =
        grant::read_audit_key(Path::new(&values["--audit-key-file"])).map_err(|e| e.to_string())?;
    let ciphertext = read_bounded(Path::new(&values["--grant"]), grant::MAX_GRANT_BYTES)?;
    let bytes = grant::decrypt_snapshot(&ciphertext, &key).map_err(|e| e.to_string())?;
    drop(key);
    verify_snapshot_bytes(&values, &bytes, true)
}
fn verify_snapshot_bytes(
    values: &BTreeMap<String, String>,
    bytes: &[u8],
    encrypted: bool,
) -> Result<serde_json::Value, String> {
    // Strict bounded grammar before loading trust or doing expensive replay work.
    snapshot::Bundle::decode(bytes).map_err(|e| e.to_string())?;
    let expected_manifest = id(&values["--expected-manifest"])?;
    let mode = snapshot_mode(&values["--mode"])?;
    let challenge = values.get("--challenge").map(|s| id(s)).transpose()?;
    let (genesis, replay) = load_history(values)?;
    let checked = snapshot::verify(bytes, expected_manifest, mode, challenge, &replay, &genesis)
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
        "origin_scope":"ordinary Transfer outputs", "plaintext":!encrypted,
        "input_format":if encrypted { "CECVAG01" } else { "CECVSB01" },
        "input_encryption":if encrypted {
            json!({"status":"AUTHENTICATED_AGE_ENVELOPE", "sender_authorship":"NOT_ESTABLISHED",
                "recipient_exclusivity":"NOT_CERTIFIED"})
        } else { json!({"status":"PLAINTEXT_INPUT"}) },
        "report_contains_sensitive_plaintext":true,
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
        println!("{HELP}\n\n{SNAPSHOT_HELP}\n\n{GRANT_HELP}");
        return;
    }
    let result = if args.first().map(String::as_str) == Some("verify-snapshot") {
        snapshot_options(args.into_iter())
            .map_err(str::to_owned)
            .and_then(verify_snapshot)
    } else if args.first().map(String::as_str) == Some("verify-grant") {
        grant_options(args.into_iter())
            .map_err(str::to_owned)
            .and_then(verify_grant)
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
    fn swaps_s18_normal_selection_requires_exact_permit_and_bounded_signed_history() {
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
            "--swaps-s18-local",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(
            options(base.clone().into_iter()).err(),
            Some("TRUST_SELECTION")
        );
        let mut selected = base.clone();
        selected.extend(["--local-authorization".into(), "permit".into()]);
        let mut values = options(selected.clone().into_iter()).unwrap();
        assert_eq!(replay_height(&values), Ok(2));
        for height in ["0", "1", "02", "-1"] {
            values.insert("--height".into(), height.into());
            assert_eq!(replay_height(&values), Err("HEIGHT"));
        }
        values.insert(
            "--height".into(),
            (cec_core::pndr_s28_capacity::SwapsS18Local::MAX_NATIVE_HEIGHT + 1).to_string(),
        );
        assert_eq!(replay_height(&values), Err("HEIGHT"));
        values.insert(
            "--height".into(),
            cec_core::pndr_s28_capacity::SwapsS18Local::MAX_NATIVE_HEIGHT.to_string(),
        );
        assert!(replay_height(&values).is_ok());
        selected.push("--swaps-freshness-component".into());
        assert_eq!(options(selected.into_iter()).err(), Some("TRUST_SELECTION"));
        let mut duplicate = base;
        duplicate.extend([
            "--local-authorization".into(),
            "permit".into(),
            "--swaps-s18-local".into(),
        ]);
        assert_eq!(options(duplicate.into_iter()).err(), Some("ARGUMENTS"));
        // Snapshots/grants receive no S18 expansion from the receipt-only selector.
        assert!(!SNAPSHOT_FLAGS.contains(&"--swaps-s18-local"));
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
        let mut component = base.clone();
        component.push("--swaps-freshness-component".into());
        assert!(options(component.clone().into_iter()).is_ok());
        let mut duplicate = component.clone();
        duplicate.push("--swaps-freshness-component".into());
        assert!(options(duplicate.into_iter()).is_err());
        component.extend(["--local-authorization".into(), "permit".into()]);
        assert_eq!(
            options(component.into_iter()).err(),
            Some("TRUST_SELECTION")
        );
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
    fn grant_arguments() -> Vec<String> {
        [
            "verify-grant",
            "--grant",
            "grant",
            "--audit-key-file",
            "/private/audit.key",
            "--expected-manifest",
            &"ab".repeat(32),
            "--mode",
            "receipt-only",
            "--profile",
            "p",
            "--native-helper",
            "h",
            "--genesis",
            "g",
            "--genesis-sha256",
            &"00".repeat(32),
            "--config-hash",
            &"00".repeat(32),
            "--blocks",
            "b",
            "--height",
            "2",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    #[test]
    fn grant_requires_separate_key_and_all_independent_expectations() {
        let base = grant_arguments();
        assert!(grant_options(base.clone().into_iter()).is_ok());
        for flag in [
            "--grant",
            "--audit-key-file",
            "--expected-manifest",
            "--mode",
            "--profile",
            "--native-helper",
            "--genesis",
            "--genesis-sha256",
            "--config-hash",
            "--blocks",
            "--height",
        ] {
            let mut missing = base.clone();
            let index = missing.iter().position(|arg| arg == flag).unwrap();
            missing.drain(index..index + 2);
            assert!(grant_options(missing.into_iter()).is_err());
        }
        for suffix in [
            vec!["--snapshot", "plaintext"],
            vec!["--audit-key", "secret"],
            vec!["--recipient", "public"],
            vec!["--grant", "duplicate"],
            vec!["--challenge", "00"],
        ] {
            let mut invalid = base.clone();
            invalid.extend(suffix.into_iter().map(str::to_owned));
            assert!(grant_options(invalid.into_iter()).is_err());
        }
        let mut relative_key = base.clone();
        relative_key[4] = "audit.key".into();
        assert_eq!(
            grant_options(relative_key.into_iter()).err(),
            Some("AUDIT_KEY_PATH")
        );
        for mode in ["control-only", "nullifier"] {
            let mut proof = base.clone();
            proof[8] = mode.into();
            assert!(grant_options(proof.clone().into_iter()).is_err());
            proof.extend(["--challenge".into(), "cd".repeat(32)]);
            assert!(grant_options(proof.clone().into_iter()).is_ok());
            proof.push("--challenge".into());
            proof.push("ef".repeat(32));
            assert!(grant_options(proof.into_iter()).is_err());
        }
        let mut unknown = base;
        unknown[8] = "unknown".into();
        assert!(grant_options(unknown.into_iter()).is_err());
    }
    #[test]
    fn invalid_private_key_refuses_before_public_history_loading() {
        use std::os::unix::fs::PermissionsExt;
        let directory =
            std::env::temp_dir().join(format!("cec-disclosure-grant-key-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let key = directory.join("audit.key");
        fs::write(&key, b"invalid key\n").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let mut args = grant_arguments();
        args[4] = key.to_str().unwrap().to_owned();
        // The intentionally nonexistent public inputs would otherwise fail at
        // PROFILE. Private-key rejection yields no report object at all.
        let values = grant_options(args.into_iter()).unwrap();
        let failure = verify_grant(values).unwrap_err();
        assert!(failure.starts_with("GRANT_"));
        assert!(!failure.contains("invalid key"));
        fs::remove_file(key).unwrap();
        fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn grant_read_is_bounded_before_decryption() {
        let path =
            std::env::temp_dir().join(format!("cec-disclosure-grant-read-{}", std::process::id()));
        fs::write(&path, vec![0; grant::MAX_GRANT_BYTES + 1]).unwrap();
        assert_eq!(
            read_bounded(&path, grant::MAX_GRANT_BYTES).err(),
            Some("INPUT_LENGTH")
        );
        fs::remove_file(path).unwrap();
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
