//! Independent, public-material-only selected-output verification client.
use cec_abci::{cli::NamProfileFiles, observer::VerifiedReplay};
use cec_disclosure::{
    SELECTED_OUTPUT_DISCLOSURE_V1_LEN, SelectedOutputDisclosureV1, verify_receipt,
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
[--local-authorization FILE]\n\nUses independently selected public initialization and signed history. R >= 2; \
the selected Transfer must be included by F = R - 1. No wallet or owner service \
is required. The 274-byte file alone is not a consensus proof.\n\nSuccess proves the exact monetary-checked output/history association through F, \
covered by signed successor R. It proves no identity, owner control, unspent \
status, spendability, balance, completeness, provenance or freshness after F.";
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
fn verify(values: BTreeMap<String, String>) -> Result<serde_json::Value, String> {
    let bytes = read_bounded(
        Path::new(&values["--disclosure"]),
        SELECTED_OUTPUT_DISCLOSURE_V1_LEN,
    )?;
    SelectedOutputDisclosureV1::decode(&bytes).map_err(|e| e.to_string())?;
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
    let receipt = verify_receipt(&bytes, &replay, &genesis).map_err(|e| e.to_string())?;
    let record = receipt.disclosure();
    let context = receipt.context();
    Ok(json!({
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
    }))
}
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{HELP}");
        return;
    }
    let result = options(args.into_iter())
        .map_err(str::to_owned)
        .and_then(verify);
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
