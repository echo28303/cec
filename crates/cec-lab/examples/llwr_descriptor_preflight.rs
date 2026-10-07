//! Offline descriptor admission only. Disposable in-memory component keys are
//! never native validator identities, persisted signing state, or wallet funds.
use cec_core::{certificate::Certificate, cj};
use cec_lab::Plan;
use cec_ledger::NetworkDescriptor;
use libp2p_identity::Keypair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::ExitCode};

fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}

fn preflight(path: &Path) -> Result<Value, &'static str> {
    let plan = Plan::read(path).map_err(|_| "LOCAL_PLAN_REJECTED")?;
    let normalized = serde_json::to_value(&plan).map_err(|_| "PLAN_ENCODING")?;
    let limits = json!({"max_transaction_bytes":10000,"max_frame_bytes":65536,
        "max_checkpoint_bytes":16777216,"max_checkpoint_transactions":1024});
    if plan.validator_count != 9
        || plan.mode != "cec"
        || plan.fixed_fee_atomic != "1"
        || plan.recovery_contract.is_some()
        || normalized.get("recovery_contract").is_some()
        || normalized["consensus_limits"] != limits
        || plan.local.checkpoint_interval_ms != 15000
        || plan.local.native_block_max_bytes != 33554432
    {
        return Err("EXACT_HEALTHY_N9_V0_REQUIRED");
    }
    let members = (0..9).map(|_| {
        let cec = Keypair::generate_ed25519();
        let comet = Keypair::generate_ed25519();
        let transport = Keypair::generate_ed25519();
        json!({"cec_public_key_hex":hex::encode(cec.public().try_into_ed25519().expect("Ed25519").to_bytes()),
            "comet_public_key_hex":hex::encode(comet.public().try_into_ed25519().expect("Ed25519").to_bytes()),
            "transport_peer_id":transport.public().to_peer_id().to_string()})
    }).collect::<Vec<_>>();
    let mut descriptor = json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode([1u8;32]),"mode":plan.mode,
        "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,
        "fixed_fee_atomic":plan.fixed_fee_atomic,"consensus_limits":limits});
    let encoded = cj::encode(&descriptor).map_err(|_| "DESCRIPTOR_ENCODING")?;
    let accepted = NetworkDescriptor::parse(&encoded).map_err(|_| "HEALTHY_DESCRIPTOR_REJECTED")?;
    if accepted.members().len() != 9
        || accepted.roster().quorum() != 7
        || accepted.recovery_enabled()
        || accepted.recovery_v2_enabled()
    {
        return Err("DESCRIPTOR_ROSTER_OR_VERSION");
    }
    let certificate =
        Certificate::max_size(accepted.roster()).map_err(|_| "CERTIFICATE_ENVELOPE")?;
    let ordinary_frame = cec_crypto::PAYMENT_BYTES + 2 * certificate + 12 + 83;
    let v2_frame = cec_core::recovery_v2::max_resolve_entry_bytes(
        accepted.roster(),
        cec_crypto::PAYMENT_BYTES,
    )
    .map_err(|_| "RECOVERY_ENVELOPE")?
    .max(
        cec_core::recovery_v2::max_seal_entry_bytes(cec_crypto::PAYMENT_BYTES)
            .map_err(|_| "RECOVERY_ENVELOPE")?,
    ) + 256;
    descriptor["schema_version"] = json!("cec-network-descriptor-v2");
    descriptor["recovery_contract"] = json!(cec_ledger::RECOVERY_V2_CONTRACT);
    let previous = cj::encode(&descriptor).map_err(|_| "DESCRIPTOR_ENCODING")?;
    if NetworkDescriptor::parse(&previous).is_ok() || v2_frame <= 65536 || ordinary_frame > 65536 {
        return Err("PREVIOUS_V2_ENVELOPE_COUNTEREXAMPLE_MISSING");
    }
    let raw = fs::read(path).map_err(|_| "PLAN_READ")?;
    let executable = std::env::current_exe().map_err(|_| "EXECUTABLE_PATH")?;
    let image = fs::read(executable).map_err(|_| "EXECUTABLE_READ")?;
    Ok(
        json!({"schema":"cec-llwr-descriptor-preflight-v1","status":"PASS",
        "scope":"OFFLINE_COMPONENT_DESCRIPTOR_ADMISSION_NOT_NATIVE_INITIALIZATION",
        "plan_sha256":sha(&raw),"fixture_source_sha256":sha(include_bytes!("llwr_descriptor_preflight.rs")),
        "executable_sha256":sha(&image),"validators":9,"quorum":7,
        "descriptor_schema":"cec-network-descriptor-v0","normalized_recovery_contract_absent":true,
        "healthy_v0_descriptor":"PASS","previous_v2_64k_descriptor":"REJECTED_INVALID_DESCRIPTOR",
        "ordinary_required_frame_bytes":ordinary_frame,"v2_required_frame_bytes":v2_frame,
        "configured_frame_bytes":65536,"native_initialized":false,"keys_persisted":false}),
    )
}

fn main() -> ExitCode {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = if arguments.len() == 2 && arguments[0] == "--plan" {
        preflight(Path::new(&arguments[1]))
    } else {
        Err("ARGUMENTS")
    };
    match result {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{}", json!({"status":"FAIL","failure_code":code}));
            ExitCode::FAILURE
        }
    }
}
