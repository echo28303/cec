//! Read-only independent complete-genesis verifier. The separately selected trust
//! file is an input authority; values copied from the bundle do not establish it.
use cec_core::{Id, cj};
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, genesis_publication};
use cec_nam::{genesis, genesis_publication as nam, proof::Artifacts};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs::File,
    io::{self, Read},
    path::Path,
    sync::Arc,
};

const MAX_TRUST_BYTES: usize = 16 * 1024;
const TRUST_SCHEMA: &str = "cec-genesis-publication-trust-v1";
const TRUST_FIELDS: &[&str] = &[
    "schema",
    "allocation_source_hex",
    "profile_hex",
    "initial_height",
    "network_hex",
    "campaign_hex",
    "rules_hex",
    "cutoff_policy_hex",
    "finalizer_hex",
    "proof_hex",
    "policy_hex",
    "genesis_artifact_hex",
    "descriptor_hex",
];
fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 {
        return Err(invalid(
            "usage: verify_genesis_publication <complete-bundle> <independent-trust-json>",
        )
        .into());
    }
    let trust_bytes = read_bounded(Path::new(&args[1]), MAX_TRUST_BYTES)?;
    // Duplicate keys and unknown fields refuse; whitespace in this separate
    // operator-selected JSON document carries no canonical artifact meaning.
    let selected = cj::parse_unique(&trust_bytes, MAX_TRUST_BYTES)?;
    let fields = cj::exact_fields(&selected, TRUST_FIELDS)?;
    if fields["schema"].as_str() != Some(TRUST_SCHEMA) {
        return Err(invalid("unsupported publication trust schema").into());
    }
    let id = |name: &str| hex_id(&fields[name]);
    let initial_height = fields["initial_height"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("initial_height must be a positive u64"))?;
    let publication_trust = nam::Trust {
        parameters: nam::Parameters {
            allocation_source: id("allocation_source_hex")?,
            profile: id("profile_hex")?,
            initial_height,
        },
        network: id("network_hex")?,
        campaign: id("campaign_hex")?,
        rules: id("rules_hex")?,
        cutoff_policy: id("cutoff_policy_hex")?,
        finalizer: id("finalizer_hex")?,
        proof: id("proof_hex")?,
        policy: id("policy_hex")?,
    };
    let initialization_trust = InitializationTrust {
        genesis: genesis::Trust {
            artifact: id("genesis_artifact_hex")?,
            proof: publication_trust.proof,
            policy: publication_trust.policy,
        },
        descriptor: id("descriptor_hex")?,
    };
    let bytes = read_bounded(Path::new(&args[0]), genesis_publication::MAX_BUNDLE_BYTES)?;
    let reconstructed = genesis_publication::reconstruct(
        &bytes,
        &publication_trust,
        &initialization_trust,
        &NativeCrypto::new(),
        Arc::new(Artifacts::derive()?),
    )?;
    let ledger = &reconstructed.ledger;
    let descriptor = ledger.descriptor();
    let genesis = descriptor.nam_genesis();
    let partition = genesis.partition();
    let totals = partition.totals();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema":"cec-genesis-publication-verification-v1",
            "status":"PASS_COMPLETE_NETWORK_GENESIS_RECONSTRUCTION",
            "scope":"read-only local initialization; no activation; finalizer adoption does not attest global receipt timeliness",
            "publication_identity_hex":hex::encode(reconstructed.publication_identity),
            "nam_publication_identity_hex":hex::encode(reconstructed.nam_publication_identity),
            "network_hex":hex::encode(descriptor.network_id()),
            "descriptor_hex":hex::encode(cec_ledger::descriptor_digest(descriptor.bytes())),
            "configuration_hex":hex::encode(descriptor.configuration_id()),
            "genesis_artifact_hex":hex::encode(genesis.artifact_identity()),
            "genesis_hex":hex::encode(genesis.context().genesis),
            "partition_hex":hex::encode(partition.state_digest()),
            "root_hex":hex::encode(ledger.root()),
            "initial_state_hex":hex::encode(ledger.state_hash()),
            "profile_hex":hex::encode(reconstructed.parameters.profile),
            "initial_height":reconstructed.parameters.initial_height,
            "roster_members":descriptor.members().len(),
            "receipts":reconstructed.receipts.len(),
            "issued":totals.issued.to_string(), "bonded":totals.bonded.to_string(),
            "liquid":totals.liquid.to_string(), "locked":totals.locked.to_string(),
            "future_unissued":totals.future_unissued.to_string(),
        }))?
    );
    Ok(())
}
fn read_bounded(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    let input = File::open(path)?;
    let metadata = input.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err(invalid("input must be a bounded regular file"));
    }
    let mut bytes = Vec::new();
    input.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(invalid("input exceeds its byte bound"));
    }
    Ok(bytes)
}
fn hex_id(value: &Value) -> io::Result<Id> {
    let text = value
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| invalid("identity must be 64 lowercase hexadecimal characters"))?;
    hex::decode(text)
        .map_err(|_| invalid("invalid identity encoding"))?
        .try_into()
        .map_err(|_| invalid("invalid identity length"))
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
