//! Three-height n9 empty CEC history. Native fixture signing keys stay in the
//! Go author process; this helper creates no wallet or durable signing state.
use cec_abci::genesis::EngineAppState;
use cec_core::cj;
use cec_crypto::{NativeCrypto, ProfileArtifacts};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use libp2p_identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::json;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster {
    schema: String,
    public_keys_hex: Vec<String>,
    equal_power: u64,
    fixture_only: bool,
}
fn run() -> cec_lab::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 4 || args[0] != "--roster" || args[2] != "--out" {
        return Err("PREFIX_FIXTURE_ARGS".into());
    }
    let out = Path::new(&args[3]);
    if !out.is_absolute() || out.canonicalize()? != out || Path::new(&args[1]).parent() != Some(out)
    {
        return Err("PREFIX_FIXTURE_PATH".into());
    }
    let roster: Roster = cec_lab::read_json(Path::new(&args[1]))?;
    if roster.schema != "cec-llwr-native-roster-v1"
        || !roster.fixture_only
        || roster.equal_power != 10
        || roster.public_keys_hex.len() != 9
    {
        return Err("PREFIX_FIXTURE_ROSTER".into());
    }
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let mut seen = std::collections::BTreeSet::new();
    let mut members = Vec::new();
    for native in roster.public_keys_hex {
        if hex::decode(&native)?.len() != 32 || !seen.insert(native.clone()) {
            return Err("PREFIX_FIXTURE_ROSTER".into());
        }
        let cec = Keypair::generate_ed25519()
            .public()
            .try_into_ed25519()?
            .to_bytes();
        let peer = Keypair::generate_ed25519()
            .public()
            .to_peer_id()
            .to_string();
        members.push(json!({"cec_public_key_hex":hex::encode(cec),"comet_public_key_hex":native,"transport_peer_id":peer}));
    }
    let descriptor_bytes = cj::encode(
        &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}}),
    )?;
    let descriptor = NetworkDescriptor::parse(&descriptor_bytes)?;
    let crypto = NativeCrypto::checked_new()?;
    let generated = generate_genesis(&crypto, &descriptor, &[])?;
    let mut ledger = Ledger::initialize(
        &crypto,
        &descriptor_bytes,
        &generated.metadata,
        &generated.bundles,
    )?;
    if descriptor.roster().quorum() != 7 {
        return Err("PREFIX_FIXTURE_QUORUM".into());
    }
    let initial = ledger.state_hash();
    let app = EngineAppState {
        network_descriptor: descriptor_bytes,
        crypto_profile_descriptor: ProfileArtifacts::embedded()
            .profile
            .ok_or("PREFIX_FIXTURE_PROFILE")?
            .to_vec(),
        genesis_metadata: generated.metadata,
        genesis_bundles: generated.bundles,
        config_hash: ledger.context().config,
    };
    cec_lab::write_new(&out.join("app-state.json"), &app.encode()?)?;
    let mut schedule = Vec::new();
    for height in 1..=3 {
        let before = ledger.state_hash();
        let prepared = ledger.prepare(&crypto, height, &[])?;
        ledger.activate(&prepared)?;
        serde_json::to_writer(
            &mut schedule,
            &json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(before),"post_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":[]}),
        )?;
        schedule.push(b'\n');
    }
    cec_lab::write_new(&out.join("schedule.jsonl"), &schedule)?;
    cec_lab::write_new(
        &out.join("cec-fixture.json"),
        &serde_json::to_vec(
            &json!({"schema":"cec-llwr-prefix-component-cec-v1","heights":3,"chain_id":ledger.chain_id(),"config_hash_hex":hex::encode(ledger.context().config),"genesis_app_hash_hex":hex::encode(initial),"final_state_hash_hex":hex::encode(ledger.state_hash()),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),"network_id_hex":hex::encode(ledger.context().network)}),
        )?,
    )?;
    // No fixture signing key or wallet state is serialized.
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("PREFIX_FIXTURE_FAILURE");
        std::process::exit(1)
    }
}
