//! Fresh offline v2 genesis for the recovery-child process-death component.
//! No validator starts, native-run keys, delivery, or consensus finality.
use cec_abci::genesis::EngineAppState;
use cec_core::cj;
use cec_crypto::{NativeCrypto, PaymentOutput, ProfileArtifacts};
use cec_ledger::{Ledger, NetworkDescriptor, RECOVERY_V2_CONTRACT, generate_genesis};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use cec_wallet::{address::decode_address, wallet_setup::WalletSetup};
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut value = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(value.as_mut())
        .map_err(|_| "CHILD_FIXTURE_ENTROPY")?;
    Ok(value)
}
fn private(path: &Path, directory: bool) -> Result<()> {
    let m = path.symlink_metadata().map_err(|_| "CHILD_FIXTURE_PATH")?;
    need(
        path.is_absolute()
            && path.canonicalize().map_err(|_| "CHILD_FIXTURE_PATH")? == path
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && if directory {
                m.is_dir()
            } else {
                m.is_file() && m.mode() & 0o777 == 0o600
            },
        "CHILD_FIXTURE_OWNER_PATH",
    )
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    private(path.parent().ok_or("CHILD_FIXTURE_PARENT")?, true)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "CHILD_FIXTURE_NEW_FILE")?;
    f.write_all(bytes).map_err(|_| "CHILD_FIXTURE_WRITE")?;
    f.sync_all().map_err(|_| "CHILD_FIXTURE_SYNC")?;
    File::open(path.parent().unwrap())
        .and_then(|d| d.sync_all())
        .map_err(|_| "CHILD_FIXTURE_SYNC")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roster {
    schema: String,
    public_keys_hex: Vec<String>,
    equal_power: u64,
    fixture_only: bool,
}
fn run() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    need(
        args.len() == 4 && args[0] == "--roster" && args[2] == "--out",
        "CHILD_FIXTURE_ARGUMENTS",
    )?;
    let roster_path = PathBuf::from(&args[1]);
    let out = PathBuf::from(&args[3]);
    private(&out, true)?;
    private(&roster_path, false)?;
    need(
        roster_path.parent() == Some(out.as_path()),
        "CHILD_FIXTURE_ROSTER_SCOPE",
    )?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&roster_path)
        .map_err(|_| "CHILD_FIXTURE_ROSTER")?;
    need(
        f.metadata().map_err(|_| "CHILD_FIXTURE_ROSTER")?.len() <= 4096,
        "CHILD_FIXTURE_ROSTER_BOUND",
    )?;
    let mut bytes = Vec::new();
    (&mut f)
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| "CHILD_FIXTURE_ROSTER")?;
    need(bytes.len() <= 4096, "CHILD_FIXTURE_ROSTER_BOUND")?;
    let roster: Roster =
        serde_json::from_slice(&bytes).map_err(|_| "CHILD_FIXTURE_ROSTER_CODEC")?;
    need(
        matches!(
            roster.schema.as_str(),
            "cec-llwr-native-roster-v1"
                | "cec-llwr-native-roster-t13-v1"
                | "cec-llwr-native-roster-t13-ordinary-v1"
        ) && roster.fixture_only
            && roster.equal_power == 10
            && roster.public_keys_hex.len() == 4,
        "CHILD_FIXTURE_ROSTER",
    )?;
    let ordinary = roster.schema == "cec-llwr-native-roster-t13-ordinary-v1";
    let t13 = ordinary || roster.schema == "cec-llwr-native-roster-t13-v1";
    // Default funding preserves the original zero-change component contract.
    // The explicit prospective case funds the same payment100 + fee1 with
    // exactly one change unit. No retained wallet or historical fixture changes.
    let funding_option = match std::env::var("CEC_LLWR_CHILD_FIXTURE_FUNDING_ATOMIC") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("CHILD_FIXTURE_FUNDING_PRECONDITION"),
    };
    let funding = fixture_funding(funding_option.as_deref(), t13)?;
    let mut identities = Vec::new();
    let mut cec_fixture_keys = Zeroizing::new(Vec::new());
    let mut seen = BTreeSet::new();
    let mut members = Vec::new();
    for native in roster.public_keys_hex {
        let key = hex::decode(&native).map_err(|_| "CHILD_FIXTURE_ROSTER_KEY")?;
        need(
            key.len() == 32 && hex::encode(&key) == native && seen.insert(key),
            "CHILD_FIXTURE_ROSTER_KEY",
        )?;
        let key_seed = seed()?;
        let cec = SigningKey::from_bytes(&key_seed);
        let cec_public = if ordinary {
            let identity = ProvisionedIdentity::provision(
                &out.join(format!("ordinary-identity-{}", identities.len())),
            )
            .map_err(|_| "T13_FRESH_SIGNING_IDENTITY")?;
            let public = identity.public_key();
            identities.push(identity);
            public
        } else {
            if t13 {
                cec_fixture_keys.extend_from_slice(&key_seed[..]);
            }
            cec.verifying_key().to_bytes()
        };
        let mut transport = seed()?;
        let peer = Keypair::ed25519_from_bytes(&mut transport[..])
            .map_err(|_| "CHILD_FIXTURE_PEER")?
            .public()
            .to_peer_id()
            .to_string();
        members.push(json!({"cec_public_key_hex":hex::encode(cec_public),
            "comet_public_key_hex":native,"transport_peer_id":peer}));
    }
    let descriptor_bytes = cj::encode(&json!({"schema_version":"cec-network-descriptor-v2",
        "protocol_version":0,"epoch":0,"recovery_contract":RECOVERY_V2_CONTRACT,
        "network_nonce_hex":hex::encode(&seed()?[..]),"mode":"cec",
        "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,
        "fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,
        "max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}}))
        .map_err(|_| "CHILD_FIXTURE_DESCRIPTOR")?;
    let descriptor =
        NetworkDescriptor::parse(&descriptor_bytes).map_err(|_| "CHILD_FIXTURE_DESCRIPTOR")?;
    need(
        descriptor.recovery_v2_enabled() && descriptor.roster().quorum() == 3,
        "CHILD_FIXTURE_V2",
    )?;
    let crypto = NativeCrypto::checked_new().map_err(|_| "CHILD_FIXTURE_CRYPTO")?;
    let mut wallet = WalletSetup::create(
        &out.join("sender-wallet"),
        &out.join("sender-keyring"),
        descriptor.network_id(),
        descriptor.profile_id(),
    )
    .map_err(|_| "CHILD_FIXTURE_WALLET")?;
    let address = wallet.receiver().map_err(|_| "CHILD_FIXTURE_RECEIVER")?;
    let owned =
        decode_address(&address, &descriptor.network_id()).map_err(|_| "CHILD_FIXTURE_RECEIVER")?;
    let outputs = if t13 {
        vec![PaymentOutput::new(owned, 60), PaymentOutput::new(owned, 40)]
    } else {
        vec![PaymentOutput::new(owned, funding)]
    };
    let generated =
        generate_genesis(&crypto, &descriptor, &outputs).map_err(|_| "CHILD_FIXTURE_GENESIS")?;
    let mut ledger = Ledger::initialize(
        &crypto,
        &descriptor_bytes,
        &generated.metadata,
        &generated.bundles,
    )
    .map_err(|_| "CHILD_FIXTURE_GENESIS")?;
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            DurableWriter::create(
                WriterConfig {
                    database: out.join(format!("ordinary-writer-{i}")),
                    identity: out.join(format!("ordinary-identity-{i}")),
                },
                identity,
                ledger.clone(),
                ProfileArtifacts::embedded(),
            )
            .map_err(|_| "T13_FRESH_DURABLE_WRITER")
        })
        .collect::<Result<Vec<_>>>()?;
    let initial = ledger.state_hash();
    let app = EngineAppState {
        network_descriptor: descriptor_bytes,
        crypto_profile_descriptor: ProfileArtifacts::embedded()
            .profile
            .ok_or("CHILD_FIXTURE_PROFILE")?
            .to_vec(),
        genesis_metadata: generated.metadata,
        genesis_bundles: generated.bundles,
        config_hash: ledger.context().config,
    };
    write(
        &out.join("app-state.json"),
        &app.encode().map_err(|_| "CHILD_FIXTURE_APP_STATE")?,
    )?;
    write(&out.join("receiver-address.private"), address.as_bytes())?;
    if t13 {
        if !ordinary {
            write(
                &out.join("cec-fixture-signing-keys.private"),
                &cec_fixture_keys,
            )?;
        }
        let sink_key =
            cec_crypto::SpendingKey::from_zip32_seed(&seed()?[..], 1, zip32::AccountId::ZERO)
                .map_err(|_| "T13_SINK_KEY")?;
        let sink_view = cec_crypto::FullViewingKey::from(&sink_key);
        write(&out.join("t13-sink-fvk.private"), &sink_view.to_bytes())?;
        let sink = sink_view.address_at(
            zip32::DiversifierIndex::from(0u32),
            orchard::keys::Scope::External,
        );
        let sink_address = cec_wallet::address::encode_address(&descriptor.network_id(), &sink)
            .map_err(|_| "T13_SINK_ADDRESS")?;
        write(
            &out.join("t13-sink-address.private"),
            sink_address.as_bytes(),
        )?;
    }
    let mut schedule = Vec::new();
    for height in 1..=3 {
        let before = ledger.state_hash();
        let block = ledger
            .prepare(&crypto, height, &[])
            .map_err(|_| "CHILD_FIXTURE_CHECKPOINT")?;
        for writer in &writers {
            let record = writer
                .prepare_checkpoint(height, &[], [height as u8; 32])
                .map_err(|_| "T13_WRITER_EMPTY_STAGE")?;
            writer
                .commit_checkpoint(height, record.input_hash)
                .map_err(|_| "T13_WRITER_EMPTY_COMMIT")?;
        }
        ledger
            .activate(&block)
            .map_err(|_| "CHILD_FIXTURE_ACTIVATION")?;
        serde_json::to_writer(
            &mut schedule,
            &json!({"schema":"cec-llwr-signed-schedule-row-v1",
            "height":height,"header_app_hash_hex":hex::encode(before),
            "post_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":[]}),
        )
        .map_err(|_| "CHILD_FIXTURE_SCHEDULE")?;
        schedule.push(b'\n');
    }
    need(
        ledger.height() == 3
            && ledger.issued() == if t13 { 100 } else { u128::from(funding) }
            && ledger.collected_fees() == 0
            && ledger.applied().is_empty(),
        "CHILD_FIXTURE_SUPPLY",
    )?;
    write(&out.join("schedule.jsonl"), &schedule)?;
    write(&out.join("cec-fixture.json"), &serde_json::to_vec(&json!({
        "schema":"cec-llwr-child-component-cec-v1","heights":3,"chain_id":ledger.chain_id(),
        "config_hash_hex":hex::encode(ledger.context().config),"genesis_app_hash_hex":hex::encode(initial),
        "final_state_hash_hex":hex::encode(ledger.state_hash()),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),
        "network_id_hex":hex::encode(ledger.context().network)})).map_err(|_| "CHILD_FIXTURE_METADATA")?)?;
    Ok(())
}
fn fixture_funding(value: Option<&str>, t13: bool) -> Result<u64> {
    match (value, t13) {
        (None, _) | (Some("101"), false) => Ok(101),
        (Some("102"), false) => Ok(102),
        _ => Err("CHILD_FIXTURE_FUNDING_PRECONDITION"),
    }
}
#[cfg(test)]
mod funding_tests {
    use super::*;
    #[test]
    fn original_funding_default_and_explicit_one_change_draw() {
        assert_eq!(fixture_funding(None, false).unwrap(), 101);
        assert_eq!(fixture_funding(Some("101"), false).unwrap(), 101);
        assert_eq!(fixture_funding(Some("102"), false).unwrap(), 102);
    }
    #[test]
    fn alternate_funding_and_t13_override_refuse() {
        for value in ["0", "100", "103", "0102", " 102", "canary-private-payload"] {
            assert!(fixture_funding(Some(value), false).is_err());
        }
        assert_eq!(fixture_funding(None, true).unwrap(), 101);
        assert!(fixture_funding(Some("101"), true).is_err());
        assert!(fixture_funding(Some("102"), true).is_err());
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!("CHILD_OFFLINE_CEC_FIXTURE_READY");
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}
