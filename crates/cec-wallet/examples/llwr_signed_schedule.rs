//! Genuine CEC transitions for an offline signed-history fixture.
//! The parent holds fresh native signing keys in memory; this program only
//! receives their public roster. No wallet/native-run keys or private artifacts
//! are imported. Full ledger validation remains the independent reference.
use cec_abci::genesis::EngineAppState;
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_wallet::wallet_setup::WalletSetup;
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const HEIGHTS: u64 = 8192;
const MONETARY_HEIGHTS: [u64; 4] = [4095, 4096, 4097, 8192];
const RECIPIENT_VALUE: u64 = 10;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRoster {
    schema: String,
    public_keys_hex: Vec<String>,
    equal_power: i64,
    fixture_only: bool,
}

fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}

fn private(path: &Path, directory: bool) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| "FIXTURE_PATH")?;
    // SAFETY: the syscall only reads the effective process owner.
    let owner = unsafe { libc::geteuid() };
    require(
        !m.file_type().is_symlink()
            && m.uid() == owner
            && m.mode() & 0o077 == 0
            && if directory { m.is_dir() } else { m.is_file() },
        "FIXTURE_PRIVATE_PATH",
    )
}

fn new_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "FIXTURE_NEW_FILE")
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = new_file(path)?;
    f.write_all(bytes).map_err(|_| "FIXTURE_WRITE")?;
    f.sync_all().map_err(|_| "FIXTURE_SYNC")
}

fn parse_paths() -> Result<(PathBuf, PathBuf)> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    require(
        args.len() == 4 && args[0] == "--roster" && args[2] == "--out",
        "FIXTURE_ARGUMENTS",
    )?;
    let roster = PathBuf::from(&args[1]);
    let out = PathBuf::from(&args[3]);
    require(roster.is_absolute() && out.is_absolute(), "FIXTURE_PATH")?;
    private(&out, true)?;
    private(&roster, false)?;
    require(
        out.canonicalize().map_err(|_| "FIXTURE_PATH")? == out
            && roster.canonicalize().map_err(|_| "FIXTURE_PATH")? == roster
            && roster.parent() == Some(out.as_path()),
        "FIXTURE_PATH",
    )?;
    Ok((roster, out))
}

fn read_roster(path: &Path) -> Result<NativeRoster> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "FIXTURE_ROSTER")?;
    require(
        f.metadata().map_err(|_| "FIXTURE_ROSTER")?.len() <= 4096,
        "FIXTURE_ROSTER",
    )?;
    let mut raw = Vec::new();
    f.take(4097)
        .read_to_end(&mut raw)
        .map_err(|_| "FIXTURE_ROSTER")?;
    require(raw.len() <= 4096, "FIXTURE_ROSTER")?;
    let roster: NativeRoster = serde_json::from_slice(&raw).map_err(|_| "FIXTURE_ROSTER")?;
    require(
        roster.schema == "cec-llwr-native-roster-v1"
            && roster.fixture_only
            && roster.equal_power == 10
            && roster.public_keys_hex.len() == 4,
        "FIXTURE_ROSTER",
    )?;
    let mut unique = BTreeSet::new();
    for k in &roster.public_keys_hex {
        let bytes = hex::decode(k).map_err(|_| "FIXTURE_ROSTER")?;
        require(
            bytes.len() == 32 && hex::encode(&bytes) == *k && unique.insert(bytes),
            "FIXTURE_ROSTER",
        )?;
    }
    Ok(roster)
}

fn random_seed() -> Result<Zeroizing<[u8; 32]>> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| "FIXTURE_ENTROPY")?;
    Ok(seed)
}

/// The recipient is a real independently retained current key enrollment. Only the
/// builder's independent key spends the fixture genesis. The recipient's
/// private history therefore has no missing outgoing authorization to guess
/// from chain data; later integration directly initializes its current Joint/sync path.
fn fixture_recipient(
    out: &Path,
    network: cec_core::Id,
    profile: cec_core::Id,
) -> Result<cec_crypto::Address> {
    let wallet_path = out.join("recipient-wallet");
    let keyring_path = out.join("recipient-keyring");
    let mut wallet = WalletSetup::create(&wallet_path, &keyring_path, network, profile)
        .map_err(|_| "FIXTURE_RECIPIENT_CREATE")?;
    let address = wallet.receiver().map_err(|_| "FIXTURE_RECIPIENT_ADDRESS")?;
    cec_wallet::address::decode_address(&address, &network).map_err(|_| "FIXTURE_RECIPIENT_ADDRESS")
}

fn ordinary_entry(ledger: &Ledger, bytes: &[u8], signers: &[SigningKey]) -> Result<Vec<u8>> {
    let tx = cec_crypto::transaction_id(bytes);
    let certificate = |phase: Phase| -> Result<Certificate> {
        let votes = signers
            .iter()
            .enumerate()
            .map(|(i, key)| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: key.sign(&ledger.context().statement(phase, tx)).to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .map_err(|_| "FIXTURE_CERTIFICATE")
    };
    let receipt = Receipt::encode(
        bytes,
        &certificate(Phase::Reserve)?,
        &certificate(Phase::Publish)?,
    )
    .map_err(|_| "FIXTURE_RECEIPT")?;
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt).map_err(|_| "FIXTURE_RECEIPT")?;
    Ok(entry)
}

fn run() -> Result<()> {
    let (roster_path, out) = parse_paths()?;
    let native = read_roster(&roster_path)?;
    let signers = (0..4)
        .map(|_| random_seed().map(|seed| SigningKey::from_bytes(&seed)))
        .collect::<Result<Vec<_>>>()?;
    let members = signers
        .iter()
        .zip(&native.public_keys_hex)
        .map(|(key, comet)| {
            let mut seed = random_seed()?;
            let peer = Keypair::ed25519_from_bytes(&mut seed[..])
                .map_err(|_| "FIXTURE_TRANSPORT")?
                .public()
                .to_peer_id()
                .to_string();
            Ok(json!({
                "cec_public_key_hex": hex::encode(key.verifying_key().to_bytes()),
                "comet_public_key_hex": comet,
                "transport_peer_id": peer,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let descriptor_bytes = cj::encode(&json!({
        "schema_version":"cec-network-descriptor-v0",
        "protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(&random_seed()?[..]),
        "mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
            "max_checkpoint_bytes":16777216,"max_checkpoint_transactions":1024}
    }))
    .map_err(|_| "FIXTURE_DESCRIPTOR")?;
    let descriptor =
        NetworkDescriptor::parse(&descriptor_bytes).map_err(|_| "FIXTURE_DESCRIPTOR")?;
    require(descriptor.roster().quorum() == 3, "FIXTURE_QUORUM")?;
    let crypto = NativeCrypto::checked_new().map_err(|_| "FIXTURE_PROFILE")?;
    let recipient = fixture_recipient(&out, descriptor.network_id(), descriptor.profile_id())?;
    let owner = generate_spending_key();
    let viewing = FullViewingKey::from(&owner);
    let address = viewing.address_at(0u32, Scope::External);
    let generated = generate_genesis(&crypto, &descriptor, &[PaymentOutput::new(address, 100)])
        .map_err(|_| "FIXTURE_GENESIS")?;
    let mut ledger = Ledger::initialize(
        &crypto,
        &descriptor_bytes,
        &generated.metadata,
        &generated.bundles,
    )
    .map_err(|_| "FIXTURE_GENESIS")?;
    let initial = ledger.state_hash();
    let wrapper = EngineAppState {
        network_descriptor: descriptor_bytes,
        crypto_profile_descriptor: ProfileArtifacts::embedded()
            .profile
            .ok_or("FIXTURE_PROFILE")?
            .to_vec(),
        genesis_metadata: generated.metadata,
        genesis_bundles: generated.bundles,
        config_hash: ledger.context().config,
    };
    write_new(
        &out.join("app-state.json"),
        &wrapper.encode().map_err(|_| "FIXTURE_APP_STATE")?,
    )?;
    let mut owned = ledger.genesis_entries()[0].trial_decrypt(&viewing.to_ivk(Scope::External));
    require(owned.len() == 1, "FIXTURE_OWNERSHIP")?;
    let mut received = owned.remove(0);
    let mut position = received.action_index as u64;
    let schedule_file = new_file(&out.join("schedule.jsonl"))?;
    let mut schedule = BufWriter::with_capacity(64 * 1024, schedule_file);
    for height in 1..=HEIGHTS {
        let previous = ledger.state_hash();
        let mut entries = Vec::new();
        if MONETARY_HEIGHTS.contains(&height) {
            let value = received
                .note
                .value()
                .inner()
                .checked_sub(RECIPIENT_VALUE + 1)
                .ok_or("FIXTURE_FEE")?;
            let bytes = crypto
                .build_payment(
                    &ledger.payment_context(),
                    &[SpendInput {
                        spending_key: owner.clone(),
                        note: received.note,
                        path: ledger
                            .tree()
                            .witness(position)
                            .map_err(|_| "FIXTURE_WITNESS")?,
                    }],
                    &[
                        PaymentOutput::new(recipient, RECIPIENT_VALUE),
                        PaymentOutput::new(address, value),
                    ],
                    ledger.tree().root(),
                )
                .map_err(|_| "FIXTURE_PROOF")?;
            entries.push(ordinary_entry(&ledger, &bytes, &signers)?);
        }
        let prepared = ledger
            .prepare(&crypto, height, &entries)
            .map_err(|_| "FIXTURE_TRANSITION")?;
        if !entries.is_empty() {
            require(prepared.payments().len() == 1, "FIXTURE_EFFECT")?;
            let mut notes = prepared.payments()[0]
                .legacy()
                .ok_or("FIXTURE_BASE_LANE")?
                .trial_decrypt(&viewing.to_ivk(Scope::External));
            require(notes.len() == 1, "FIXTURE_OWNERSHIP")?;
            received = notes.remove(0);
            position = prepared
                .delta()
                .first_commitment_position()
                .checked_add(received.action_index as u64)
                .ok_or("FIXTURE_POSITION")?;
        }
        ledger.activate(&prepared).map_err(|_| "FIXTURE_ACTIVATE")?;
        let row = json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,
            "header_app_hash_hex":hex::encode(previous),
            "post_app_hash_hex":hex::encode(ledger.state_hash()),
            "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>()});
        serde_json::to_writer(&mut schedule, &row).map_err(|_| "FIXTURE_SCHEDULE")?;
        schedule.write_all(b"\n").map_err(|_| "FIXTURE_SCHEDULE")?;
    }
    schedule.flush().map_err(|_| "FIXTURE_SYNC")?;
    schedule.get_ref().sync_all().map_err(|_| "FIXTURE_SYNC")?;
    require(
        ledger.height() == HEIGHTS
            && ledger.issued() == 100
            && ledger.collected_fees() == 4
            && ledger.tree_size() == 10
            && ledger.applied().len() == 4
            && received.note.value().inner() == 56,
        "FIXTURE_ACCOUNTING",
    )?;
    write_new(
        &out.join("cec-fixture.json"),
        &serde_json::to_vec(&json!({
            "schema":"cec-llwr-signed-fixture-cec-v1",
            "chain_id":ledger.chain_id(),"config_hash_hex":hex::encode(ledger.context().config),
            "genesis_app_hash_hex":hex::encode(initial),
            "heights":HEIGHTS,"monetary_heights":MONETARY_HEIGHTS
        }))
        .map_err(|_| "FIXTURE_METADATA")?,
    )?;
    write_new(
        &out.join("cec-fixture-result.json"),
        &serde_json::to_vec(&json!({
            "schema":"cec-llwr-genuine-schedule-result-v1",
            "classification":"offline genuine CEC proofs and public complete-chain schedule; no native campaign",
            "heights":HEIGHTS,"monetary_heights":MONETARY_HEIGHTS,
            "monetary_effects":4,"fees_atomic":"4","issued_atomic":"100",
            "retained_original_recipient_wallet":true,
            "recipient_positive_note_count":4,
            "tree_size":ledger.tree_size(),"final_post_state_hash_hex":hex::encode(ledger.state_hash()),
            "final_post_state_signed_as_next_header":false
        }))
        .map_err(|_| "FIXTURE_METADATA")?,
    )?;
    File::open(&out)
        .and_then(|f| f.sync_all())
        .map_err(|_| "FIXTURE_SYNC")?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!("LLWR_GENUINE_CEC_SCHEDULE_READY");
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
    }
}
