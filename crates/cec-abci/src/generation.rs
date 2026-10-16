//! Local fixture construction using the real generator, verifier and durable signer.
//! This selects experiment inputs; it does not add a runtime issuance API.
use crate::{
    cli::{CliResult, ProfileFiles},
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    Id,
    certificate::{Certificate, Receipt},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput, SpendingKey,
    generate_spending_key,
};
use cec_ledger::{Ledger, Mode, NetworkDescriptor, generate_genesis};
use cec_store::{DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

#[derive(Clone, Copy)]
pub struct FixtureValues {
    pub funding_per_wallet: u64,
    pub first_receive: u64,
    pub second_receive: u64,
    pub fee: u64,
}

fn write_new(path: &Path, bytes: &[u8]) -> CliResult<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or("missing artifact parent")?)?.sync_all()?;
    Ok(())
}

fn check_run(run: &Path) -> CliResult<()> {
    let canonical = run.canonicalize()?;
    if fs::metadata(&canonical)?.permissions().mode() & 0o077 != 0 {
        return Err("run requires owner-only permissions".into());
    }
    let sentinel: serde_json::Value = serde_json::from_slice(&fs::read(run.join("CEC_RUN.json"))?)?;
    if sentinel["schema"] != "cec-abci-p3-run-v0"
        || sentinel["canonical_path"].as_str() != canonical.to_str()
    {
        return Err("run sentinel mismatch".into());
    }
    Ok(())
}

fn checkpoint_entry(writer: &DurableWriter, ledger: &Ledger, payment: &[u8]) -> CliResult<Vec<u8>> {
    if ledger.descriptor().is_pndr_public_candidate() {
        return Err("CEC_FIXTURE_LEGACY_ONLY".into());
    }
    let mut entry = Vec::new();
    if ledger.descriptor().mode() == Mode::BftControl {
        put_bytes(&mut entry, payment)?;
        return Ok(entry);
    }
    let VoteOutcome::Vote(reserve) = writer.reserve(payment)? else {
        return Err("fixture reserve did not produce a durable vote".into());
    };
    let id = cec_crypto::transaction_id(payment);
    let rc = Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        Phase::Reserve,
        id,
        &[reserve.vote],
    )?;
    let VoteOutcome::Vote(publish) = writer.publish(payment, &rc.encode()?)? else {
        return Err("fixture publication did not produce a durable vote".into());
    };
    let pc = Certificate::collect(
        &ledger.context(),
        ledger.descriptor().roster(),
        Phase::Publish,
        id,
        &[publish.vote],
    )?;
    let receipt = Receipt::encode(payment, &rc, &pc)?;
    writer.learn_receipt(&receipt)?;
    put_bytes(&mut entry, &receipt)?;
    Ok(entry)
}

/// Public construction helper reused by the one-node executable. Transport
/// identity generation belongs to the caller; its canonical identity is checked
/// by the same immutable descriptor parser used by every validator.
pub fn generate_single_validator(
    run: &Path,
    comet_public_key: Id,
    transport_peer_id: &str,
    mode: Mode,
    values: FixtureValues,
) -> CliResult<serde_json::Value> {
    check_run(run)?;
    let identity = ProvisionedIdentity::provision(&run.join("cec-identity"))?;
    let mut nonce = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let descriptor = cj::encode(&serde_json::json!({
        "schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":if mode==Mode::Cec {"cec"}else{"bft-control"},
        "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":[{"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":hex::encode(comet_public_key),"transport_peer_id":transport_peer_id}],
        "fixed_fee_atomic":values.fee.to_string(),
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":65536,"max_checkpoint_transactions":16}
    }))?;
    let network = NetworkDescriptor::parse(&descriptor)?;
    let possession = identity.prove_possession(nonce)?;
    network.roster().verify_possession(nonce, &[possession])?;
    write_new(
        &run.join("key-possession.json"),
        &serde_json::to_vec(
            &serde_json::json!({"challenge_hex":hex::encode(nonce),"signature_hex":hex::encode(possession)}),
        )?,
    )?;
    let crypto = NativeCrypto::checked_new()?;
    let alice = generate_spending_key();
    let bob = generate_spending_key();
    let recipient = generate_spending_key();
    let af = FullViewingKey::from(&alice);
    let bf = FullViewingKey::from(&bob);
    let rf = FullViewingKey::from(&recipient);
    let wallets = run.join("wallets");
    fs::DirBuilder::new().mode(0o700).create(&wallets)?;
    for (name, key) in [
        ("alice.key", &alice),
        ("bob.key", &bob),
        ("recipient.key", &recipient),
    ] {
        write_new(&wallets.join(name), key.to_bytes())?;
    }
    let artifacts = generate_genesis(
        &crypto,
        &network,
        &[
            PaymentOutput::new(
                af.address_at(0_u32, Scope::External),
                values.funding_per_wallet,
            ),
            PaymentOutput::new(
                bf.address_at(0_u32, Scope::External),
                values.funding_per_wallet,
            ),
        ],
    )?;
    let ledger = Ledger::initialize(
        &crypto,
        &descriptor,
        &artifacts.metadata,
        &artifacts.bundles,
    )?;
    write_new(&run.join("network-descriptor.json"), &descriptor)?;
    write_new(&run.join("genesis-metadata.json"), &artifacts.metadata)?;
    write_new(&run.join("genesis-bundles.bin"), &artifacts.bundles)?;
    let profile = ProfileArtifacts::embedded();
    let profile_directory = run.join("profile");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&profile_directory)?;
    for (name, bytes) in [
        ("crypto-profile.json", profile.profile),
        ("crypto-lock.json", profile.lock),
        ("verification-key.bin", profile.verification_key),
        ("Cargo.lock", profile.cargo_lock),
    ] {
        write_new(
            &profile_directory.join(name),
            bytes.ok_or("missing embedded profile")?,
        )?;
    }
    let app_state = EngineAppState {
        network_descriptor: descriptor,
        crypto_profile_descriptor: profile.profile.ok_or("missing profile")?.to_vec(),
        genesis_metadata: artifacts.metadata,
        genesis_bundles: artifacts.bundles,
        config_hash: ledger.context().config,
    };
    write_new(&run.join("app-state.json"), &app_state.encode()?)?;
    let writer = DurableWriter::create(
        WriterConfig {
            database: run.join("database"),
            identity: run.join("cec-identity"),
        },
        identity,
        ledger.clone(),
        profile,
    )?;
    let mut public_entries = Vec::new();
    for (index, (key, fvk, receive)) in [
        (alice, af, values.first_receive),
        (bob, bf, values.second_receive),
    ]
    .into_iter()
    .enumerate()
    {
        let notes = ledger.genesis_entries()[0].trial_decrypt(&fvk.to_ivk(Scope::External));
        let note = notes
            .into_iter()
            .next()
            .ok_or("funded genesis note did not decrypt")?;
        let change = values
            .funding_per_wallet
            .checked_sub(receive)
            .and_then(|n| n.checked_sub(values.fee))
            .ok_or("invalid fixture allocation")?;
        let payment = crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: key,
                note: note.note,
                path: ledger.tree().witness(note.action_index as u64)?,
            }],
            &[
                PaymentOutput::new(rf.address_at(0_u32, Scope::External), receive),
                PaymentOutput::new(fvk.address_at(1_u32, Scope::External), change),
            ],
            ledger.tree().root(),
        )?;
        let entry = checkpoint_entry(&writer, &ledger, &payment)?;
        let name = format!("entry-{}.bin", index + 1);
        write_new(&run.join(&name), &entry)?;
        public_entries.push(serde_json::json!({"file":name,"transaction_id":hex::encode(cec_crypto::transaction_id(&payment)),"sha256":hex::encode(Sha256::digest(&entry))}));
    }
    let result = serde_json::json!({"scope":"one-validator genuine P3 fixture; not network acceptance","mode":if mode==Mode::Cec {"cec"}else{"bft-control"},
        "chain_id":ledger.chain_id(),"config_hash":hex::encode(ledger.context().config),"genesis_state_hash":hex::encode(ledger.state_hash()),
        "genesis_root":hex::encode(ledger.root()),"issued_atomic":ledger.issued().to_string(),"genesis_spent_count":ledger.spends().len(),"entries":public_entries});
    write_new(
        &run.join("fixture-public.json"),
        &serde_json::to_vec_pretty(&result)?,
    )?;
    Ok(result)
}

fn read_spending_key(path: &Path) -> CliResult<SpendingKey> {
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        return Err("wallet key requires owner-only permissions".into());
    }
    let bytes: [u8; 32] = fs::read(path)?
        .try_into()
        .map_err(|_| "wrong wallet key size")?;
    Option::from(SpendingKey::from_bytes(bytes)).ok_or_else(|| "invalid wallet key".into())
}

/// Re-spending consumes the independently signed replay token, never a locally
/// advanced ledger. The native/CEC scan and witness are reconstructed afresh.
pub fn build_replay_spend(
    run: &Path,
    helper: &Path,
    engine_genesis: &Path,
    engine_sha: Id,
    blocks: &Path,
    height: u64,
) -> CliResult<serde_json::Value> {
    check_run(run)?;
    let public: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("fixture-public.json"))?)?;
    let config: Id = hex::decode(public["config_hash"].as_str().ok_or("missing config")?)?
        .try_into()
        .map_err(|_| "bad config")?;
    let profile = ProfileFiles::load(&run.join("profile"))?;
    let genesis = ApplicationGenesis::load(
        helper,
        engine_genesis,
        engine_sha,
        config,
        profile.artifacts(),
    )?;
    // This historical fixture path decrypts ciphertext-bearing legacy notes.
    // PNDR public replay has no wallet import authority or decryption fallback.
    if genesis.ledger().descriptor().is_pndr_public_candidate() {
        return Err("CEC_FIXTURE_LEGACY_ONLY".into());
    }
    let replay = VerifiedReplay::replay(&genesis, helper, engine_genesis, blocks, height)?;
    let recipient = read_spending_key(&run.join("wallets/recipient.key"))?;
    let receiver = read_spending_key(&run.join("wallets/alice.key"))?;
    let ivk = FullViewingKey::from(&recipient).to_ivk(Scope::External);
    let mut owned = None;
    for committed in replay.ledger().committed_payments() {
        let legacy = committed
            .payment()
            .legacy()
            .ok_or("CEC_FIXTURE_LEGACY_ONLY")?;
        for note in legacy.trial_decrypt(&ivk) {
            if owned
                .as_ref()
                .is_none_or(|(old, _): &(cec_crypto::ReceivedNote, u64)| {
                    old.note.value().inner() < note.note.value().inner()
                })
            {
                let position = committed.first_position() + note.action_index as u64;
                owned = Some((note, position));
            }
        }
    }
    let (note, position) = owned.ok_or("no received committed note")?;
    let value = note
        .note
        .value()
        .inner()
        .checked_sub(replay.ledger().descriptor().fee())
        .ok_or("received note cannot pay fee")?;
    let payment = genesis.crypto().build_payment(
        &replay.ledger().payment_context(),
        &[SpendInput {
            spending_key: recipient,
            note: note.note,
            path: replay.ledger().tree().witness(position)?,
        }],
        &[PaymentOutput::new(
            FullViewingKey::from(&receiver).address_at(2_u32, Scope::External),
            value,
        )],
        replay.ledger().tree().root(),
    )?;
    let writer = DurableWriter::open(
        WriterConfig {
            database: run.join("database"),
            identity: run.join("cec-identity"),
        },
        genesis.ledger().clone(),
        profile.artifacts(),
    )?;
    if writer.committed_head()?.state_hash != replay.ledger().state_hash() {
        return Err("private writer and signed observer heads differ".into());
    }
    let entry = checkpoint_entry(&writer, replay.ledger(), &payment)?;
    write_new(&run.join("entry-3.bin"), &entry)?;
    let result = serde_json::json!({"source":"independently verified signed history","scanned_height":replay.ledger().height(),"file":"entry-3.bin","transaction_id":hex::encode(cec_crypto::transaction_id(&payment)),"sha256":hex::encode(Sha256::digest(&entry))});
    write_new(
        &run.join("respending-public.json"),
        &serde_json::to_vec_pretty(&result)?,
    )?;
    Ok(result)
}
