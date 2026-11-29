//! Prepare the public H9 checkpoint and original route enrollments for the
//! independently qualified Linux installed-wallet fixture. No wallet or
//! provider authority is selected.

use cec_abci::observer::VerifiedReplay;
use cec_api::checkpoints::{self, Checkpoint, Operation, Page, Replay};
use cec_core::{
    Id,
    pndr_private_routes::{self as wire, Binding, Manifest, Route, RouteRole},
};
use cec_wallet::{
    installed_setup::InstalledSetup,
    native_network::{HistoryCheckpoint, HistoryRoute},
};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const HEIGHT: u64 = 9;
const ALIAS: &str = "installed-public-history";
const TOR_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    direct_address: SocketAddr,
    direct_service_key: String,
    onion: String,
    socks_socket: PathBuf,
}

fn digest(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}

fn random() -> Id {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes).unwrap();
    bytes
}

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&Zeroizing::new(random()))
}

fn put(dir: &Path, name: &str, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(name))
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn encode_binding(binding: &Binding) -> Value {
    json!({
        "network": hex::encode(binding.network),
        "context": hex::encode(binding.context),
        "enrollment": hex::encode(binding.enrollment),
        "directory_key": hex::encode(binding.directory_key),
    })
}

fn direct_record(
    binding: &Binding,
    issuer: &SigningKey,
    address: SocketAddr,
    service: Id,
    start: u64,
    end: u64,
) -> Vec<u8> {
    let mut bytes =
        HistoryRoute::direct_enrollment_message(binding, address, service, start, end).unwrap();
    bytes.extend(issuer.sign(&bytes).to_bytes());
    bytes
}

fn tor_record(
    binding: Binding,
    issuer: &SigningKey,
    onion: &str,
    service: Id,
    start: u64,
    end: u64,
) -> Vec<u8> {
    let route = Route::new(
        RouteRole::PublicHistory,
        service,
        ALIAS.into(),
        onion.into(),
        80,
        vec![17],
    )
    .unwrap();
    let mut bytes = Manifest::new(binding, 1, [0; 32], start, end, vec![route])
        .unwrap()
        .encode()
        .unwrap();
    bytes.extend(
        issuer
            .sign(&wire::signature_message(&bytes).unwrap())
            .to_bytes(),
    );
    bytes
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [installation, installation_sha, input, output] = args.as_slice() else {
        panic!("usage: installed_history_routes INSTALLATION SHA256 ROUTE_INPUTS PRIVATE_OUTPUT");
    };
    let output = Path::new(output);
    let metadata = fs::symlink_metadata(output).unwrap();
    assert!(metadata.is_dir() && metadata.mode() & 0o777 == 0o700);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let started = Instant::now();
    let inputs: Inputs = serde_json::from_slice(&fs::read(input).unwrap()).unwrap();
    assert!(inputs.direct_address.ip().is_loopback());
    let direct_service = cec_api::id(&inputs.direct_service_key).unwrap();
    let tor_service = wire::onion_identity(&inputs.onion).unwrap();
    let installation_sha = installation_sha.to_str().unwrap();
    let install = InstalledSetup::load(
        Path::new(installation),
        cec_api::id(installation_sha).unwrap(),
    )
    .unwrap();
    let setup = install.environment();
    let deadline = Instant::now() + Duration::from_secs(120);
    let replay = VerifiedReplay::replay_until(
        &setup.genesis,
        setup.history_helper,
        setup.engine_genesis,
        setup.history_blocks,
        HEIGHT,
        deadline,
    )
    .unwrap();
    HistoryCheckpoint::authenticate(
        &setup.genesis,
        &replay,
        setup.history_helper,
        setup.engine_genesis,
        setup.history_blocks,
        deadline,
    )
    .unwrap();
    let ledger = replay.ledger();
    let tip = replay.tip_evidence().unwrap();
    assert_eq!(tip.height, HEIGHT);
    let block = fs::read(setup.history_blocks.join(format!("block-{HEIGHT}.json"))).unwrap();
    let commit = fs::read(setup.history_blocks.join(format!("commit-{HEIGHT}.json"))).unwrap();
    assert_eq!(digest(&block), tip.block_file_sha256);
    assert_eq!(digest(&commit), tip.commit_file_sha256);
    let response = checkpoints::encode(
        Operation::Get { height: HEIGHT },
        Ok(Page::get(Checkpoint {
            height: HEIGHT,
            block: block.into(),
            commit: commit.into(),
            replay: Replay {
                state_hash: ledger.state_hash(),
                root: ledger.root(),
                tree_size: ledger.tree_size(),
                engine_block_hash: tip.block_hash,
            },
        })),
    )
    .unwrap();

    let bind = |issuer: &SigningKey| {
        Binding::new(
            setup.genesis.ledger().context().network,
            HistoryRoute::onion_context(&setup.genesis),
            random(),
            issuer.verifying_key().to_bytes(),
        )
        .unwrap()
    };
    let direct_issuer = issuer();
    let tor_issuer = issuer();
    let direct_binding = bind(&direct_issuer);
    let tor_binding = bind(&tor_issuer);
    let (start, end) = (now - 60, now + 7200);
    let enrollment = direct_record(
        &direct_binding,
        &direct_issuer,
        inputs.direct_address,
        direct_service,
        start,
        end,
    );
    let enrollment_sha = digest(&enrollment);
    let manifest = tor_record(
        tor_binding.clone(),
        &tor_issuer,
        &inputs.onion,
        tor_service,
        start,
        end,
    );
    let manifest_digest = wire::signed_digest(&manifest).unwrap();
    let direct = HistoryRoute::direct(
        &setup.genesis,
        inputs.direct_address,
        direct_binding.clone(),
        &enrollment,
        enrollment_sha,
    )
    .unwrap();
    let tor = HistoryRoute::tor_required(
        &setup.genesis,
        tor_binding.clone(),
        &manifest,
        manifest_digest,
        tor_service,
        ALIAS,
        &inputs.socks_socket,
        TOR_TIMEOUT,
    )
    .unwrap();
    let mut foreign = direct_binding.clone();
    foreign.context[0] ^= 1;
    let foreign_record = direct_record(
        &foreign,
        &direct_issuer,
        inputs.direct_address,
        direct_service,
        start,
        end,
    );
    assert!(
        HistoryRoute::direct(
            &setup.genesis,
            inputs.direct_address,
            foreign,
            &foreign_record,
            digest(&foreign_record),
        )
        .is_err()
    );

    let catalog = serde_json::to_vec_pretty(&json!({
        "schema": "cec-public-history-catalog-v1",
        "installation_sha256": installation_sha,
        "height": HEIGHT,
        "direct": {
            "binding": encode_binding(&direct_binding),
            "address": inputs.direct_address,
            "enrollment_hex": hex::encode(enrollment),
            "enrollment_sha256": hex::encode(enrollment_sha),
        },
        "tor": {
            "binding": encode_binding(&tor_binding),
            "manifest_hex": hex::encode(&manifest),
            "manifest_digest": hex::encode(manifest_digest),
            "service_key": hex::encode(tor_service),
            "alias": ALIAS,
            "socks_socket": inputs.socks_socket,
            "connect_timeout_ms": TOR_TIMEOUT.as_millis() as u64,
        },
    }))
    .unwrap();
    put(output, "checkpoint-v1.bin", &response);
    put(output, "history-catalog.json", &catalog);
    let file_digest =
        |name: &str| hex::encode(digest(&fs::read(setup.history_blocks.join(name)).unwrap()));
    put(
        output,
        "checkpoint-proof.json",
        &serde_json::to_vec_pretty(&json!({
            "status": "PASS",
            "installation_sha256": installation_sha,
            "engine_genesis_sha256": hex::encode(setup.genesis.engine_sha256()),
            "application_genesis_hash": hex::encode(ledger.genesis_hash()),
            "observer_sha256": hex::encode(digest(&fs::read(setup.history_helper).unwrap())),
            "signed_height": HEIGHT,
            "signed_successor": HEIGHT + 1,
            "block_sha256": hex::encode(tip.block_file_sha256),
            "commit_sha256": hex::encode(tip.commit_file_sha256),
            "successor_block_sha256": file_digest("block-10.json"),
            "successor_commit_sha256": file_digest("commit-10.json"),
            "profile_identity": hex::encode(ledger.context().profile),
            "checkpoint_sha256": hex::encode(digest(&response)),
            "catalog_sha256": hex::encode(digest(&catalog)),
            "direct_route_id": hex::encode(direct.id()),
            "direct_enrollment_sha256": hex::encode(enrollment_sha),
            "tor_route_id": hex::encode(tor.id()),
            "tor_manifest_digest": hex::encode(manifest_digest),
            "tor_manifest_sha256": hex::encode(digest(&manifest)),
            "correctly_signed_wrong_context_refused": true,
            "elapsed_ms": started.elapsed().as_millis() as u64,
        }))
        .unwrap(),
    );
}
