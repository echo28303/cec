//! Bounded genuine selected-peer ordinary delivery for convergence v2.
//! Uses registered disposable transport identity; never validator signing keys.
use cec_core::{
    Id,
    certificate::Vote,
    wire::{Context, Frame, Phase, put_bytes},
};
use cec_network::fixed::{self, NetworkConfig};
use libp2p::{Multiaddr, PeerId, identity};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
type Result<T> = std::result::Result<T, &'static str>;
const MAX_FRAME: usize = 1_048_576;
fn need(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn id(value: &str) -> Result<Id> {
    need(value.len() == 64, "ID_BOUND")?;
    let mut result = [0; 32];
    for (i, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let nibble = |v| match v {
            b'0'..=b'9' => Ok(v - b'0'),
            b'a'..=b'f' => Ok(v - b'a' + 10),
            _ => Err("ID_ENCODING"),
        };
        result[i] = nibble(pair[0])? * 16 + nibble(pair[1])?;
    }
    Ok(result)
}
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path).map_err(|_| "INPUT_METADATA")?;
    need(
        path.is_absolute()
            && path.canonicalize().map_err(|_| "INPUT_CANONICAL")? == path
            && m.is_file()
            && m.nlink() == 1
            && m.mode() & 0o077 == 0
            && m.uid() == fs::metadata("/proc/self").map_err(|_| "OWNER")?.uid()
            && m.len() <= maximum as u64,
        "PRIVATE_INPUT",
    )?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o4000)
        .open(path)
        .map_err(|_| "INPUT_NOFOLLOW")?;
    let opened = file.metadata().map_err(|_| "INPUT_METADATA")?;
    need(
        (m.dev(), m.ino(), m.len()) == (opened.dev(), opened.ino(), opened.len()),
        "INPUT_CHANGED",
    )?;
    let mut raw = Vec::new();
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "INPUT_READ")?;
    need(raw.len() as u64 == m.len(), "INPUT_LENGTH")?;
    Ok(raw)
}
fn write(path: &Path, raw: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or("OUTPUT_PARENT")?;
    let m = fs::symlink_metadata(parent).map_err(|_| "OUTPUT_METADATA")?;
    need(
        parent.canonicalize().map_err(|_| "OUTPUT_CANONICAL")? == parent
            && m.is_dir()
            && m.mode() & 0o077 == 0
            && !path.exists()
            && !path.is_symlink(),
        "PRIVATE_NEW_OUTPUT",
    )?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(0o400000)
        .open(path)
        .map_err(|_| "OUTPUT_CREATE")?;
    file.write_all(raw).map_err(|_| "OUTPUT_WRITE")?;
    file.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| "OUTPUT_PARENT_SYNC")
}

// Positional interface: run, transport role, three context IDs, payment path,
// tx ID, output dir, phase, reserve-certificate path or '-', then 1..3 triples.
async fn run(args: &[String]) -> Result<()> {
    need(
        args.len() >= 13 && args.len() <= 34 && (args.len() - 10) % 3 == 0,
        "ARGUMENTS",
    )?;
    let run = PathBuf::from(&args[0]);
    need(
        run.is_absolute()
            && run.canonicalize().map_err(|_| "RUN_PATH")? == run
            && run.components().any(|p| p.as_os_str() == ".local")
            && args[1].len() == 4
            && args[1].starts_with("v00")
            && args[1][3..].parse::<u32>().is_ok_and(|v| v < 9),
        "RUN_SCOPE",
    )?;
    let context = Context {
        network: id(&args[2])?,
        config: id(&args[3])?,
        profile: id(&args[4])?,
    };
    let directory = run.join("evidence/recovery-convergence");
    let payment_path = PathBuf::from(&args[5]);
    let output = PathBuf::from(&args[7]);
    need(
        payment_path.starts_with(&directory) && output.starts_with(&directory),
        "FIXTURE_SCOPE",
    )?;
    let payment = read(&payment_path, 10000)?;
    let tx = id(&args[6])?;
    let phase: Phase = args[8]
        .parse::<u8>()
        .map_err(|_| "PHASE")?
        .try_into()
        .map_err(|_| "PHASE")?;
    need(phase != Phase::Recover, "NO_V2_FAST_RECOVER")?;
    // The controller stops this role's owned node before borrowing transport.
    // Original identity bytes remain in place; no signing key is loaded.
    let key = identity::Keypair::from_protobuf_encoding(&read(
        &run.join("validators")
            .join(&args[1])
            .join("transport-key.bin"),
        4096,
    )?)
    .map_err(|_| "TRANSPORT_KEY")?;
    let own = key.public().to_peer_id();
    let mut peers = BTreeMap::from([(
        own,
        "/ip4/127.0.0.1/tcp/0"
            .parse::<Multiaddr>()
            .map_err(|_| "OWN_ROUTE")?,
    )]);
    let mut targets = Vec::new();
    let mut signers = Vec::new();
    for triple in args[10..].chunks_exact(3) {
        let peer: PeerId = triple[0].parse().map_err(|_| "PEER_ID")?;
        let signer = triple[2].parse::<u32>().map_err(|_| "SIGNER")?;
        need(
            peer != own && !targets.contains(&peer) && signer < 9 && !signers.contains(&signer),
            "DISTINCT_TARGETS",
        )?;
        peers.insert(peer, triple[1].parse().map_err(|_| "PEER_ROUTE")?);
        targets.push(peer);
        signers.push(signer);
    }
    let mut body = Vec::new();
    put_bytes(&mut body, &payment).map_err(|_| "PAYMENT_FRAME")?;
    if phase == Phase::Publish {
        let cert = PathBuf::from(&args[9]);
        need(cert.starts_with(&directory), "CERT_SCOPE")?;
        put_bytes(&mut body, &read(&cert, 1024)?).map_err(|_| "CERT_FRAME")?;
    } else {
        need(args[9] == "-", "NO_CERT_FOR_PHASE")?;
    }
    let mut request_id = [0; 16];
    request_id.copy_from_slice(&tx[..16]);
    let request_kind = match phase {
        Phase::Reserve => 1,
        Phase::Publish => 3,
        Phase::Recover => 11,
    };
    let response_kind = match phase {
        Phase::Reserve => 2,
        Phase::Publish => 4,
        Phase::Recover => 12,
    };
    let frame = fixed::encode(&context, request_kind, request_id, &body, MAX_FRAME)
        .map_err(|_| "REQUEST_FRAME")?;
    let config = NetworkConfig {
        context,
        peers,
        max_frame: MAX_FRAME,
        max_inflight: 8,
        max_per_peer: 4,
        request_timeout: Duration::from_secs(10),
    };
    let network = fixed::start(key, config)
        .await
        .map_err(|_| "NETWORK_START")?;
    let mut responses = Vec::new();
    // Sequential requests are finite and deliberately preserve partial evidence.
    for peer in targets {
        responses.push(network.handle.request(peer, frame.clone()).await);
    }
    network.shutdown().await;
    let mut votes = 0;
    let mut refused = 0;
    for (index, response) in responses.into_iter().enumerate() {
        let raw = response.map_err(|_| "REQUEST_INCOMPLETE_RETAINED")?;
        write(&output.join(format!("response-{index}.bin")), &raw)?;
        let decoded = Frame::decode(&raw, &context, MAX_FRAME).map_err(|_| "RESPONSE_FRAME")?;
        need(decoded.request_id == request_id, "RESPONSE_REQUEST_ID")?;
        if decoded.message_type == 10 {
            need(decoded.body.len() == 2, "REFUSAL_BOUND")?;
            refused += 1;
        } else {
            need(decoded.message_type == response_kind, "RESPONSE_PHASE")?;
            let vote = Vote::decode(decoded.body).map_err(|_| "VOTE_ENCODING")?;
            need(
                vote.phase == phase && vote.tx == tx && vote.signer == signers[index],
                "VOTE_IDENTITY",
            )?;
            votes += 1;
        }
    }
    let result = format!(
        "{{\"schema\":\"cec-recovery-convergence-delivery-v2\",\"status\":\"RESPONSES_SAVED\",\"votes\":{votes},\"refused\":{refused},\"network_shutdown\":true,\"strict_verification_required\":true}}"
    );
    write(&output.join("result.json"), result.as_bytes())?;
    println!("{result}");
    Ok(())
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if let Err(code) = run(&std::env::args().skip(1).collect::<Vec<_>>()).await {
        eprintln!("{code}");
        std::process::exit(1);
    }
}
