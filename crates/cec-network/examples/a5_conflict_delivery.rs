//! Bounded test-only W09 selected-peer reserve delivery. The caller uses a
//! disposable registered transport identity; no validator signing key is read.
//! Each invocation delivers one exact payment to two selected distinct peers.
//! Vote cryptographic authentication belongs to the independently joined oracle.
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
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, &'static str>;
const MAX_FRAME: usize = 65536;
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
async fn run(args: &[String]) -> Result<()> {
    // Positional interface is deliberately fixed. All key material stays in
    // owner-only files; command arguments contain paths and public identities.
    need(args.len() == 15, "ARGUMENTS")?;
    let run = PathBuf::from(&args[0]);
    let role = &args[1];
    need(
        run.is_absolute()
            && run.canonicalize().map_err(|_| "RUN_PATH")? == run
            && run.components().any(|p| p.as_os_str() == ".local")
            && matches!(role.as_str(), "v000" | "v003"),
        "RUN_AND_DISPOSABLE_TRANSPORT_ROLE",
    )?;
    let context = Context {
        network: id(&args[2])?,
        config: id(&args[3])?,
        profile: id(&args[4])?,
    };
    let payment_path = PathBuf::from(&args[5]);
    need(
        payment_path.starts_with(run.join("evidence/a5-w09-fixture")),
        "EXACT_FIXTURE_PAYMENT_SCOPE",
    )?;
    let payment = read(&payment_path, MAX_FRAME - 87)?;
    let tx = id(&args[6])?;
    let output = PathBuf::from(&args[7]);
    need(
        output.starts_with(run.join("evidence/a5-w09-readiness"))
            || output.starts_with(run.join("evidence/a5-w09-measured")),
        "OUTPUT_SCOPE",
    )?;
    let own_key = identity::Keypair::from_protobuf_encoding(&read(
        &run.join("validators").join(role).join("transport-key.bin"),
        4096,
    )?)
    .map_err(|_| "DISPOSABLE_TRANSPORT_KEY")?;
    let own = own_key.public().to_peer_id();
    let first: PeerId = args[8].parse().map_err(|_| "PEER_ID")?;
    let second: PeerId = args[11].parse().map_err(|_| "PEER_ID")?;
    need(
        first != second && first != own && second != own,
        "TWO_DISTINCT_REMOTE_TARGETS",
    )?;
    let mut routes = BTreeMap::from([(
        own,
        "/ip4/127.0.0.1/tcp/0"
            .parse::<Multiaddr>()
            .map_err(|_| "OWN_ROUTE")?,
    )]);
    routes.insert(first, args[9].parse().map_err(|_| "TARGET_ROUTE")?);
    routes.insert(second, args[12].parse().map_err(|_| "TARGET_ROUTE")?);
    let signers = [
        args[10].parse::<u32>().map_err(|_| "SIGNER")?,
        args[13].parse::<u32>().map_err(|_| "SIGNER")?,
    ];
    need(
        signers.iter().all(|s| *s < 4)
            && signers[0] != signers[1]
            && args[14] == "reserve-only-no-unlock",
        "SIGNER_AND_SCOPE",
    )?;
    let config = NetworkConfig {
        context,
        peers: routes,
        max_frame: MAX_FRAME,
        max_inflight: 4,
        max_per_peer: 4,
        request_timeout: Duration::from_secs(2),
    };
    let (responses, elapsed, started_ns, finished_ns, time_namespace_inode) =
        deliver(own_key, config, first, second, &payment, tx).await?;
    for (index, raw) in responses.into_iter().enumerate() {
        let decoded =
            Frame::decode(&raw, &context, MAX_FRAME).map_err(|_| "RESERVE_RESPONSE_FRAME")?;
        let vote = Vote::decode(decoded.body).map_err(|_| "RESERVE_VOTE_ENCODING")?;
        let mut request_id = [0; 16];
        request_id.copy_from_slice(&tx[..16]);
        need(
            decoded.message_type == 2
                && decoded.request_id == request_id
                && vote.phase == Phase::Reserve
                && vote.tx == tx
                && vote.signer == signers[index],
            "RESERVE_RESPONSE_IDENTITY",
        )?;
        write(&output.join(format!("response-{index}.bin")), &raw)?;
    }
    write(&output.join("DELIVERY.json"), format!(
        "{{\"schema\":\"cec-a5-w09-delivery-clock-v1\",\"clock\":\"CLOCK_MONOTONIC\",\"time_namespace_inode\":{time_namespace_inode},\"first_submission_ns\":{started_ns},\"response_complete_ns\":{finished_ns},\"requests\":2,\"network_shutdown\":true}}\n"
    ).as_bytes())?;
    println!(
        "{{\"schema\":\"cec-a5-w09-delivery-v1\",\"state\":\"STRUCTURAL_RESPONSES_SAVED\",\"requests\":2,\"request_elapsed_ns\":{elapsed},\"cryptographic_vote_verification\":\"REQUIRED_BY_JOINED_ORACLE\",\"network_shutdown\":true}}"
    );
    Ok(())
}
#[repr(C)]
struct Timespec {
    seconds: std::ffi::c_long,
    nanos: std::ffi::c_long,
}
unsafe extern "C" {
    fn clock_gettime(clock: std::ffi::c_int, result: *mut Timespec) -> std::ffi::c_int;
}
fn monotonic_ns() -> Result<u64> {
    let mut raw = std::mem::MaybeUninit::<Timespec>::uninit();
    // Linux CLOCK_MONOTONIC=1; this example requires the Linux /proc lifecycle.
    need(
        unsafe { clock_gettime(1, raw.as_mut_ptr()) } == 0,
        "MONOTONIC_CLOCK",
    )?;
    let raw = unsafe { raw.assume_init() };
    u64::try_from(raw.seconds)
        .map_err(|_| "MONOTONIC_CLOCK")?
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(raw.nanos as u64))
        .ok_or("MONOTONIC_CLOCK")
}

async fn deliver(
    key: identity::Keypair,
    config: NetworkConfig,
    first: PeerId,
    second: PeerId,
    payment: &[u8],
    tx: Id,
) -> Result<([Vec<u8>; 2], u128, u64, u64, u64)> {
    let context = config.context;
    let mut body = Vec::new();
    put_bytes(&mut body, payment).map_err(|_| "REQUEST_BODY")?;
    let mut request_id = [0; 16];
    request_id.copy_from_slice(&tx[..16]);
    let frame =
        fixed::encode(&context, 1, request_id, &body, MAX_FRAME).map_err(|_| "REQUEST_FRAME")?;
    let network = fixed::start(key, config)
        .await
        .map_err(|_| "NETWORK_START")?;
    let started = Instant::now();
    let started_ns = monotonic_ns()?;
    let time_namespace_inode = std::os::unix::fs::MetadataExt::ino(
        &fs::metadata("/proc/self/ns/time").map_err(|_| "TIME_NAMESPACE")?,
    );
    let responses = tokio::join!(
        network.handle.request(first, frame.clone()),
        network.handle.request(second, frame)
    );
    let elapsed = started.elapsed().as_nanos();
    let finished_ns = monotonic_ns()?;
    // Always stop the owned network task before inspecting any failed result.
    network.shutdown().await;
    Ok((
        [
            responses.0.map_err(|_| "RESERVE_REQUEST_NOT_COMPLETED")?,
            responses.1.map_err(|_| "RESERVE_REQUEST_NOT_COMPLETED")?,
        ],
        elapsed,
        started_ns,
        finished_ns,
        time_namespace_inode,
    ))
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let Err(code) = run(&args).await {
        eprintln!("{code}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_reject_noncanonical_encodings() {
        assert!(id(&"aa".repeat(32)).is_ok());
        assert!(id(&"AA".repeat(32)).is_err());
        assert!(id(&"aa".repeat(31)).is_err());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn selected_peer_delivery_preserves_exact_payment_and_stops() {
        // This is a real Noise/Yamux transport regression with test-only vote
        // bodies. It makes no monetary/proof or cryptographic-vote claim.
        let keys = [
            identity::Keypair::generate_ed25519(),
            identity::Keypair::generate_ed25519(),
            identity::Keypair::generate_ed25519(),
        ];
        let peers = keys
            .iter()
            .map(|k| k.public().to_peer_id())
            .collect::<Vec<_>>();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let routes = peers
            .iter()
            .map(|p| (*p, "/ip4/127.0.0.1/tcp/0".parse().unwrap()))
            .collect();
        let config = NetworkConfig {
            context,
            peers: routes,
            max_frame: MAX_FRAME,
            max_inflight: 4,
            max_per_peer: 4,
            request_timeout: Duration::from_secs(2),
        };
        let mut a = fixed::start(keys[0].clone(), config.clone()).await.unwrap();
        let mut b = fixed::start(keys[1].clone(), config.clone()).await.unwrap();
        let mut client = config;
        client.peers.insert(peers[0], a.listen_address.clone());
        client.peers.insert(peers[1], b.listen_address.clone());
        let tx = [4; 32];
        let payment = vec![7; 123];
        let responses = async {
            for (signer, server) in [(0, &mut a), (1, &mut b)] {
                let incoming = server.incoming.recv().await.unwrap();
                let frame = Frame::decode(&incoming.bytes, &context, MAX_FRAME).unwrap();
                assert_eq!(frame.message_type, 1);
                let mut r = cec_core::wire::Reader::new(frame.body, MAX_FRAME).unwrap();
                assert_eq!(r.bytes(MAX_FRAME).unwrap(), payment);
                r.finish().unwrap();
                let vote = Vote {
                    phase: Phase::Reserve,
                    tx,
                    signer,
                    signature: [0; 64],
                };
                incoming.respond_confirmed(2, &vote.encode()).await.unwrap();
            }
        };
        let (delivered, ()) = tokio::join!(
            deliver(keys[2].clone(), client, peers[0], peers[1], &payment, tx),
            responses
        );
        let (rows, _, started, finished, _) = delivered.unwrap();
        assert!(finished >= started);
        for (index, raw) in rows.iter().enumerate() {
            let frame = Frame::decode(raw, &context, MAX_FRAME).unwrap();
            let vote = Vote::decode(frame.body).unwrap();
            assert_eq!(vote.tx, tx);
            assert_eq!(vote.signer, index as u32);
        }
        a.shutdown().await;
        b.shutdown().await;
    }
}
