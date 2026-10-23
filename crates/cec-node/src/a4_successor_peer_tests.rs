//! Real controlled peers exercising production vote parsing and collector phase.
//! Test-only malicious responders hold disposable keys. No CometBFT is started.
use super::*;
use crate::{anchor_sync, engine, health, metrics};
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_core::{cj, wire::Context};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    generate_spending_key,
};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_network::fixed::{NetworkConfig, RunningNetwork};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use futures::FutureExt;
use libp2p::{Multiaddr, identity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, atomic::AtomicBool},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinHandle,
};

type Check<T = ()> = std::result::Result<T, &'static str>;
fn checked<T, E>(value: std::result::Result<T, E>, code: &'static str) -> Check<T> {
    value.map_err(|_| code)
}
fn need(value: bool, code: &'static str) -> Check {
    if value { Ok(()) } else { Err(code) }
}
fn private_dir(path: &Path) -> Check {
    let m = checked(fs::symlink_metadata(path), "DIRECTORY_METADATA")?;
    need(
        path.is_absolute()
            && checked(path.canonicalize(), "DIRECTORY_CANONICAL")? == path
            && m.is_dir()
            && m.mode() & 0o077 == 0
            && m.uid() == checked(fs::metadata("/proc/self"), "OWNER")?.uid(),
        "PRIVATE_DIRECTORY",
    )
}
fn write_new(path: &Path, bytes: &[u8]) -> Check {
    private_dir(path.parent().ok_or("OUTPUT_PARENT")?)?;
    let mut f = checked(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0o400000)
            .open(path),
        "NEW_PRIVATE_OUTPUT",
    )?;
    checked(f.write_all(bytes), "OUTPUT_WRITE")?;
    checked(f.sync_all(), "OUTPUT_SYNC")
}
fn scratch() -> Check<PathBuf> {
    let parent =
        PathBuf::from(std::env::var_os("CEC_A4_PEER_DIRECTORY").ok_or("PEER_DIRECTORY_REQUIRED")?);
    private_dir(&parent)?;
    let local = checked(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local")
            .canonicalize(),
        "LOCAL",
    )?;
    need(
        parent.starts_with(&local) && parent != local,
        "SCRATCH_SCOPE",
    )?;
    let root = parent.join(format!(
        "peer-{}-{}",
        std::process::id(),
        checked(SystemTime::now().duration_since(UNIX_EPOCH), "CLOCK")?.as_nanos()
    ));
    checked(
        fs::DirBuilder::new().mode(0o700).create(&root),
        "FRESH_DIRECTORY",
    )?;
    write_new(&root.join("RUN-SENTINEL.json"),br#"{"schema":"cec-a4-controlled-peer-private-v1","private_runtime":true,"disposable":false}"#)?;
    Ok(root)
}
fn application(root: &Path, ledger: &Ledger, comets: &[Id]) -> Check<ApplicationGenesis> {
    let profile = ProfileArtifacts::embedded();
    let wrapper = EngineAppState {
        network_descriptor: ledger.descriptor().bytes().to_vec(),
        crypto_profile_descriptor: profile.profile.ok_or("PROFILE")?.to_vec(),
        genesis_metadata: ledger.genesis_artifacts().metadata.clone(),
        genesis_bundles: ledger.genesis_artifacts().bundles.clone(),
        config_hash: ledger.context().config,
    };
    let state: Value = checked(
        serde_json::from_slice(&checked(wrapper.encode(), "APP_STATE")?),
        "APP_STATE_JSON",
    )?;
    let validators=comets.iter().enumerate().map(|(i,key)|json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),
        "pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(key)},"power":"1","name":format!("peer-test-{i}")})).collect::<Vec<_>>();
    let value = json!({"genesis_time":"2026-09-30T00:00:00Z","chain_id":ledger.chain_id(),"initial_height":"1","app_hash":"","app_state":state,
        "validators":validators,"consensus_params":{"block":{"max_bytes":"262144","max_gas":"-1"},
        "evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},
        "validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}}});
    let bytes = checked(serde_json::to_vec(&value), "ENGINE_GENESIS")?;
    let file = root.join("engine-genesis.json");
    write_new(&file, &bytes)?;
    checked(
        ApplicationGenesis::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/bin/cec-engine-observer"),
            &file,
            Sha256::digest(&bytes).into(),
            ledger.context().config,
            profile,
        ),
        "NATIVE_GENESIS_CONTRACT",
    )
}
fn signed(key: &identity::Keypair, context: &Context, tx: Id, signer: u32) -> Check<Vote> {
    signed_phase(key, context, tx, signer, Phase::Reserve)
}
fn signed_phase(
    key: &identity::Keypair,
    context: &Context,
    tx: Id,
    signer: u32,
    phase: Phase,
) -> Check<Vote> {
    let signature = checked(key.sign(&context.statement(phase, tx)), "TEST_SIGNATURE")?;
    Ok(Vote {
        phase,
        tx,
        signer,
        signature: signature.try_into().map_err(|_| "SIGNATURE_LENGTH")?,
    })
}
async fn responder(
    mut incoming_requests: mpsc::Receiver<fixed::Incoming>,
    context: Context,
    payment: Arc<Vec<u8>>,
    responses: Vec<Vote>,
) -> Check<mpsc::Receiver<fixed::Incoming>> {
    let result: Check = async {
        for vote in responses {
            let incoming = checked(
                tokio::time::timeout(Duration::from_secs(5), incoming_requests.recv()).await,
                "RESPONDER_DEADLINE",
            )?
            .ok_or("RESPONDER_CLOSED")?;
            let frame = checked(
                Frame::decode(&incoming.bytes, &context, 65536),
                "RESPONDER_FRAME",
            )?;
            need(frame.message_type == 1, "RESERVE_REQUEST_TYPE")?;
            let mut reader = checked(Reader::new(frame.body, 65536), "RESERVE_REQUEST_READER")?;
            need(
                checked(reader.bytes(10000), "RESERVE_REQUEST_PAYMENT")? == payment.as_slice(),
                "EXACT_GENUINE_PAYMENT_REQUEST",
            )?;
            checked(reader.finish(), "RESERVE_REQUEST_TRAILING")?;
            checked(
                incoming.respond_confirmed(2, &vote.encode()).await,
                "RESPONDER_FLUSH",
            )?;
        }
        Ok(())
    }
    .await;
    result?;
    Ok(incoming_requests)
}
fn take_receiver(network: &mut RunningNetwork) -> mpsc::Receiver<fixed::Incoming> {
    let (_, empty) = mpsc::channel(1);
    std::mem::replace(&mut network.incoming, empty)
}
async fn artifact_responder(
    mut incoming_requests: mpsc::Receiver<fixed::Incoming>,
    node: Arc<Node>,
    tx: Id,
    artifact: Arc<Vec<u8>>,
    wait_for_bad_peer1_count: usize,
) -> Check<mpsc::Receiver<fixed::Incoming>> {
    let incoming = checked(
        tokio::time::timeout(Duration::from_secs(5), incoming_requests.recv()).await,
        "ARTIFACT_RESPONDER_DEADLINE",
    )?
    .ok_or("ARTIFACT_RESPONDER_CLOSED")?;
    let frame = checked(
        Frame::decode(&incoming.bytes, &node.context, 65536),
        "ARTIFACT_REQUEST_FRAME",
    )?;
    let mut reader = checked(Reader::new(frame.body, 65536), "ARTIFACT_REQUEST_READER")?;
    need(
        frame.message_type == 6
            && checked(reader.fixed::<32>(), "ARTIFACT_REQUEST_TX")? == tx
            && checked(reader.u8(), "ARTIFACT_REQUEST_KIND")? == 4,
        "EXACT_SAME_TX_RECEIPT_REQUEST",
    )?;
    checked(reader.finish(), "ARTIFACT_REQUEST_TRAILING")?;
    if wait_for_bad_peer1_count > 0 {
        checked(
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let snapshot = node.metrics.snapshot();
                    let events = snapshot["diagnostics"]["events"]
                        .as_array()
                        .ok_or("ARTIFACT_BARRIER_DIAGNOSTICS")?;
                    if events
                        .iter()
                        .filter(|e| {
                            e["stage"] == "RETAINED_RECEIPT"
                                && e["peer_index"] == 1
                                && e["outcome"] == "INVALID_ARTIFACT"
                        })
                        .count()
                        >= wait_for_bad_peer1_count
                    {
                        return Ok::<(), &'static str>(());
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await,
            "ARTIFACT_ORDER_BARRIER_DEADLINE",
        )??;
    }
    let mut body = 1u16.to_le_bytes().to_vec();
    checked(put_bytes(&mut body, &artifact), "ARTIFACT_RESPONSE_BODY")?;
    checked(
        incoming.respond_confirmed(7, &body).await,
        "ARTIFACT_RESPONSE_FLUSH",
    )?;
    Ok(incoming_requests)
}
async fn case(
    networks: &mut Vec<Option<RunningNetwork>>,
    jobs: &mut Vec<JoinHandle<Check<mpsc::Receiver<fixed::Incoming>>>>,
    recover_artifact: bool,
) -> Check {
    let started = Instant::now();
    let root = scratch()?;
    let transport = (0..4)
        .map(|_| identity::Keypair::generate_ed25519())
        .collect::<Vec<_>>();
    let peers = transport
        .iter()
        .map(|k| k.public().to_peer_id())
        .collect::<Vec<_>>();
    let signers = (0..4)
        .map(|_| identity::Keypair::generate_ed25519())
        .collect::<Vec<_>>();
    for (i, key) in transport.iter().enumerate() {
        write_new(
            &root.join(format!("transport-{i}.private")),
            &checked(key.to_protobuf_encoding(), "TRANSPORT_SERIALIZE")?,
        )?;
    }
    for (i, key) in signers.iter().enumerate() {
        write_new(
            &root.join(format!("test-signer-{i}.private")),
            &checked(key.to_protobuf_encoding(), "SIGNER_SERIALIZE")?,
        )?;
    }
    let own_identity = checked(
        ProvisionedIdentity::provision(&root.join("identity")),
        "OWN_SIGNING_IDENTITY",
    )?;
    let comets = (0..4)
        .map(|_| {
            checked(
                identity::Keypair::generate_ed25519()
                    .public()
                    .try_into_ed25519(),
                "COMET_KEY",
            )
            .map(|k| k.to_bytes())
        })
        .collect::<Check<Vec<_>>>()?;
    let members=(0..4).map(|i|Ok(json!({"cec_public_key_hex":hex::encode(if i==0{own_identity.public_key()}else{checked(signers[i].public().try_into_ed25519(),"CEC_KEY")?.to_bytes()}),
        "comet_public_key_hex":hex::encode(comets[i]),"transport_peer_id":peers[i].to_string()}))).collect::<Check<Vec<_>>>()?;
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let raw = checked(
        cj::encode(
            &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
        "max_checkpoint_bytes":65536,"max_checkpoint_transactions":64}}),
        ),
        "DESCRIPTOR_ENCODE",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "DESCRIPTOR")?;
    let crypto = checked(NativeCrypto::checked_new(), "CRYPTO")?;
    let sender = generate_spending_key();
    write_new(&root.join("input-key.private"), sender.to_bytes())?;
    let view = FullViewingKey::from(&sender);
    let destination =
        FullViewingKey::from(&generate_spending_key()).address_at(0u32, Scope::External);
    let artifacts = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                view.address_at(0u32, Scope::External),
                100,
            )],
        ),
        "GENESIS_PROOF",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "GENESIS_VERIFY",
    )?;
    write_new(&root.join("descriptor.json"), &raw)?;
    write_new(&root.join("genesis.json"), &artifacts.metadata)?;
    write_new(&root.join("genesis.bin"), &artifacts.bundles)?;
    let mut notes = ledger.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
    need(notes.len() == 1, "FUNDED_NOTE")?;
    let note = notes.remove(0);
    let payment = Arc::new(checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: sender,
                note: note.note,
                path: checked(ledger.tree().witness(note.action_index as u64), "WITNESS")?,
            }],
            &[PaymentOutput::new(destination, 99)],
            ledger.tree().root(),
        ),
        "PAYMENT_PROOF",
    )?);
    write_new(&root.join("genuine-payment.bin"), &payment)?;
    let verified = checked(
        crypto.verify_payment(&payment, &ledger.payment_context(), ledger.accepted_roots()),
        "PAYMENT_VERIFY",
    )?;
    let tx = *verified.tx_id();
    let context = ledger.context();
    let genesis = Arc::new(application(&root, &ledger, &comets)?);
    let writer = Arc::new(checked(
        DurableWriter::create(
            WriterConfig {
                database: root.join("database"),
                identity: root.join("identity"),
            },
            own_identity,
            ledger.clone(),
            ProfileArtifacts::embedded(),
        ),
        "DURABLE_WRITER",
    )?);
    let empty: Multiaddr = checked("/ip4/127.0.0.1/tcp/0".parse(), "LOOPBACK")?;
    let config = NetworkConfig {
        context,
        peers: peers.iter().map(|p| (*p, empty.clone())).collect(),
        max_frame: 65536,
        max_inflight: 8,
        max_per_peer: 2,
        request_timeout: Duration::from_millis(750),
    };
    for key in &transport {
        networks.push(Some(checked(
            fixed::start(key.clone(), config.clone()).await,
            "CONTROLLED_NETWORK",
        )?));
    }
    for remote in 1..3 {
        let address = networks[remote]
            .as_ref()
            .ok_or("REMOTE_NETWORK")?
            .listen_address
            .clone();
        checked(
            networks[0]
                .as_ref()
                .ok_or("OWN_NETWORK")?
                .handle
                .set_route(peers[remote], address),
            "OWN_ROUTE",
        )?;
        let own_address = networks[0]
            .as_ref()
            .ok_or("OWN_NETWORK")?
            .listen_address
            .clone();
        checked(
            networks[remote]
                .as_ref()
                .ok_or("REMOTE_NETWORK")?
                .handle
                .set_route(peers[0], own_address),
            "REMOTE_ROUTE",
        )?;
    }
    let (queue, _submitted) = mpsc::channel(2);
    let node = Arc::new(Node {
        writer: writer.clone(),
        genesis,
        descriptor: descriptor.clone(),
        context,
        own_peer: peers[0],
        network: networks[0].as_ref().ok_or("OWN_NETWORK")?.handle.clone(),
        engine: engine::Engine {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_response: 1024 * 1024,
            expected_chain_id: ledger.chain_id(),
            expected_node_id: String::new(),
        },
        ready: AtomicBool::new(true),
        workers: Arc::new(Semaphore::new(1)),
        recovery_collectors: Arc::new(Semaphore::new(1)),
        readers: Arc::new(Semaphore::new(1)),
        queue,
        collecting: Mutex::new(BTreeSet::new()),
        failures: Mutex::new(BTreeMap::new()),
        metrics: metrics::Metrics::default(),
        metrics_authorization: "Bearer test-only".into(),
        run_id: hex::encode(&nonce[..16]),
        provenance: checked(health::provenance(), "PROVENANCE")?,
        database: root.join("database"),
        minimum_free_disk_bytes: 1,
        anchor_sync: checked(anchor_sync::Shared::new(), "ANCHOR_SYNC")?,
    });
    let v1 = signed(&signers[1], &context, tx, 1)?;
    let v2 = signed(&signers[2], &context, tx, 2)?;
    // Peer1 returns a valid signer2 record. Signature verification alone would
    // accept it; the actual parser must enforce the peer's expected index.
    jobs.push(tokio::spawn(responder(
        take_receiver(networks[1].as_mut().ok_or("PEER1_NETWORK")?),
        context,
        payment.clone(),
        vec![v2.clone()],
    )));
    let mut body = Vec::new();
    checked(put_bytes(&mut body, &payment), "REQUEST_BODY")?;
    let raw = checked(request(&node, peers[1], 1, &body).await, "SPOOFED_EXCHANGE")?;
    let decoded = checked(
        Frame::decode(&raw, &context, 65536),
        "SPOOFED_RESPONSE_FRAME",
    )?;
    let wrong = checked(Vote::decode(decoded.body), "SPOOFED_RESPONSE_VOTE")?;
    checked(
        descriptor.roster().verify_vote(&context, &wrong),
        "OTHERWISE_VALID_SPOOFED_SIGNATURE",
    )?;
    need(
        peer::parse_vote(&node, &raw, 1, Phase::Reserve, tx) == Err(Code::InvalidCertificate),
        "EXPECTED_PEER_SIGNER_REJECTED",
    )?;
    networks[1].as_mut().ok_or("PEER1_NETWORK")?.incoming = checked(
        checked(jobs.pop().ok_or("SPOOFED_TASK")?.await, "SPOOFED_TASK_JOIN")?,
        "SPOOFED_RESPONDER",
    )?;
    // Each round delivers the exact same signer1 bytes over real transport.
    // Peer2's duplicate is valid crypto, but is not the expected signer2 vote.
    for (round, second) in [(0, v1.clone()), (1, v2.clone())] {
        for (remote, response) in [(1, v1.clone()), (2, second)] {
            jobs.push(tokio::spawn(responder(
                take_receiver(networks[remote].as_mut().ok_or("PHASE_REMOTE_NETWORK")?),
                context,
                payment.clone(),
                vec![response],
            )));
        }
        let outcome = phase(
            node.clone(),
            payment.clone(),
            None,
            Phase::Reserve,
            round,
            Arc::new(publish_reference::Preferences::default()),
        )
        .await;
        for remote in (1..3).rev() {
            networks[remote]
                .as_mut()
                .ok_or("PHASE_REMOTE_NETWORK")?
                .incoming = checked(
                checked(
                    jobs.pop().ok_or("PHASE_RESPONDER_TASK")?.await,
                    "PHASE_RESPONDER_JOIN",
                )?,
                "PHASE_RESPONDER",
            )?;
        }
        if round == 0 {
            need(
                matches!(outcome, Err(Code::Unavailable)),
                "DUPLICATE_CANNOT_CREATE_QUORUM",
            )?;
            let diagnostics = node.metrics.snapshot();
            let events = diagnostics["diagnostics"]["events"]
                .as_array()
                .ok_or("DIAGNOSTIC_EVENTS")?;
            need(
                events.iter().any(|e| {
                    e["attempt"] == 0 && e["peer_index"] == 2 && e["code"] == "INVALID_CERTIFICATE"
                }),
                "ACTUAL_COLLECTOR_EXPECTED_SIGNER_REJECTION",
            )?;
            need(
                [0, 1].iter().all(|index| {
                    events.iter().any(|e| {
                        e["attempt"] == 0 && e["peer_index"] == *index && e["outcome"] == "SUCCESS"
                    })
                }) && events.iter().any(|e| {
                    e["attempt"] == 0 && e["peer_index"] == 3 && e["code"] == "UNAVAILABLE"
                }) && events
                    .iter()
                    .any(|e| e["attempt"] == 0 && e["verified_votes"] == 2),
                "ROUND0_LOCAL_REMOTE_VOTES_AND_UNAVAILABLE_PEER_OBSERVED",
            )?;
            need(
                events
                    .iter()
                    .filter(|e| e["attempt"] == 0)
                    .all(|e| e["verified_votes"].as_u64().is_none_or(|n| n <= 2)),
                "ACTUAL_COLLECTOR_UNIQUE_VOTE_BOUND",
            )?;
            write_new(
                &root.join("round-0-diagnostics.json"),
                &checked(serde_json::to_vec(&diagnostics), "DIAGNOSTICS_JSON")?,
            )?;
        } else {
            let certificate = checked(outcome, "VALID_FRESH_EXCHANGE_QUORUM")?;
            checked(
                certificate.verify(&context, descriptor.roster()),
                "FULL_CERTIFICATE_VERIFY",
            )?;
            let encoded = checked(certificate.encode(), "CERTIFICATE_ENCODE")?;
            let mut reader = checked(Reader::new(&encoded, 4096), "CERTIFICATE_READER")?;
            need(
                checked(reader.u8(), "CERT_PHASE")? == Phase::Reserve as u8
                    && checked(reader.fixed::<32>(), "CERT_TX")? == tx
                    && checked(reader.bytes(1), "CERT_BITMAP")? == [0b00000111]
                    && checked(reader.u32(), "CERT_SIGNATURE_COUNT")? == 3,
                "EXACT_UNIQUE_SIGNERS_012",
            )?;
            write_new(&root.join("round-1-certificate.bin"), &encoded)?;
        }
        need(
            checked(writer.status(), "WRITER_STATUS")?.reserve_count == 1,
            "LOCAL_RETRY_RESERVATION_COUNT",
        )?;
        for nf in verified.nullifiers() {
            need(
                checked(writer.artifact("reserve_history", nf), "RESERVE_HISTORY")?
                    == Some(tx.to_vec()),
                "LOCAL_HISTORY_RETAINED",
            )?;
        }
    }
    let final_diagnostics = node.metrics.snapshot();
    let events = final_diagnostics["diagnostics"]["events"]
        .as_array()
        .ok_or("FINAL_DIAGNOSTICS")?;
    let accepted = events
        .iter()
        .filter(|e| e["origin"] == "REMOTE" && e["outcome"] == "SUCCESS")
        .count();
    let rejected = events
        .iter()
        .filter(|e| e["origin"] == "REMOTE" && e["code"] == "INVALID_CERTIFICATE")
        .count();
    let unavailable = events
        .iter()
        .filter(|e| e["peer_index"] == 3 && e["outcome"] == "ERROR")
        .count();
    need(
        accepted == 3 && rejected == 1 && (1..=2).contains(&unavailable),
        "OBSERVED_REMOTE_RESULT_COUNTS",
    )?;
    write_new(
        &root.join("final-diagnostics.json"),
        &checked(
            serde_json::to_vec(&final_diagnostics),
            "FINAL_DIAGNOSTICS_JSON",
        )?,
    )?;
    let mut result = json!({"schema":"cec-a4-real-peer-signer-duplicate-v1","outcome":"PASS","native_engine":"NOT_RUN",
        "genuine_local_reservation":true,"remote_targets_scheduled":7,"remote_vote_responses_confirmed":5,"accepted_remote_expected_signer_votes":accepted,
        "rejected_remote_wrong_signer_votes":rejected+1,"observed_unavailable_remote_results":unavailable,
        "unobserved_remote_outcomes":2-unavailable,"unobserved_class":"not credited; successful quorum may cancel remaining request",
        "round0_unique_votes":2,"round0_quorum":false,"round1_certificate_signers":[0,1,2],"local_reservation_count":1,
        "actual_production_parse_vote":true,"actual_production_collector_phase":true,"elapsed_ms":started.elapsed().as_millis()});
    if recover_artifact {
        let rc_raw = checked(
            fs::read(root.join("round-1-certificate.bin")),
            "RECOVERY_RC_READ",
        )?;
        let rc = checked(
            Certificate::decode(&rc_raw, descriptor.roster()),
            "RECOVERY_RC_DECODE",
        )?;
        let local = checked(writer.publish(&payment, &rc_raw), "DURABLE_LOCAL_PUBLISH")?;
        let cec_store::VoteOutcome::Vote(local) = local else {
            return Err("LOCAL_PUBLISH_VOTE_REQUIRED");
        };
        let pc = checked(
            Certificate::collect(
                &context,
                descriptor.roster(),
                Phase::Publish,
                tx,
                &[
                    local.vote,
                    signed_phase(&signers[1], &context, tx, 1, Phase::Publish)?,
                    signed_phase(&signers[2], &context, tx, 2, Phase::Publish)?,
                ],
            ),
            "GENUINE_PUBLISH_CERTIFICATE",
        )?;
        let receipt = Arc::new(checked(
            Receipt::encode(&payment, &rc, &pc),
            "FULL_RECEIPT_ENCODE",
        )?);
        checked(
            Receipt::decode(&receipt, &context, descriptor.roster(), 10000),
            "FULL_RECEIPT_VERIFY",
        )?;
        let mut invalid = receipt.as_ref().clone();
        *invalid.last_mut().ok_or("RECEIPT_SIGNATURE_BYTE")? ^= 1;
        need(
            Receipt::decode(&invalid, &context, descriptor.roster(), 10000).is_err(),
            "BAD_CANDIDATE_SIGNATURE_REQUIRED",
        )?;
        let invalid = Arc::new(invalid);
        write_new(&root.join("full-valid-receipt.bin"), &receipt)?;
        write_new(&root.join("same-tx-invalid-receipt.bin"), &invalid)?;
        for lookup in 0..2 {
            // Peers1/2 have routes; peer3 is deliberately unreachable. Its
            // unscheduled responder would block and corrupt the join census.
            for (remote, network) in networks.iter_mut().enumerate().skip(1).take(2) {
                let valid = lookup == 1 && remote == 2;
                jobs.push(tokio::spawn(artifact_responder(
                    take_receiver(network.as_mut().ok_or("ARTIFACT_REMOTE")?),
                    node.clone(),
                    tx,
                    if valid {
                        receipt.clone()
                    } else {
                        invalid.clone()
                    },
                    if valid { 2 } else { 0 },
                )));
            }
            let found = retained(node.clone(), tx, 4).await;
            for remote in (1..3).rev() {
                // The responder already returns only fixed secret-safe stages.
                networks[remote].as_mut().ok_or("ARTIFACT_REMOTE")?.incoming = checked(
                    jobs.pop().ok_or("ARTIFACT_TASK")?.await,
                    "ARTIFACT_TASK_JOIN",
                )??;
            }
            if lookup == 0 {
                need(found.is_none(), "ALL_INVALID_LOOKUP_MUST_EXHAUST")?;
            } else {
                need(
                    found.as_deref() == Some(receipt.as_slice()),
                    "EXACT_VALID_ARTIFACT_AFTER_BAD",
                )?;
            }
        }
        let decoded = checked(
            Receipt::decode(&receipt, &context, descriptor.roster(), 10000),
            "RECOVERED_RECEIPT_STRICT_VERIFY",
        )?;
        let monetary = checked(
            crypto.verify_payment(
                decoded.payment,
                &ledger.payment_context(),
                ledger.accepted_roots(),
            ),
            "RECOVERED_RECEIPT_MONETARY_VERIFY",
        )?;
        need(
            *monetary.tx_id() == tx
                && decoded.reserve.tx_id() == tx
                && decoded.publish.tx_id() == tx
                && decoded.reserve.phase() == Phase::Reserve
                && decoded.publish.phase() == Phase::Publish,
            "RECOVERED_RECEIPT_FULL_CONTEXT",
        )?;
        checked(
            writer.learn_receipt(&receipt),
            "PRODUCTION_RECEIPT_COMPLETION",
        )?;
        need(
            retained(node.clone(), tx, 4).await.as_deref() == Some(receipt.as_slice()),
            "EXACT_LOOKUP_AFTER_COMPLETION",
        )?;
        need(
            checked(writer.status(), "RECOVERY_LOCAL_STATUS")?.reserve_count == 1,
            "RECOVERY_ORIGINAL_RESERVATION_COUNT",
        )?;
        for nf in verified.nullifiers() {
            need(
                checked(
                    writer.artifact("reserve_history", nf),
                    "RECOVERY_ORIGINAL_HISTORY",
                )? == Some(tx.to_vec()),
                "RECOVERY_HISTORY_UNCHANGED",
            )?;
        }
        let diagnostics = node.metrics.snapshot();
        let events = diagnostics["diagnostics"]["events"]
            .as_array()
            .ok_or("RECOVERY_DIAGNOSTICS")?;
        let bad = events
            .iter()
            .filter(|e| e["stage"] == "RETAINED_RECEIPT" && e["outcome"] == "INVALID_ARTIFACT")
            .count();
        let accepted = events
            .iter()
            .filter(|e| {
                e["stage"] == "RETAINED_RECEIPT"
                    && e["origin"] == "REMOTE"
                    && e["outcome"] == "SUCCESS"
            })
            .count();
        need(
            bad == 3
                && accepted == 1
                && events
                    .iter()
                    .any(|e| e["stage"] == "RETAINED_RECEIPT" && e["outcome"] == "EXHAUSTED"),
            "OBSERVED_INVALID_THEN_VALID_ARTIFACT_COUNTS",
        )?;
        write_new(
            &root.join("artifact-recovery-diagnostics.json"),
            &checked(
                serde_json::to_vec(&diagnostics),
                "ARTIFACT_DIAGNOSTICS_JSON",
            )?,
        )?;
        result["artifact_recovery"] = json!({"same_logical_tx":true,"bad_candidates_observed":bad,"valid_remote_receipts_observed":accepted,
            "first_all_invalid_lookup_exhausted":true,"bad_then_valid_barrier_observed":true,"exact_valid_receipt_accepted":true,
            "strict_rc_pc_and_native_monetary_validation":true,"production_learn_receipt_completed":true,"repeat_local_lookup_exact":true,
            "immutable_reserve_history_preserved":true,"native_engine":"NOT_RUN"});
        result["elapsed_ms"] = json!(started.elapsed().as_millis());
    }
    write_new(
        &root.join("sanitized-result.json"),
        &checked(serde_json::to_vec(&result), "RESULT_JSON")?,
    )?;
    println!("{result}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit bounded genuine proof and controlled peer test; no native engine campaign"]
async fn real_peers_reject_spoof_and_duplicate_before_valid_quorum() {
    run_case(false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit bounded genuine proof and controlled artifact recovery; no native engine"]
async fn real_peers_recover_exact_receipt_after_invalid_candidates() {
    run_case(true).await;
}
async fn run_case(recover_artifact: bool) {
    let mut networks = Vec::new();
    let mut jobs = Vec::new();
    let outcome = std::panic::AssertUnwindSafe(case(&mut networks, &mut jobs, recover_artifact))
        .catch_unwind()
        .await;
    for job in jobs {
        job.abort();
        let _ = job.await;
    }
    for network in networks.into_iter().flatten() {
        network.shutdown().await;
    }
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(code)) => panic!("{code}"),
        Err(error) => std::panic::resume_unwind(error),
    }
}
