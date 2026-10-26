//! Genuine proof/authorization at a never-committed detached-tree root.
//!
//! Two explicitly ignored component cases, one per production mode. The parent
//! payment is never submitted, certified, prepared or committed. Only a detached
//! CommitmentTree receives its verified commitments. The child has an honest
//! native proof and all native authorizations for that detached root.
//!
//! A test-local singleton root list establishes crypto validity only. Neither
//! Ledger nor Node receives that list or the resulting VerifiedPayment. The real
//! API must reject the exact child bytes while retaining the permitted bounded
//! advisory sync hint. No native engine or coordinator is started; one temporary
//! loopback transport is shut down before handler calls. No live HTTP, native
//! sync termination, or signed-checkpoint finality is claimed here.
use super::*;
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_core::cj;
use cec_crypto::{
    CryptoError, FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    VerifiedPayment, generate_spending_key,
};
use cec_ledger::{Ledger, generate_genesis};
use cec_network::fixed;
use cec_store::{
    CheckpointRecord, CommittedHead, PendingVote, ProvisionedIdentity, WriterConfig, WriterStatus,
};
use libp2p::{Multiaddr, identity, multiaddr::Protocol};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

type Check<T = ()> = std::result::Result<T, &'static str>;
const NO_FOLLOW: i32 = 0o400000;
const NONBLOCK: i32 = 0o4000;

fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Check<T> {
    result.map_err(|_| code)
}

fn need(ok: bool, code: &'static str) -> Check {
    if ok { Ok(()) } else { Err(code) }
}

fn private_directory(path: &Path) -> Check {
    let meta = checked(fs::symlink_metadata(path), "PRIVATE_DIRECTORY_METADATA")?;
    need(
        path.is_absolute()
            && checked(path.canonicalize(), "PRIVATE_DIRECTORY_CANONICAL")? == path
            && meta.is_dir()
            && meta.mode() & 0o077 == 0
            && meta.uid() == checked(fs::metadata("/proc/self"), "OWNER_UID")?.uid(),
        "PRIVATE_DIRECTORY_REQUIRED",
    )
}

fn fixture_paths(mode: Mode) -> Check<(PathBuf, PathBuf)> {
    // Explicit operator-created disposable parent; no default real-run access.
    let parent = PathBuf::from(
        std::env::var_os("CEC_NEVER_COMMITTED_ROOT_DIRECTORY")
            .ok_or("FIXTURE_DIRECTORY_REQUIRED")?,
    );
    let workspace = checked(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize(),
        "WORKSPACE",
    )?;
    let local = checked(workspace.join(".local").canonicalize(), "LOCAL_DIRECTORY")?;
    need(
        parent.as_os_str().len() <= 4096 && parent.starts_with(&local) && parent != local,
        "FIXTURE_SCOPE",
    )?;
    private_directory(&parent)?;
    let observer = PathBuf::from(
        std::env::var_os("CEC_NEVER_COMMITTED_ROOT_OBSERVER").ok_or("OBSERVER_REQUIRED")?,
    );
    let meta = checked(fs::symlink_metadata(&observer), "OBSERVER_METADATA")?;
    need(
        observer.is_absolute()
            && observer.as_os_str().len() <= 4096
            && checked(observer.canonicalize(), "OBSERVER_CANONICAL")? == observer
            && meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o077 == 0
            && meta.mode() & 0o100 != 0
            && meta.uid() == checked(fs::metadata("/proc/self"), "OWNER_UID")?.uid(),
        "PRIVATE_OBSERVER",
    )?;
    // ApplicationGenesis::load additionally checks the compiled native helper
    // SHA and exact native genesis contract; this path cannot select a verifier.
    let root = parent.join(if mode == Mode::Cec {
        "cec"
    } else {
        "bft-control"
    });
    checked(
        fs::DirBuilder::new().mode(0o700).create(&root),
        "FRESH_CASE_DIRECTORY",
    )?;
    private_directory(&root)?;
    Ok((root, observer))
}

fn write_new(path: &Path, bytes: &[u8]) -> Check {
    need(bytes.len() <= 1024 * 1024, "FIXTURE_OUTPUT_BOUND")?;
    private_directory(path.parent().ok_or("OUTPUT_PARENT")?)?;
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(NO_FOLLOW | NONBLOCK)
            .open(path),
        "NEW_PRIVATE_OUTPUT",
    )?;
    checked(file.write_all(bytes), "OUTPUT_WRITE")?;
    checked(file.sync_all(), "OUTPUT_SYNC")?;
    checked(
        File::open(path.parent().ok_or("OUTPUT_PARENT")?).and_then(|p| p.sync_all()),
        "PARENT_SYNC",
    )
}

fn continuity(path: &Path) -> Check<Id> {
    let before = checked(fs::symlink_metadata(path), "CONTINUITY_METADATA")?;
    need(
        checked(path.canonicalize(), "CONTINUITY_CANONICAL")? == path
            && before.is_file()
            && before.nlink() == 1
            && before.mode() & 0o077 == 0
            && before.uid() == checked(fs::metadata("/proc/self"), "OWNER_UID")?.uid()
            && before.len() <= 16 * 1024 * 1024,
        "PRIVATE_CONTINUITY_BOUND",
    )?;
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(NO_FOLLOW | NONBLOCK)
            .open(path),
        "CONTINUITY_OPEN",
    )?;
    let opened = checked(file.metadata(), "CONTINUITY_OPEN_METADATA")?;
    need(
        (before.dev(), before.ino(), before.len()) == (opened.dev(), opened.ino(), opened.len()),
        "CONTINUITY_CHANGED",
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut total = 0_u64;
    loop {
        let count = checked(file.read(&mut buffer), "CONTINUITY_READ")?;
        if count == 0 {
            break;
        }
        total = total.checked_add(count as u64).ok_or("CONTINUITY_BOUND")?;
        need(total <= before.len(), "CONTINUITY_BOUND")?;
        hash.update(&buffer[..count]);
    }
    let after = checked(file.metadata(), "CONTINUITY_AFTER")?;
    need(
        total == before.len()
            && (
                opened.len(),
                opened.mtime(),
                opened.mtime_nsec(),
                opened.ctime(),
                opened.ctime_nsec(),
            ) == (
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "CONTINUITY_CHANGED",
    )?;
    Ok(hash.finalize().into())
}

fn application(
    root: &Path,
    observer: &Path,
    ledger: &Ledger,
    comet: Id,
) -> Check<ApplicationGenesis> {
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
        "APP_STATE",
    )?;
    let value = json!({"genesis_time":"2026-09-17T00:00:00Z","chain_id":ledger.chain_id(),"initial_height":"1","app_hash":"","app_state":state,
        "validators":[{"address":hex::encode_upper(&Sha256::digest(comet)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&comet)},"power":"1","name":"component"}],
        "consensus_params":{"block":{"max_bytes":"262144","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}}});
    let bytes = checked(serde_json::to_vec(&value), "ENGINE_GENESIS")?;
    let path = root.join("engine-genesis.json");
    write_new(&path, &bytes)?;
    checked(
        ApplicationGenesis::load(
            observer,
            &path,
            Sha256::digest(&bytes).into(),
            ledger.context().config,
            profile,
        ),
        "NATIVE_GENESIS_CONTRACT",
    )
}

#[derive(PartialEq, Eq)]
struct DurableView {
    head: CommittedHead,
    status: WriterStatus,
    roots: Vec<Id>,
    outbox: Vec<PendingVote>,
    artifacts: Vec<Vec<Vec<u8>>>,
    histories: Vec<Option<Vec<u8>>>,
    checkpoint: Option<CheckpointRecord>,
    continuity: Id,
}

fn durable_view(
    writer: &DurableWriter,
    root: &Path,
    payments: [&VerifiedPayment; 2],
) -> Check<DurableView> {
    let mut artifacts = Vec::new();
    let mut histories = Vec::new();
    for payment in payments {
        for kind in [
            ArtifactKind::Payment,
            ArtifactKind::ReserveVote,
            ArtifactKind::ReservationCertificate,
            ArtifactKind::PublishVote,
            ArtifactKind::Receipt,
        ] {
            artifacts.push(checked(
                writer.artifacts(kind, *payment.tx_id(), 2),
                "ARTIFACT_READ",
            )?);
        }
        histories.push(checked(
            writer.artifact("checkpoint_tx", payment.tx_id()),
            "CHECKPOINT_TX_READ",
        )?);
        for nf in payment.nullifiers() {
            for family in ["reserve_history", "checkpoint_spends"] {
                histories.push(checked(writer.artifact(family, nf), "HISTORY_READ")?);
            }
        }
    }
    Ok(DurableView {
        head: checked(writer.committed_head(), "HEAD_READ")?,
        status: checked(writer.status(), "STATUS_READ")?,
        roots: checked(writer.accepted_roots(), "ROOTS_READ")?,
        outbox: checked(writer.pending_votes(), "OUTBOX_READ")?,
        artifacts,
        histories,
        checkpoint: checked(writer.checkpoint_record(1), "CHECKPOINT_READ")?,
        continuity: continuity(&root.join("identity/cec-continuity.bin"))?,
    })
}

async fn call(node: &Arc<Node>, request: Request) -> Check<Response> {
    checked(
        tokio::time::timeout(Duration::from_secs(15), node.clone().api(request, None))
            .await
            .map(crate::assert_json_response),
        "HANDLER_DEADLINE",
    )
}

async fn run_case(mode: Mode) -> Check {
    let (root, observer) = fixture_paths(mode)?;
    let crypto = checked(NativeCrypto::checked_new(), "FIXED_CRYPTO_PROFILE")?;
    let identity = checked(
        ProvisionedIdentity::provision(&root.join("identity")),
        "FRESH_SIGNER",
    )?;
    let transport = identity::Keypair::generate_ed25519();
    let own_peer = transport.public().to_peer_id();
    let comet = checked(
        identity::Keypair::generate_ed25519()
            .public()
            .try_into_ed25519(),
        "COMET_KEY",
    )?
    .to_bytes();
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let raw = checked(
        cj::encode(
            &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":if mode==Mode::Cec {"cec"}else{"bft-control"},
        "profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":[{"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":hex::encode(comet),"transport_peer_id":own_peer.to_string()}],"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":65536,"max_checkpoint_transactions":16}}),
        ),
        "DESCRIPTOR",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "DESCRIPTOR")?;
    let sender = generate_spending_key();
    let branch_owner = generate_spending_key();
    let recipient = generate_spending_key();
    let sf = FullViewingKey::from(&sender);
    let bf = FullViewingKey::from(&branch_owner);
    let rf = FullViewingKey::from(&recipient);
    let genesis = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                sf.address_at(0_u32, Scope::External),
                100,
            )],
        ),
        "GENESIS_PROOF",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &genesis.metadata, &genesis.bundles),
        "GENESIS_VERIFY",
    )?;
    // Genesis already commits each native bundle's dummy nullifiers to its
    // verified entry ID. Genesis-only history is this exact map, not emptiness.
    let expected_genesis_spends: BTreeMap<Id, Id> = ledger
        .genesis_entries()
        .iter()
        .flat_map(|entry| {
            entry
                .nullifiers()
                .iter()
                .map(move |nullifier| (*nullifier, *entry.entry_id()))
        })
        .collect();
    need(
        ledger.height() == 0
            && ledger.accepted_roots().iter().eq([ledger.root()].iter())
            && ledger.genesis_entries().len() == 1
            && expected_genesis_spends.len() == 2
            && ledger.spends().iter().eq(expected_genesis_spends.iter())
            && ledger.committed_payments().is_empty(),
        "GENESIS_ONLY_HISTORY",
    )?;
    let application = Arc::new(application(&root, &observer, &ledger, comet)?);
    need(
        application.ledger().state_hash() == ledger.state_hash(),
        "APPLICATION_GENESIS_IDENTITY",
    )?;
    let mut notes = ledger.genesis_entries()[0].trial_decrypt(&sf.to_ivk(Scope::External));
    need(notes.len() == 1, "GENESIS_NOTE_COUNT")?;
    let input = notes.pop().ok_or("GENESIS_NOTE")?;
    let parent_bytes = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: sender,
                note: input.note,
                path: checked(
                    ledger.tree().witness(input.action_index as u64),
                    "GENESIS_WITNESS",
                )?,
            }],
            &[PaymentOutput::new(
                bf.address_at(0_u32, Scope::External),
                99,
            )],
            ledger.tree().root(),
        ),
        "PARENT_PROOF_AUTHORIZATION",
    )?;
    let parent = checked(
        crypto.verify_payment(
            &parent_bytes,
            &ledger.payment_context(),
            ledger.accepted_roots(),
        ),
        "PARENT_COMPLETE_CRYPTO_VERIFY",
    )?;

    // The only extended state is a detached native tree. No ledger checkpoint
    // prepare/activate, writer event, validator vote or receipt exists for it.
    let mut detached = ledger.tree().clone();
    let first_position = detached.len();
    checked(detached.append(parent.commitments()), "DETACHED_APPEND")?;
    let uncommitted = detached.root();
    need(
        !ledger.accepted_roots().contains(&uncommitted.to_bytes()),
        "ROOT_MUST_NEVER_BE_COMMITTED",
    )?;
    let mut parent_notes = parent.trial_decrypt(&bf.to_ivk(Scope::External));
    need(parent_notes.len() == 1, "PARENT_NOTE_COUNT")?;
    let input = parent_notes.pop().ok_or("PARENT_NOTE")?;
    let position = first_position
        .checked_add(input.action_index as u64)
        .ok_or("NOTE_POSITION")?;
    let witness = checked(detached.witness(position), "DETACHED_WITNESS")?;
    need(
        witness.root(input.note.commitment().into()) == uncommitted,
        "GENUINE_MEMBERSHIP_WITNESS",
    )?;
    let child_bytes = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: branch_owner,
                note: input.note,
                path: witness,
            }],
            &[PaymentOutput::new(
                rf.address_at(0_u32, Scope::External),
                98,
            )],
            uncommitted,
        ),
        "CHILD_PROOF_AUTHORIZATION",
    )?;
    // This local oracle checks canonical bytes, fixed circuit proof, spend and
    // binding signatures, context, fee and nullifier uniqueness. It does not
    // assert network membership and never changes actual accepted roots.
    let child = checked(
        crypto.verify_payment(
            &child_bytes,
            &ledger.payment_context(),
            &[uncommitted.to_bytes()],
        ),
        "CHILD_COMPLETE_CRYPTO_VERIFY",
    )?;
    need(
        child.bytes() == child_bytes && child.anchor() == &uncommitted.to_bytes(),
        "EXACT_CHILD_BYTES",
    )?;
    need(
        child
            .nullifiers()
            .iter()
            .all(|nf| !ledger.spends().contains_key(nf)),
        "CHILD_NOT_ALREADY_SPENT",
    )?;
    need(
        matches!(
            crypto.verify_payment(
                &child_bytes,
                &ledger.payment_context(),
                ledger.accepted_roots()
            ),
            Err(CryptoError::UnknownAnchor)
        ),
        "ACTUAL_ROOT_MEMBERSHIP_REJECTION",
    )?;
    write_new(&root.join("parent-payment.bin"), &parent_bytes)?;
    write_new(&root.join("child-payment.bin"), &child_bytes)?;

    let writer = Arc::new(checked(
        DurableWriter::create(
            WriterConfig {
                database: root.join("database"),
                identity: root.join("identity"),
            },
            identity,
            ledger.clone(),
            ProfileArtifacts::embedded(),
        ),
        "DURABLE_WRITER",
    )?);
    let loopback: Multiaddr = checked("/ip4/127.0.0.1/tcp/0".parse(), "LOOPBACK")?;
    let network = checked(
        fixed::start(
            transport,
            fixed::NetworkConfig {
                context: ledger.context(),
                peers: BTreeMap::from([(own_peer, loopback)]),
                max_frame: 65536,
                max_inflight: 2,
                max_per_peer: 1,
                request_timeout: Duration::from_secs(1),
            },
        )
        .await,
        "TRANSIENT_TRANSPORT",
    )?;
    let listen = network.listen_address.clone();
    let handle = network.handle.clone();
    network.shutdown().await;
    let address = match listen.iter().collect::<Vec<_>>().as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if ip.is_loopback() && *port != 0 => {
            SocketAddr::from((*ip, *port))
        }
        _ => return Err("LOOPBACK_LISTENER"),
    };
    drop(checked(
        TcpListener::bind(address),
        "TRANSPORT_ALREADY_STOPPED",
    )?);
    let (queue, mut submitted) = mpsc::channel(2);
    let node = Arc::new(Node {
        writer: writer.clone(),
        genesis: application,
        descriptor: descriptor.clone(),
        context: ledger.context(),
        own_peer,
        network: handle,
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
        metrics_authorization: "unused-component-only".to_owned(),
        run_id: hex::encode(&nonce[..16]),
        provenance: checked(health::provenance(), "PROVENANCE")?,
        database: root.join("database"),
        minimum_free_disk_bytes: 0,
        anchor_sync: checked(anchor_sync::Shared::new(), "ANCHOR_SYNC_STATE")?,
    });
    let before = durable_view(&writer, &root, [&parent, &child])?;
    need(
        before.head.height == 0
            && before.roots == [ledger.root()]
            && before.outbox.is_empty()
            && before.artifacts.iter().all(Vec::is_empty)
            && before.histories.iter().all(Option::is_none)
            && before.checkpoint.is_none()
            && before.status.reserve_count == 0
            && !before.status.signing_halted,
        "PRISTINE_MONETARY_STATE",
    )?;
    let valid_parent = call(
        &node,
        Request::DryRun {
            payment_b64: cec_api::encode(&parent_bytes),
        },
    )
    .await?;
    need(
        valid_parent.ok
            && valid_parent.code.is_none()
            && valid_parent.data.as_ref().is_some_and(|v| {
                v["status"] == "VALID_NOT_RESERVED" && v["tx_id_hex"] == hex::encode(parent.tx_id())
            }),
        "POSITIVE_PARENT_DRY_RUN",
    )?;
    need(
        node.anchor_sync.queued_roots().is_empty(),
        "NO_POSITIVE_ROOT_HINT",
    )?;
    for request in [
        Request::DryRun {
            payment_b64: cec_api::encode(&child_bytes),
        },
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&child_bytes),
        },
    ] {
        let response = call(&node, request).await?;
        need(
            !response.ok && response.code == Some(Code::UnknownAnchor) && response.data.is_none(),
            "UNKNOWN_ANCHOR_API_REJECTION",
        )?;
        need(
            node.anchor_sync.queued_roots() == [uncommitted.to_bytes()],
            "BOUNDED_COALESCED_SYNC_HINT",
        )?;
        need(
            matches!(submitted.try_recv(), Err(mpsc::error::TryRecvError::Empty))
                && checked(node.collecting.lock(), "COLLECTOR_LOCK")?.is_empty(),
            "NO_MONETARY_COLLECTOR_ADMISSION",
        )?;
        need(
            durable_view(&writer, &root, [&parent, &child])? == before,
            "NO_DURABLE_MONETARY_CHANGE",
        )?;
    }
    let status = call(
        &node,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(child.tx_id()),
        },
    )
    .await?;
    let data = status.data.ok_or("STATUS_DATA")?;
    need(
        status.ok
            && status.code.is_none()
            && data["status"] == "UNKNOWN"
            && data["receipt_b64"].is_null()
            && data["checkpoint_height"].is_null()
            && data["last_error"].is_null(),
        "NO_ACCEPTED_CHILD_STATUS",
    )?;
    let current = checked(writer.snapshot(), "FINAL_LEDGER")?;
    need(
        current.height() == 0
            && current.state_hash() == ledger.state_hash()
            && current.commitments() == ledger.commitments()
            && current.spends() == ledger.spends()
            && current.accepted_roots() == ledger.accepted_roots()
            && !current.accepted_roots().contains(&uncommitted.to_bytes())
            && current.issued() == ledger.issued()
            && current.collected_fees() == ledger.collected_fees()
            && current.committed_payments().is_empty(),
        "ROOT_NEVER_COMMITTED_IN_CASE",
    )?;
    need(
        durable_view(&writer, &root, [&parent, &child])? == before,
        "FINAL_MONETARY_STATE_UNCHANGED",
    )?;
    let result = json!({"schema":"cec-never-committed-root-component-v1","status":"PASS",
        "mode":if mode==Mode::Cec {"cec"}else{"bft-control"},"profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "config_hash_hex":hex::encode(ledger.context().config),"parent_tx_id_hex":hex::encode(parent.tx_id()),
        "child_tx_id_hex":hex::encode(child.tx_id()),"committed_genesis_root_hex":hex::encode(ledger.root()),
        "detached_root_hex":hex::encode(uncommitted.to_bytes()),"native_proofs_generated":3,
        "complete_child_crypto_verified":true,"api_rejections":2,"monetary_state_unchanged":true,
        "advisory_sync_hint_count":1,"native_sync_cycle_run":false,"signed_blocks_observed":0,
        "scope":"Native cryptography and real in-process Node API admission against genesis-only application state; no live HTTP, engine, or native synchronization completion."});
    write_new(
        &root.join("result.json"),
        &checked(serde_json::to_vec_pretty(&result), "RESULT_ENCODING")?,
    )?;
    node.anchor_sync.close();
    drop(node);
    drop(writer);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "three genuine native proofs; explicit private fixture and observer paths; release/RAM-only required"]
async fn genuine_never_committed_root_cec_admission() {
    if let Err(code) = run_case(Mode::Cec).await {
        panic!("NEVER_COMMITTED_ROOT_CEC_{code}");
    }
    eprintln!(
        "NEVER_COMMITTED_ROOT_CEC_PASS native_proofs=3 api_rejections=2 coalesced_hint=1 monetary_mutations=0 native_sync=NOT_RUN"
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "three genuine native proofs; explicit private fixture and observer paths; release/RAM-only required"]
async fn genuine_never_committed_root_control_admission() {
    if let Err(code) = run_case(Mode::BftControl).await {
        panic!("NEVER_COMMITTED_ROOT_CONTROL_{code}");
    }
    eprintln!(
        "NEVER_COMMITTED_ROOT_CONTROL_PASS native_proofs=3 api_rejections=2 coalesced_hint=1 monetary_mutations=0 native_sync=NOT_RUN"
    );
}
