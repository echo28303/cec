//! Disposable S02 resource witness for the ordinary live node and signed replay.
//! Direct fixture proving keeps this workload distinct from the protected
//! wallet's separate approval, payer limits, and provider custody acceptance.
use crate::{nam_spending_secret, pndr_owner_runtime::PinnedFile, secret_store};
use cec_abci::{
    cli::NamProfileFiles,
    client_trust::{ClientTrust, IndependentHeaderPin, SystemClock},
    genesis::ApplicationGenesis,
};
use cec_api::{Code, Request as NodeRequest};
use cec_core::{Id, conditional::FeeGroup, dpos_s02_candidate as s02};
use cec_nam::{
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{AdmissionPolicy, Candidate, MAX_CANDIDATE},
    proof::{NoteTree, Prover, SpendWitness, TransferKind},
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Barrier, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const TARGET: &str = "target";
const WINNER: &str = "winner";
const OMITTED: &str = "omitted";
const PROTECTED: &str = "protected";
const PROTECTED_OMITTED: &str = "protected-omitted";
const TARGET_FEE: u64 = 1;
const WINNER_FEE: u64 = 2;
const OMITTED_FEE: u64 = 3;
const RESPONSE_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    phase: String,
    root: PathBuf,
    timeout_seconds: Option<u64>,
    api_address: Option<SocketAddr>,
    engine_genesis: Option<PathBuf>,
    engine_genesis_sha256_hex: Option<String>,
    config_hash_hex: Option<String>,
    profile_directory: Option<PathBuf>,
    history_helper: Option<PathBuf>,
    authorization: Option<PinnedFile>,
    history_pin: Option<PinnedFile>,
    history_height: Option<u64>,
    admit_through: Option<u64>,
    #[serde(default)]
    coordinator_recovery: bool,
    unspent_probe: Option<PathBuf>,
}

fn id(raw: &str) -> Id {
    let value = cec_api::id(raw).unwrap();
    assert_eq!(hex::encode(value), raw);
    value
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn read(path: &Path, limit: usize) -> Vec<u8> {
    secret_store::read_private(path, limit).unwrap_or_else(|error| {
        let size = fs::symlink_metadata(path)
            .ok()
            .map(|metadata| metadata.len());
        panic!(
            "S02 fixture read path={} file_bytes={size:?} limit={limit} error={error}",
            path.display()
        );
    })
}

fn pinned(pin: &PinnedFile, root: &Path, limit: usize) -> Vec<u8> {
    assert!(pin.path.starts_with(root));
    let raw = read(&pin.path, limit);
    assert_eq!(hash(&raw), pin.sha256_hex);
    raw
}

fn retain(path: &Path, bytes: &[u8]) {
    match fs::symlink_metadata(path) {
        Ok(_) => assert!(
            read(path, RESPONSE_LIMIT) == bytes,
            "original bytes changed"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            secret_store::write_new_sync(path, bytes).unwrap();
        }
        Err(error) => panic!("S02 fee fixture file metadata: {error}"),
    }
}

fn proof_owner(seed: &[u8; 32]) -> FieldBytes {
    let secret = nam_spending_secret(seed).unwrap();
    FieldBytes::from_field(note::owner(secret.field()).unwrap())
}

fn keys(custody: &Path) -> Value {
    fs::DirBuilder::new().mode(0o700).create(custody).unwrap();
    let mut payer = Zeroizing::new([0u8; 32]);
    let mut target = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(payer.as_mut()).unwrap();
    OsRng.try_fill_bytes(target.as_mut()).unwrap();
    let payer_owner = proof_owner(&payer);
    let target_owner = proof_owner(&target);
    assert_ne!(payer_owner.bytes(), target_owner.bytes());
    retain(&custody.join("payer.seed"), payer.as_ref());
    retain(&custody.join("target.seed"), target.as_ref());
    json!({"fee_payer_owner_key_hex":hex::encode(payer_owner.bytes()),
        "fee_target_owner_key_hex":hex::encode(target_owner.bytes())})
}

impl Request {
    fn api(&self) -> SocketAddr {
        let address = self.api_address.unwrap();
        assert!(address.ip().is_loopback());
        address
    }

    fn load_genesis(&self, deadline: Instant) -> (ApplicationGenesis, NamProfileFiles) {
        let authorization = pinned(self.authorization.as_ref().unwrap(), &self.root, 64 * 1024);
        let manifest: Value = serde_json::from_slice(&authorization).unwrap();
        assert_eq!(manifest["schema_version"], s02::AUTHORIZATION_SCHEMA);
        let genesis = self.engine_genesis.as_ref().unwrap();
        let profile = self.profile_directory.as_ref().unwrap();
        let helper = self.history_helper.as_ref().unwrap();
        assert!(
            [genesis, profile, helper]
                .into_iter()
                .all(|p| p.starts_with(&self.root))
        );
        let engine_config = genesis.with_file_name("config.toml");
        let selected = manifest["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| {
                node["engine_config_path"].as_str().map(Path::new) == Some(engine_config.as_path())
            })
            .unwrap();
        assert_eq!(selected["api_address"], self.api().to_string());
        let rpc = format!("http://{}", selected["engine_rpc"].as_str().unwrap());
        let profile = NamProfileFiles::load(profile).unwrap();
        let genesis = ApplicationGenesis::load_dpos_s02_candidate_with_cancel(
            helper,
            genesis,
            &rpc,
            id(self.engine_genesis_sha256_hex.as_deref().unwrap()),
            id(self.config_hash_hex.as_deref().unwrap()),
            profile.artifacts(),
            profile.trust(),
            &authorization,
            &self.root,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap();
        assert!(genesis.ledger().descriptor().fee_acceleration_allowed());
        (genesis, profile)
    }

    fn node(
        &self,
        request: NodeRequest,
        deadline: Instant,
    ) -> (cec_api::Result<Value>, &'static str) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return (Err(Code::Unavailable), "TRANSPORT_UNKNOWN");
        }
        match cec_api::http::post_blocking(self.api(), &request, RESPONSE_LIMIT, remaining) {
            Ok(reply) => (reply.into_result(), "NATIVE_REPLY"),
            Err(code) => (Err(code), "TRANSPORT_UNKNOWN"),
        }
    }
}

fn candidate(custody: &Path, name: &str) -> Vec<u8> {
    read(&fee_file(custody, name, "candidate"), MAX_CANDIDATE)
}

fn fee_file(custody: &Path, name: &str, extension: &str) -> PathBuf {
    let base = if matches!(name, PROTECTED | PROTECTED_OMITTED) {
        custody.parent().unwrap().join("fee-protected")
    } else {
        custody.to_path_buf()
    };
    base.join(format!("{name}.{extension}"))
}

fn candidate_id(bytes: &[u8]) -> String {
    hex::encode(Candidate::decode(bytes).unwrap().identity().unwrap())
}

fn reserve_bytes(custody: &Path) -> Vec<u8> {
    read(
        &custody.join("target.reserve"),
        cec_core::conditional::MAX_CERTIFICATE_BYTES,
    )
}

fn prove(
    genesis: &ApplicationGenesis,
    tree: &NoteTree,
    prover: &Prover,
    seed: &[u8; 32],
    source: &Path,
    kind: TransferKind,
    fee: u64,
    policy: AdmissionPolicy,
) -> Vec<u8> {
    let descriptor = genesis.ledger().descriptor();
    let opening = Opening::decode(&read(source, 4096)).unwrap();
    let owner = proof_owner(seed);
    assert_eq!(opening.owner.bytes(), owner.bytes());
    assert_eq!(opening.asset, NATIVE);
    assert!(fee > 0 && fee < opening.amount);
    let commitment = opening.commitment().unwrap();
    let position = descriptor
        .nam_genesis()
        .commitments()
        .iter()
        .position(|digest| *digest == commitment)
        .unwrap();
    let change = Opening::new(NATIVE, opening.amount - fee, owner).unwrap();
    let secret = nam_spending_secret(seed).unwrap();
    let spend = SpendWitness::new(
        opening,
        secret.field(),
        tree.membership(position.try_into().unwrap()).unwrap(),
    )
    .unwrap();
    let raw = prover
        .build_with_admission(
            descriptor.nam_context(),
            kind,
            vec![spend],
            std::slice::from_ref(&change),
            fee,
            policy,
        )
        .unwrap();
    let candidate = Candidate::decode(&raw).unwrap();
    assert_eq!(
        (candidate.body.fee, candidate.body.admission),
        (fee, policy)
    );
    assert!(candidate.body.outputs == vec![change.commitment().unwrap()]);
    raw
}

fn proofs(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let genesis_begin = Instant::now();
    let (genesis, profile) = request.load_genesis(deadline);
    let genesis_ms = genesis_begin.elapsed().as_millis();
    let prepare_begin = Instant::now();
    let tree = NoteTree::new(genesis.ledger().descriptor().nam_genesis().commitments()).unwrap();
    let prover = Prover::new(profile.artifacts()).unwrap();
    let prover_ms = prepare_begin.elapsed().as_millis();
    let mut rows = serde_json::Map::new();
    rows.insert("genesis_ms".into(), json!(genesis_ms));
    rows.insert("prover_setup_ms".into(), json!(prover_ms));
    let target = || candidate(custody, TARGET);
    let (secret, inputs): (&str, Vec<_>) = if request.phase == "prepare" {
        (
            "target.seed",
            vec![(
                TARGET,
                "fee-target",
                TransferKind::Payment,
                TARGET_FEE,
                AdmissionPolicy::NoExpiration,
            )],
        )
    } else {
        let target = Candidate::decode(&target()).unwrap();
        let target_id = target.identity().unwrap();
        let exclusion = cec_nam::fees::exclusion_evidence_id(
            target.body.context.identity(),
            target_id,
            &reserve_bytes(custody),
        )
        .unwrap();
        let admit_through = request.admit_through.unwrap();
        assert!(admit_through > request.history_height.unwrap());
        let contribution = || TransferKind::Contribution {
            target: target_id,
            exclusion,
        };
        (
            "payer.seed",
            vec![
                (
                    WINNER,
                    "fee-payer-0",
                    contribution(),
                    WINNER_FEE,
                    AdmissionPolicy::ThroughHeight(admit_through),
                ),
                (
                    OMITTED,
                    "fee-payer-1",
                    contribution(),
                    OMITTED_FEE,
                    AdmissionPolicy::NoExpiration,
                ),
            ],
        )
    };
    let mut seed_raw = Zeroizing::new(read(&custody.join(secret), 32));
    let seed = Zeroizing::new(<[u8; 32]>::try_from(seed_raw.as_slice()).unwrap());
    seed_raw.zeroize();
    for (label, source, kind, fee, policy) in inputs {
        let begin = Instant::now();
        let path = custody.join(format!("{label}.candidate"));
        let (raw, reused) = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let raw = prove(
                    &genesis,
                    &tree,
                    &prover,
                    &seed,
                    &request.root.join(format!("{source}.opening")),
                    kind,
                    fee,
                    policy,
                );
                retain(&path, &raw);
                (raw, false)
            }
            Ok(_) => {
                let raw = candidate(custody, label);
                let old = Candidate::decode(&raw).unwrap();
                assert_eq!((old.body.fee, old.body.admission), (fee, policy));
                assert!(&old.body.context == genesis.ledger().descriptor().nam_context());
                let exact_kind = match kind {
                    TransferKind::Payment => cec_nam::operation::Kind::Transfer,
                    TransferKind::Contribution { target, exclusion } => {
                        cec_nam::operation::Kind::FeeContribution { target, exclusion }
                    }
                };
                assert!(old.body.kind == exact_kind);
                (raw, true)
            }
            Err(error) => panic!("S02 candidate metadata: {error}"),
        };
        rows.insert(
            label.into(),
            json!({"id":candidate_id(&raw),"bytes":raw.len(),
            "sha256":hash(&raw),"candidate_ms":begin.elapsed().as_millis(),"reused":reused,"fee":fee}),
        );
        if label == TARGET {
            rows.insert("target_id".into(), rows[TARGET]["id"].clone());
            rows.insert("target_bytes".into(), json!(raw.len()));
        }
    }
    Value::Object(rows)
}

fn checked_group(custody: &Path, raw: &[u8], label: &str, slot: u8) -> FeeGroup {
    let group = FeeGroup::decode(raw).unwrap();
    assert!(group.target == candidate(custody, TARGET));
    assert!(group.reserve == reserve_bytes(custody));
    assert_eq!(group.additions.len(), 1);
    assert!(group.additions[0].payment == candidate(custody, label));
    assert_eq!(group.additions[0].binding.slot, slot);
    group
}

fn group_from(value: &Value) -> Vec<u8> {
    cec_api::decode(value["group_b64"].as_str().unwrap(), RESPONSE_LIMIT).unwrap()
}

fn certify_request(custody: &Path, payment: &[u8], slot: u8) -> NodeRequest {
    NodeRequest::CertifyFeeContribution {
        target_b64: cec_api::encode(&candidate(custody, TARGET)),
        reserve_b64: cec_api::encode(&reserve_bytes(custody)),
        payment_b64: cec_api::encode(payment),
        slot,
    }
}

fn api_result(value: cec_api::Result<Value>, observation: &str, begin: Instant) -> Value {
    match value {
        Ok(data) => json!({"ok":true,"code":null,"observation":observation,
            "status":data["status"],"tx_id_hex":data["tx_id_hex"],"elapsed_ms":begin.elapsed().as_millis()}),
        Err(code) => {
            json!({"ok":false,"code":code,"observation":observation,"elapsed_ms":begin.elapsed().as_millis()})
        }
    }
}

fn reserve(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let begin = Instant::now();
    let target = candidate(custody, TARGET);
    let target_id_hex = candidate_id(&target);
    let path = custody.join("target.reserve");
    if path.is_file() {
        return api_result(
            Ok(json!({"status":"RESERVED_NOT_PUBLISHED","tx_id_hex":target_id_hex})),
            "RETAINED_QUERY",
            begin,
        );
    }
    let (existing, observation) = request.node(
        NodeRequest::GetFeeGroup {
            target_id_hex: target_id_hex.clone(),
        },
        deadline,
    );
    match existing {
        Ok(value) => {
            let group = FeeGroup::decode(&group_from(&value)).unwrap();
            assert!(group.target == target);
            retain(&path, &group.reserve);
            return api_result(
                Ok(json!({"status":"RESERVED_NOT_PUBLISHED","tx_id_hex":target_id_hex})),
                "RETAINED_QUERY",
                begin,
            );
        }
        Err(Code::NotFound) if observation == "NATIVE_REPLY" => {}
        _ => return api_result(existing, observation, begin),
    }
    let (result, observation) = request.node(
        NodeRequest::ReservePayment {
            payment_b64: cec_api::encode(&target),
        },
        deadline,
    );
    if let Ok(reply) = &result {
        assert_eq!(reply["status"], "RESERVED_NOT_PUBLISHED");
        assert_eq!(reply["tx_id_hex"], target_id_hex);
        let raw = cec_api::decode(
            reply["reserve_b64"].as_str().unwrap(),
            cec_core::conditional::MAX_CERTIFICATE_BYTES,
        )
        .unwrap();
        assert!(
            cec_core::certificate::Certificate::authority_tag_from_bytes(&raw)
                .unwrap()
                .is_some()
        );
        retain(&path, &raw);
    }
    api_result(result, observation, begin)
}

fn certify(request: &Request, custody: &Path, label: &str, slot: u8, deadline: Instant) -> Value {
    let begin = Instant::now();
    let payment = candidate(custody, label);
    let tx_id_hex = candidate_id(&payment);
    let (existing, observation) = request.node(
        NodeRequest::GetFeeContribution {
            tx_id_hex: tx_id_hex.clone(),
        },
        deadline,
    );
    match existing {
        Ok(value) => {
            assert_eq!(value["tx_id_hex"], tx_id_hex);
            let raw = group_from(&value);
            checked_group(custody, &raw, label, slot);
            retain(&custody.join(format!("{label}.group")), &raw);
            return api_result(
                Ok(json!({"status":"CERTIFIED_NOT_SUBMITTED","tx_id_hex":tx_id_hex})),
                "RETAINED_QUERY",
                begin,
            );
        }
        Err(Code::NotFound) if observation == "NATIVE_REPLY" => {}
        _ => return api_result(existing, observation, begin),
    }
    let (result, observation) = request.node(certify_request(custody, &payment, slot), deadline);
    if let Ok(reply) = &result {
        assert_eq!(reply["status"], "CERTIFIED_NOT_SUBMITTED");
        assert_eq!(reply["tx_id_hex"], tx_id_hex);
        let raw = group_from(reply);
        checked_group(custody, &raw, label, slot);
        retain(&custody.join(format!("{label}.group")), &raw);
    }
    api_result(result, observation, begin)
}

fn pressure(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let barrier = Barrier::new(2);
    let (winner, omitted) = std::thread::scope(|threads| {
        let winner = threads.spawn(|| {
            barrier.wait();
            certify(request, custody, WINNER, 0, deadline)
        });
        barrier.wait();
        let omitted = certify(request, custody, OMITTED, 1, deadline);
        (winner.join().unwrap(), omitted)
    });
    let busy = [&winner, &omitted]
        .iter()
        .filter(|row| row["code"] == "BUSY" && row["observation"] == "NATIVE_REPLY")
        .count();
    json!({"workers":2,"native_busy_replies":busy,"winner":winner,"omitted":omitted})
}

fn terminal(request: &Request, custody: &Path, deadline: Instant) -> Value {
    let mut outcomes = serde_json::Map::new();
    for (label, slot, status) in [
        (WINNER, 0, "CHECKPOINTED"),
        (OMITTED, 1, "RETIRED_UNCOLLECTED"),
    ] {
        let begin = Instant::now();
        let payment = candidate(custody, label);
        let (result, observation) =
            request.node(certify_request(custody, &payment, slot), deadline);
        if let Ok(reply) = &result {
            assert_eq!(reply["status"], status);
            assert_eq!(reply["tx_id_hex"], candidate_id(&payment));
            let raw = group_from(reply);
            checked_group(custody, &raw, label, slot);
            assert!(read(&custody.join(format!("{label}.group")), RESPONSE_LIMIT) == raw);
        }
        outcomes.insert(label.into(), api_result(result, observation, begin));
    }
    Value::Object(outcomes)
}

fn submit_bytes(raw: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    cec_core::wire::put_bytes(&mut frame, raw).unwrap();
    frame
}

fn submit(request: &Request, custody: &Path, label: &str, deadline: Instant) -> Value {
    let begin = Instant::now();
    let raw = read(&fee_file(custody, label, "group"), RESPONSE_LIMIT);
    let group = checked_group(custody, &raw, label, 0);
    let target = candidate_id(&group.target);
    let (status, observation) = request.node(
        NodeRequest::GetPaymentStatus {
            tx_id_hex: target.clone(),
        },
        deadline,
    );
    let (result, observation) = match status {
        Ok(status)
            if status["status"] == "CHECKPOINTED"
                || status["status"] == "FINAL_NOT_YET_SPENDABLE" =>
        {
            (Ok(status), "RETAINED_QUERY")
        }
        Ok(_) => request.node(
            NodeRequest::SubmitFeeGroup {
                group_b64: cec_api::encode(&raw),
            },
            deadline,
        ),
        Err(code) => (Err(code), observation),
    };
    if let Ok(reply) = &result {
        assert_eq!(reply["tx_id_hex"], target);
        if reply["status"] == "ACCEPTED" {
            assert!(group_from(reply) == raw);
        }
    }
    let mut result = api_result(result, observation, begin);
    let frame = submit_bytes(&raw);
    result["group_sha256"] = json!(hash(&raw));
    result["group_bytes"] = json!(raw.len());
    result["frame_sha256"] = json!(hash(&frame));
    result["frame_bytes"] = json!(frame.len());
    result
}

fn audit(request: &Request, custody: &Path, winning: &str, deadline: Instant) -> Value {
    let genesis_begin = Instant::now();
    let (genesis, _) = request.load_genesis(deadline);
    let genesis_ms = genesis_begin.elapsed().as_millis();
    let winning_raw = read(&fee_file(custody, winning, "group"), RESPONSE_LIMIT);
    let group = checked_group(custody, &winning_raw, winning, 0);
    let target = Candidate::decode(&group.target).unwrap();
    let winner = Candidate::decode(&group.additions[0].payment).unwrap();
    let [target_id, winner_id] = [&target, &winner].map(|value| value.identity().unwrap());
    let (omitted, unspent_probe) = if request.coordinator_recovery {
        assert_eq!(winning, PROTECTED);
        let record: Value =
            serde_json::from_slice(&read(&request.root.join("protected-view.json"), 4096)).unwrap();
        let view = Path::new(record["path"].as_str().unwrap());
        assert_eq!(record["filesystem"], "tmpfs");
        assert_eq!(view.parent(), Some(Path::new("/dev/shm")));
        assert!(
            view.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("cec-s03-protected-")
        );
        assert_eq!(view.canonicalize().unwrap(), view);
        let entry = fs::symlink_metadata(view).unwrap();
        assert!(
            entry.is_dir()
                && entry.uid() == unsafe { libc::geteuid() }
                && entry.mode() & 0o7777 == 0o700
        );
        assert_eq!(entry.dev(), fs::metadata("/dev/shm").unwrap().dev());
        assert_eq!(record["device"].as_u64(), Some(entry.dev()));
        assert_eq!(record["inode"].as_u64(), Some(entry.ino()));
        let probe = view.join("fee-custody/s03-excess-nullifier");
        assert_eq!(request.unspent_probe.as_deref(), Some(probe.as_path()));
        let nullifier: Id = read(&probe, 32).try_into().unwrap();
        assert!(
            winner
                .body
                .nullifiers
                .iter()
                .all(|input| input.bytes() != nullifier)
        );
        (None, Some(nullifier))
    } else {
        assert!(request.unspent_probe.is_none());
        let label = if winning == WINNER {
            OMITTED
        } else {
            PROTECTED_OMITTED
        };
        let group = checked_group(
            custody,
            &read(&fee_file(custody, label, "group"), RESPONSE_LIMIT),
            label,
            1,
        );
        (
            Some(Candidate::decode(&group.additions[0].payment).unwrap()),
            None,
        )
    };
    let height = request.history_height.unwrap();
    let pin = IndependentHeaderPin::from_json(&pinned(
        request.history_pin.as_ref().unwrap(),
        &request.root,
        4096,
    ))
    .unwrap();
    assert_eq!(pin.header_height(), height + 1);
    let mut clock = SystemClock;
    let replay_begin = Instant::now();
    let mut trust = ClientTrust::bootstrap_dpos_s02_candidate(
        &genesis,
        request.history_helper.as_deref().unwrap(),
        request.engine_genesis.as_deref().unwrap(),
        &request.root.join("history"),
        pin,
        &mut clock,
        deadline,
    )
    .unwrap();
    let replay_ms = replay_begin.elapsed().as_millis();
    trust.with_current(&mut clock, |ledger| {
        assert_eq!(ledger.height(), height);
        let applied_target = ledger.applied_checked(&target_id).unwrap().unwrap();
        let applied_winner = ledger.applied_checked(&winner_id).unwrap().unwrap();
        assert_eq!(applied_target.0, applied_winner.0);
        assert!(applied_target.1 < applied_winner.1);
        let raw = read(&request.root.join(format!("history/block-{}.json", applied_target.0)), 4 * RESPONSE_LIMIT);
        let block: Value = serde_json::from_slice(&raw).unwrap();
        let frame = submit_bytes(&winning_raw);
        let expected = cec_api::encode(&frame);
        let exact_group_count = block["result"]["block"]["data"]["txs"].as_array().unwrap()
            .iter().filter(|tx| *tx == &expected).count();
        assert_eq!(exact_group_count, 1);
        let staking = ledger.staking().unwrap();
        let permission_height = staking.admission_permission(&winner_id).unwrap();
        if let AdmissionPolicy::ThroughHeight(cutoff) = winner.body.admission {
            let permission = permission_height.unwrap();
            assert!(permission <= cutoff && permission < applied_winner.0);
            assert!(ledger.reservation_admitted(&group.additions[0].payment).unwrap());
        }
        let omitted_id = omitted.as_ref().map(|candidate| {
            let id = candidate.identity().unwrap();
            assert!(ledger.applied_checked(&id).unwrap().is_none());
            id
        });
        if let Some(probe) = unspent_probe {
            assert!(ledger.spend_checked(&probe).unwrap().is_none());
        }
        for (value, spent) in [(&target, Some(target_id)), (&winner, Some(winner_id))].into_iter()
            .chain(omitted.as_ref().map(|candidate| (candidate, None))) {
            assert_eq!(value.body.nullifiers.len(), 1);
            assert_eq!(ledger.spend_checked(&value.body.nullifiers[0].bytes()).unwrap(), spent);
            for output in &value.body.outputs {
                assert_eq!(ledger.commitment_exists_checked(&output.bytes()).unwrap(), spent.is_some());
            }
        }
        let funded_fee_atoms = staking.funded_fee_atoms();
        let outstanding_fee_atoms = ledger.collected_fees();
        let fee = u128::from(TARGET_FEE + WINNER_FEE);
        assert_eq!(funded_fee_atoms + outstanding_fee_atoms, fee);
        let policy = ledger.descriptor().resource_policy();
        let target_usage = cec_nam::fees::candidate_resources(&target).unwrap();
        let winning_usage = cec_nam::fees::candidate_resources(&winner).unwrap();
        let candidate_work = |usage| policy.work(usage).unwrap().to_string();
        let mut result = json!({"ok":true,"height":height,"signed_height":height+1,"group_inclusion_height":applied_target.0,
            "target_index":applied_target.1,"winning_index":applied_winner.1,"exact_group_count":exact_group_count,
            "permission_height":permission_height,"target_id":hex::encode(target_id),"winning_id":hex::encode(winner_id),
            "group_bytes":winning_raw.len(),"frame_bytes":frame.len(),"frame_sha256":hash(&frame),
            "target_bytes":group.target.len(),"target_proof_bytes":target.proof.len(),
            "target_candidate_usage":target_usage.terms(),"target_candidate_work":candidate_work(target_usage),
            "winning_bytes":group.additions[0].payment.len(),"winning_proof_bytes":winner.proof.len(),
            "winning_candidate_usage":winning_usage.terms(),"winning_candidate_work":candidate_work(winning_usage),
            "block_max_public_bytes":policy.max_public_bytes,"block_max_work":policy.max_work.to_string(),
            "paid_fee_atoms":fee.to_string(),"distributed_fee_atoms":funded_fee_atoms.to_string(),
            "holding_fee_atoms":outstanding_fee_atoms.to_string(),
            "genesis_ms":genesis_ms,"replay_ms":replay_ms});
        if let Some(id) = omitted_id {
            result["omitted_id"] = json!(hex::encode(id));
            result["omitted_fee_atoms"] = json!("0");
            result["omitted_funding_unspent"] = json!(true);
        } else {
            result["excess_funding_unspent"] = json!(true);
            let authority = |cut| {
                let roster = staking.authority_snapshot(cut).unwrap();
                json!({"effective_height":roster.effective_height, "sha256":hex::encode(roster.identity)})
            };
            result["group_authority"] = authority(applied_target.0);
            result["signed_cut_authority"] = authority(height + 1);
        }
        result
    }).unwrap()
}

#[test]
#[ignore = "requires a fresh selected, independently funded S02 live loopback fixture"]
fn live_fee_phase() {
    let path = PathBuf::from(std::env::var_os("CEC_DPOS_S02_FEE_REQUEST").unwrap());
    let request: Request = serde_json::from_slice(&read(&path, 64 * 1024)).unwrap();
    assert!(s02::checked_run_root(&request.root));
    assert!(path.starts_with(&request.root) && path.canonicalize().unwrap() == path);
    let root = fs::symlink_metadata(&request.root).unwrap();
    assert!(
        root.is_dir() && root.uid() == unsafe { libc::geteuid() } && root.mode() & 0o7777 == 0o700
    );
    let custody = request.root.join("fee-custody");
    let timeout = request.timeout_seconds.unwrap_or(240);
    assert!((1..=600).contains(&timeout));
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let mut result = match request.phase.as_str() {
        "keys" => keys(&custody),
        "prepare" | "additions" => proofs(&request, &custody, deadline),
        "reserve" => reserve(&request, &custody, deadline),
        "certify-winner" => certify(&request, &custody, WINNER, 0, deadline),
        "certify-omitted" => certify(&request, &custody, OMITTED, 1, deadline),
        "pressure" => pressure(&request, &custody, deadline),
        "submit" => submit(&request, &custody, WINNER, deadline),
        "submit-protected" => submit(&request, &custody, PROTECTED, deadline),
        "audit" => audit(&request, &custody, WINNER, deadline),
        "audit-protected" => audit(&request, &custody, PROTECTED, deadline),
        "terminal" => terminal(&request, &custody, deadline),
        _ => panic!("unknown selected S02 fee fixture phase"),
    };
    result["phase"] = json!(request.phase);
    println!("S02_FEE_RESULT {result}");
}

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "local-fault-tests",
    target_os = "linux"
))]
#[path = "dpos_s02_protected_fee_fixture.rs"]
pub(crate) mod protected;

#[path = "dpos_s04_capacity_fixture.rs"]
pub(crate) mod s04_capacity;

#[path = "dpos_s04_fee_group.rs"]
mod s04_group;
