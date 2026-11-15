//! Owner-authorized P5 fresh signed-offline native Swap caller integration. All money, ownership,
//! admission and durable writer effects pass through maintained implementations.
#![allow(dead_code, unused_imports)]
use crate::{
    CurrentWallet, WalletAdmissionPolicy, dpos_owner::Command, runtime_ipc::TypedRuntimeCommand,
};
use cec_abci::{
    NativeApplication,
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    native_messages::*,
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    pndr_dpos_b10_p5_binding as selected,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{Ledger, LedgerError, NativePower};
use cec_nam::{
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{AdmissionPolicy, Candidate, Kind},
    proof::Artifacts,
};
use cec_node::{
    Node,
    component_fixture::{self, ComponentNode},
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod base;
mod financial {
    use super::base::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");
}
#[path = "dpos_admission_fixture.rs"]
mod common;
#[path = "../../cec-abci/src/s07_fixture.rs"]
mod signed;
use common::*;
fn retain(path: &Path, bytes: &[u8]) {
    if path.exists() {
        assert_eq!(
            fs::read(path).unwrap(),
            bytes,
            "retained original bytes are immutable"
        );
    } else {
        common::retain(path, bytes);
    }
}
fn retain_json(path: &Path, value: &Value) {
    retain(path, &serde_json::to_vec_pretty(value).unwrap());
}
#[path = "dpos_admission_reply_cut.rs"]
mod reply_cut;
use reply_cut::ReplyCut;
#[path = "dpos_b10_p5_caller.rs"]
mod caller;
use cec_node::component_fixture::ComponentCluster;
static WORK_END: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn work_budget() {
    assert!(
        Instant::now() < *WORK_END.get().unwrap(),
        "P5 cleanup reserve reached: preserve originals and stop new effects"
    );
}

fn finish_handover(history: &History) {
    use cec_core::handover::{Capacity, Completion, Manifest};
    let capacity = Capacity::DposB03Local;
    for _ in 0..2 {
        if history
            .writers
            .iter()
            .all(|w| w.financial_handover_status().unwrap().ready)
        {
            return;
        }
        let transition = history.writers[0].handover_transition().unwrap();
        let reports = history
            .writers
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap())
            .collect();
        let manifest = Manifest { reports };
        let raw = manifest.encode_with_capacity(capacity).unwrap();
        assert_eq!(
            Manifest::decode_with_capacity(&raw, capacity).unwrap(),
            manifest
        );
        if !manifest.reports[0].dependencies.is_empty() {
            let mut missing = manifest.clone();
            missing.reports[0].dependencies.pop();
            let status = history.writers[0].status().unwrap();
            assert!(history.writers[0].install_financial(&missing).is_err());
            assert_eq!(history.writers[0].status().unwrap(), status);
        }
        let acks = history
            .writers
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect();
        let completion = Completion { manifest, acks };
        let raw = completion.encode_with_capacity(capacity).unwrap();
        assert_eq!(
            Completion::decode_with_capacity(&raw, capacity).unwrap(),
            completion
        );
        let name = format!(
            "handover-{}.bin",
            hex::encode(transition.id_with_capacity(capacity).unwrap())
        );
        retain(&history.root.join(name), &raw);
        for w in &history.writers {
            w.release_financial(&completion).unwrap();
        }
    }
    assert!(
        history
            .writers
            .iter()
            .all(|w| w.financial_handover_status().unwrap().ready)
    );
}
fn advance(history: &mut History, entries: Vec<Vec<u8>>, reopen: bool) {
    work_budget();
    history.advance(entries, reopen);
    finish_handover(history);
}
fn marker_only(before: &Ledger, after: &Ledger) {
    assert_eq!(after.tree_size(), before.tree_size());
    assert_eq!(after.spends(), before.spends());
    assert_eq!(after.applied(), before.applied());
    assert!(after.registry().tokens() == before.registry().tokens());
    assert_eq!(
        after.committed_payments().len(),
        before.committed_payments().len()
    );
    assert_eq!(
        after.staking().unwrap().funded_fee_atoms(),
        before.staking().unwrap().funded_fee_atoms()
    );
    let locked = before.staking().unwrap().locked_allocation().unwrap();
    for tranche in 1..=45 {
        let source = cec_nam::vesting::source(locked.identity, tranche);
        assert_eq!(
            after.staking().unwrap().source_consumed(source),
            before.staking().unwrap().source_consumed(source)
        );
    }
}
// Static planning owns no keys, files, proof workers or native effects.
fn workload_plan() -> Value {
    json!({"schema":"cec-b10-p5-workload-v1","F":20,"signed_F_plus_1":21,"roster_F_plus_2":22,
        "native_horizon":32,"selected_originals":8,"max_originals":12,"selected_markers":3,"max_markers":8,
        "validators":4,"weighted_quorum":3,"epoch_blocks":5,"block_interval_ms":12000,
        "monetary_originals":4,"independent_escrows":2,"expired_controls":3,"early_competing_refund_controls":1,
        "funding_resolution_debt":2,"remaining_handover_bound":5,"max_handovers":8,
        "claim_prepare_and_first_release_height":12,"claim_prepare_and_first_release_seconds":232,
        "claim_marker_and_partial_reserve_height":13,"claim_admission_deadline":13,
        "native_claim_budget_seconds":13,"external_refund_seconds":256,"refund_after_seconds":280,
        "local_fact_limit":16,"scope":"native-only signed-offline, no external service or provider success claim"})
}
fn workload_preflight() {
    use cec_core::handover::Capacity;
    assert_eq!(
        (selected::MAX_ORIGINALS, selected::MAX_ADMISSION_MARKERS),
        (12, 8)
    );
    assert_eq!(
        (selected::BLOCK_INTERVAL_MS, selected::EPOCH_BLOCKS),
        (12000, 5)
    );
    assert_eq!(selected::MAX_NATIVE_HEIGHT, 32);
    let plan = workload_plan();
    assert!(plan["selected_originals"].as_u64().unwrap() <= selected::MAX_ORIGINALS as u64);
    assert!(plan["selected_markers"].as_u64().unwrap() <= selected::MAX_ADMISSION_MARKERS as u64);
    // Four money originals plus two still-real escrow resolutions and imported
    // fixed-cohort future slots fit the unchanged sixteen-original writer cap.
    // Funding is never classified as terminal merely to delete its resolution debt.
    let fixed_future_slots = 12;
    assert_eq!(2 + 2 + fixed_future_slots, 16);
    assert!(4 + 2 <= Capacity::DposB03Local.max_payments());
    let certificate = 41 + 40 + 1 + 4 * 64;
    let actual = 4 * (cec_nam::operation::MAX_CANDIDATE + 3 * certificate + 128);
    let future_per = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
    let local_future = fixed_future_slots;
    let global_future = fixed_future_slots * 4;
    assert!(4 + global_future <= Capacity::DposB03Local.max_payments());
    assert!(
        actual + local_future * future_per <= Capacity::DposB03Local.max_origin_dependency_bytes()
    );
    assert!(
        actual + global_future * future_per <= Capacity::DposB03Local.global_dependency_bytes()
    );
    assert!(21 < selected::MAX_NATIVE_HEIGHT && 5 <= 8);
}
#[test]
fn p5_workload_and_unsigned_roster_coordinates() {
    workload_preflight();
    let f = 20u64;
    let header = f + 1;
    assert_eq!((header - 1, header, header + 1), (20, 21, 22));
    assert_eq!(
        header + 1,
        f / selected::EPOCH_BLOCKS * selected::EPOCH_BLOCKS + 2
    );
}
fn role(value: &Value) -> caller::Role {
    caller::Role {
        path: value["path"].as_str().unwrap().into(),
        sha256: id(&value["sha256"]),
    }
}
/// The original genesis owns its retained signatures/proofs. No prover is
/// needed after its construction, including the narrowly selected H0 resume.
struct GenesisParts {
    artifacts: Arc<Artifacts>,
    retained_plan: Option<cec_nam::genesis_partition::Plan>,
    genesis_bytes: Vec<u8>,
    trust: cec_ledger::InitializationTrust,
    descriptor: Vec<u8>,
}
impl From<base::Fixture> for GenesisParts {
    fn from(f: base::Fixture) -> Self {
        Self {
            artifacts: f.artifacts,
            retained_plan: None,
            genesis_bytes: f.genesis_bytes,
            trust: f.trust,
            descriptor: f.descriptor,
        }
    }
}
type H0Parts = (
    Vec<ProvisionedIdentity>,
    [SigningKey; 4],
    SigningKey,
    SigningKey,
    [u8; 32],
    SigningKey,
    zeroize::Zeroizing<[u8; 32]>,
    FieldBytes,
    GenesisParts,
);

/// Only the stopped invocation-01 Descriptor failure occurred before native
/// initialization. This loader cannot reopen a signed native prefix, a used
/// financial writer, an owner wallet or a different failed stage. The parent
/// separately verifies actual group absence; a terminal record is no service
/// or signing authorization. No original bytes or decisions are rewritten.
fn load_original_h0(root: &Path) -> H0Parts {
    let record_path = PathBuf::from(
        std::env::var_os("CEC_B10_P5_H0_STOPPED_RECORD")
            .expect("original stopped invocation record"),
    );
    assert_eq!(
        record_path,
        root.parent().unwrap().join("invocation-01/invocation.json")
    );
    let stopped: Value = serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    assert_eq!(stopped["state"], "TERMINAL");
    assert_eq!(stopped["exit_code"], 101);
    assert!(stopped["remaining_group"].as_array().unwrap().is_empty());
    for name in [
        "native-init-result.json",
        "authorization.json",
        "engine",
        "driver-decisions",
        "owner",
        "claimant",
    ] {
        assert!(
            !root.join(name).try_exists().unwrap(),
            "H0 continuation refuses existing {name}"
        );
    }
    for i in 0..4 {
        assert!(!config(root, i).database.try_exists().unwrap());
    }
    for name in ["public", "requests", "controls"] {
        assert_eq!(
            fs::read_dir(root.join(name)).unwrap().count(),
            0,
            "H0 continuation requires empty {name}"
        );
    }
    // Immutable signed genesis artifacts are read once, authenticated here,
    // then reused by the ordinary ledger/application setup below.
    let descriptor = fs::read(root.join("descriptor.json")).unwrap();
    let raw: Value = serde_json::from_slice(&descriptor).unwrap();
    assert_eq!(raw["schema_version"], selected::DESCRIPTOR_SCHEMA);
    assert_eq!(
        raw["staking"]["local_profile_hex"],
        hex::encode(selected::profile())
    );
    let pins: Value =
        serde_json::from_slice(&fs::read(root.join("initialization-trust.json")).unwrap()).unwrap();
    let trust = cec_ledger::InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id(&pins["genesis_artifact"]),
            proof: id(&pins["proof"]),
            policy: id(&pins["policy"]),
        },
        descriptor: id(&pins["descriptor"]),
    };
    assert_eq!(trust.descriptor, cec_ledger::descriptor_digest(&descriptor));
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    assert_eq!(artifacts.identity(), trust.genesis.proof);
    let genesis_bytes = fs::read(root.join("nam-genesis.bin")).unwrap();
    // This additional public file must name the very same already signed plan
    // embedded in the authenticated artifact, not a regenerated substitute.
    let plan = fs::read(root.join("partition-plan.bin")).unwrap();
    let retained_plan = cec_nam::genesis_partition::Plan::decode(&plan).unwrap();
    assert_eq!(retained_plan.encode().unwrap(), plan);
    let mut reader = cec_core::wire::Reader::new(&genesis_bytes, genesis_bytes.len()).unwrap();
    reader.fixed::<5>().unwrap();
    for _ in 0..3 {
        reader.bytes(genesis_bytes.len()).unwrap();
    }
    reader.fixed::<32>().unwrap();
    reader.fixed::<32>().unwrap();
    assert_eq!(reader.bytes(genesis_bytes.len()).unwrap(), plan.as_slice());
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::open_unbound(&config(root, i).identity).unwrap())
        .collect::<Vec<_>>();
    // The guarded opener requires pristine original continuity. Only it opens
    // financial signing custody; no raw key reset or fresh provisioning exists.
    for (i, identity) in identities.iter().enumerate() {
        assert_eq!(
            raw["roster"][i]["cec_public_key_hex"],
            hex::encode(identity.public_key())
        );
        assert!(
            root.join(format!("genesis-signing/transport-key-{i}.request"))
                .is_file()
        );
    }
    let load_seed = |name: &str| -> [u8; 32] {
        let path = root.join("custody").join(name);
        let m = fs::symlink_metadata(&path).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink());
        assert_eq!(m.mode() & 0o777, 0o600);
        assert_eq!(m.len(), 32);
        let bytes = zeroize::Zeroizing::new(fs::read(path).unwrap());
        bytes.as_slice().try_into().unwrap()
    };
    let native =
        std::array::from_fn(|i| SigningKey::from_bytes(&load_seed(&format!("native-{i}.seed"))));
    let finalizer = SigningKey::from_bytes(&load_seed("finalizer.seed"));
    let issuer = SigningKey::from_bytes(&load_seed("issuer.seed"));
    let target_seed = load_seed("target-owner.seed");
    let successor = SigningKey::from_bytes(&load_seed("unused-successor.seed"));
    let seed = zeroize::Zeroizing::new(load_seed("owner.seed"));
    let owner = FieldBytes::new(crate::nam_owner_from_seed(&seed).unwrap()).unwrap();
    let fixture = GenesisParts {
        artifacts,
        retained_plan: Some(retained_plan),
        genesis_bytes,
        trust,
        descriptor,
    };
    (
        identities,
        native,
        finalizer,
        issuer,
        target_seed,
        successor,
        seed,
        owner,
        fixture,
    )
}

/// Match every retained signing request/response to the already authenticated
/// genesis's exact public keys, messages and signatures/proof. Authentication
/// owns cryptographic verification; this check proves the private decision set
/// is complete and agrees before any future native signature may be requested.
fn check_original_genesis_decisions(
    root: &Path,
    ledger: &Ledger,
    fixture: &GenesisParts,
    native: &[[u8; 32]; 4],
    finalizer: [u8; 32],
) {
    let genesis = ledger.descriptor().nam_genesis();
    let plan = fixture.retained_plan.as_ref().unwrap();
    assert_eq!(plan.config.finalizer, finalizer);
    let proof = fixture.trust.genesis.proof;
    let policy = fixture.trust.genesis.policy;
    let context = plan
        .registration_context(genesis.allocations(), proof, policy)
        .unwrap();
    let instruction_context = plan
        .instruction_context(genesis.allocations(), proof, policy)
        .unwrap();
    let directory = root.join("genesis-signing");
    let mut expected = std::collections::BTreeSet::new();
    let mut pair = |purpose: &str, public: [u8; 32], message: [u8; 32], signature: &[u8]| {
        for (suffix, signature) in [("request", None), ("response", Some(signature))] {
            let name = format!("{purpose}.{suffix}");
            assert!(expected.insert(name.clone()));
            let value = json!({"public":hex::encode(public),"message":hex::encode(message),"signature":signature.map(hex::encode)});
            assert_eq!(
                fs::read(directory.join(name)).unwrap(),
                serde_json::to_vec_pretty(&value).unwrap(),
                "retained genesis decision differs from authenticated original"
            );
        }
    };
    assert_eq!(plan.registrations.len(), 4);
    for (i, key) in native.iter().enumerate() {
        let signed = plan
            .registrations
            .iter()
            .find(|row| row.registration.consensus == *key)
            .unwrap();
        let registration = &signed.registration;
        pair(
            &format!("consensus-pop-{i}"),
            registration.consensus,
            registration.pop_message(context).unwrap(),
            &signed.consensus_pop,
        );
        pair(
            &format!("operator-admin-{i}"),
            registration.operator,
            registration.admin_message(context).unwrap(),
            &signed.admin_signature,
        );
    }
    pair(
        "genesis-finalizer",
        finalizer,
        plan.manifest_message(genesis.allocations(), proof, policy)
            .unwrap(),
        &plan.finalizer_signature,
    );
    assert_eq!(plan.instructions.len(), 1);
    for signed in &plan.instructions {
        let allocation = signed.instruction.allocation;
        assert_eq!(allocation.ordinal, 2);
        let owner = genesis
            .allocations()
            .allocations()
            .iter()
            .find(|row| row.asset == allocation.asset && row.ordinal == allocation.ordinal)
            .unwrap()
            .owner
            .bytes();
        pair(
            &format!("owner-proof-{}", allocation.ordinal),
            owner,
            signed.instruction.message(instruction_context).unwrap(),
            &signed.evidence.proof,
        );
    }
    drop(pair);
    let raw: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    for i in 0..4 {
        let name = format!("transport-key-{i}.request");
        assert!(expected.insert(name.clone()));
        let bytes = zeroize::Zeroizing::new(fs::read(directory.join(name)).unwrap());
        let key = libp2p_identity::Keypair::from_protobuf_encoding(&bytes).unwrap();
        assert_eq!(
            raw["roster"][i]["transport_peer_id"],
            key.public().to_peer_id().to_string()
        );
    }
    let actual = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(expected.len(), 24);
    assert_eq!(
        actual, expected,
        "missing or additional genesis decisions block H0 continuation"
    );
}

struct FreshOwnerCustody {
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    claimant_seed: [u8; 32],
}

/// Resume only the stopped H10 pre-terms or prepared-Funding boundary. The original owner wallets,
/// guarded private writer journals and signed native producer decisions remain
/// the owning records. No genesis init or block1..10 is regenerated/re-signed.
async fn continue_original_h10(
    root: PathBuf,
    helper: PathBuf,
    producer: PathBuf,
    started: Instant,
) {
    let prepared = std::env::var("CEC_B10_P5_CONTINUE").as_deref() == Ok("H10P");
    let (record_env, previous) = if prepared {
        ("CEC_B10_P5_H10P_STOPPED_RECORD", "invocation-03")
    } else {
        ("CEC_B10_P5_H10_STOPPED_RECORD", "invocation-02")
    };
    let stopped_path =
        PathBuf::from(std::env::var_os(record_env).expect("exact original stopped record"));
    assert_eq!(
        stopped_path,
        root.parent()
            .unwrap()
            .join(previous)
            .join("invocation.json")
    );
    let stopped: Value = serde_json::from_slice(&fs::read(stopped_path).unwrap()).unwrap();
    assert_eq!(stopped["state"], "TERMINAL");
    assert_eq!(stopped["exit_code"], 101);
    assert!(stopped["remaining_group"].as_array().unwrap().is_empty());
    // The root separately rechecks actual process/group absence. This record
    // restricts the compatible stage; it is not fresh signing permission.
    for name in ["public", "driver-decisions", "engine", "owner", "claimant"] {
        assert!(root.join(name).is_dir());
    }
    if prepared {
        for (directory, expected) in [
            (
                "requests",
                vec!["claim-funding.candidate", "refund-funding.candidate"],
            ),
            ("controls", vec!["expired-funding.approval.json"]),
        ] {
            let actual = fs::read_dir(root.join(directory))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect::<std::collections::BTreeSet<_>>();
            let expected = expected
                .into_iter()
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                actual, expected,
                "H10P refuses a different retained original/control stage"
            );
        }
    } else {
        for name in ["requests", "controls"] {
            assert_eq!(fs::read_dir(root.join(name)).unwrap().count(), 0);
        }
    }
    assert!(!root.join("RESULT.json").try_exists().unwrap());
    let descriptor = fs::read(root.join("descriptor.json")).unwrap();
    let pins: Value =
        serde_json::from_slice(&fs::read(root.join("initialization-trust.json")).unwrap()).unwrap();
    let trust = cec_ledger::InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id(&pins["genesis_artifact"]),
            proof: id(&pins["proof"]),
            policy: id(&pins["policy"]),
        },
        descriptor: id(&pins["descriptor"]),
    };
    assert_eq!(trust.descriptor, cec_ledger::descriptor_digest(&descriptor));
    let genesis_bytes = fs::read(root.join("nam-genesis.bin")).unwrap();
    let plan_bytes = fs::read(root.join("partition-plan.bin")).unwrap();
    let retained_plan = cec_nam::genesis_partition::Plan::decode(&plan_bytes).unwrap();
    assert_eq!(retained_plan.encode().unwrap(), plan_bytes);
    let mut reader = cec_core::wire::Reader::new(&genesis_bytes, genesis_bytes.len()).unwrap();
    reader.fixed::<5>().unwrap();
    for _ in 0..3 {
        reader.bytes(genesis_bytes.len()).unwrap();
    }
    reader.fixed::<32>().unwrap();
    reader.fixed::<32>().unwrap();
    assert_eq!(
        reader.bytes(genesis_bytes.len()).unwrap(),
        plan_bytes.as_slice()
    );
    let authorization = fs::read(root.join("authorization.json")).unwrap();
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    assert_eq!(permit["schema_version"], selected::AUTHORIZATION_SCHEMA);
    let address = |i: usize| {
        permit["nodes"][i]["api_address"]
            .as_str()
            .unwrap()
            .parse::<SocketAddr>()
            .unwrap()
    };
    let (api_address, proxy_address) = (address(0), address(1));
    assert!(api_address.ip().is_loopback() && proxy_address.ip().is_loopback());
    let api_listener = TcpListener::bind(api_address).unwrap();
    let proxy_listener = TcpListener::bind(proxy_address).unwrap();
    let init: Value =
        serde_json::from_slice(&fs::read(root.join("native-init-result.json")).unwrap()).unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    assert_eq!(artifacts.identity(), trust.genesis.proof);
    let fixture = GenesisParts {
        artifacts: artifacts.clone(),
        retained_plan: Some(retained_plan),
        genesis_bytes,
        trust,
        descriptor,
    };
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let rpc = signed::PublicRpc::new(blocks.clone());
    let mut operational = ApplicationGenesis::load_b10_swap_local(
        &helper,
        &engine,
        &blocks,
        id(&init["genesis_sha256"]),
        id(&permit["config_hash_hex"]),
        artifacts,
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    operational
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let genesis = Arc::new(operational);
    let initial = genesis.ledger().clone();
    assert_eq!(initial.height(), 0);
    let native_public = std::array::from_fn(|i| {
        let decision: Value = serde_json::from_slice(
            &fs::read(root.join(format!("genesis-signing/consensus-pop-{i}.request"))).unwrap(),
        )
        .unwrap();
        id(&decision["public"])
    });
    check_original_genesis_decisions(
        &root,
        &initial,
        &fixture,
        &native_public,
        fixture.retained_plan.as_ref().unwrap().config.finalizer,
    );
    let verifier = initial.replay_history_verifier(&blocks).unwrap();
    let writers = (0..4)
        .map(|i| {
            Arc::new(
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(&root, i),
                    initial.clone(),
                    limits(),
                    &verifier,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let selected = writers[0].snapshot().unwrap();
    for writer in &writers {
        let state = writer.snapshot().unwrap();
        assert_eq!(state.height(), 10);
        assert_eq!(state.state_hash(), selected.state_hash());
        assert_eq!(state.applied().len(), 0);
        assert_eq!(state.staking().unwrap().admission_permission_count(), 0);
        assert!(writer.financial_handover_status().unwrap().ready);
        assert!(!writer.status().unwrap().signing_halted);
        assert!(writer.checkpoint_record(10).unwrap().unwrap().committed);
        assert!(writer.checkpoint_record(11).unwrap().is_none());
    }
    // The producer authenticates its complete original private decisions and
    // exact public prefix; no public replay reconstructs private signing state.
    let driver = signed::Driver::with_b10_p5_continuation(
        &producer,
        &root.join("public"),
        Duration::from_secs(780),
    );
    let history = History {
        root,
        engine,
        helper,
        genesis,
        rpc,
        driver,
        writers,
    };
    println!(
        "B10_P5_H10_ORIGINAL_CONTINUATION_READY H1 H5 H10 reused; no native initialization or prefix signing repeated"
    );
    run_trace(
        history,
        fixture,
        initial,
        init,
        authorization,
        None,
        started,
        api_listener,
        proxy_listener,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one exact fresh owner-approved P5 primary and pinned normal roles"]
async fn genuine_swap_admission_and_signed_replay() {
    let started = Instant::now();
    WORK_END.set(started + Duration::from_secs(780)).unwrap();
    let root = PathBuf::from(std::env::var_os("CEC_B10_P5_AREA").expect("P5 primary"));
    assert_eq!(root, Path::new(selected::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let helper = PathBuf::from(std::env::var_os("CEC_B10_P5_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_P5_FIXTURE_BIN").unwrap());
    if matches!(
        std::env::var("CEC_B10_P5_CONTINUE").as_deref(),
        Ok("H10" | "H10P")
    ) {
        workload_preflight();
        continue_original_h10(root, helper, producer, started).await;
        return;
    }
    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let max_candidate = cec_nam::operation::MAX_CANDIDATE;
    let max_marker = 2 * max_candidate + cec_core::conditional::MAX_CERTIFICATE_BYTES + 24;
    workload_preflight();
    let continuing = match std::env::var("CEC_B10_P5_CONTINUE") {
        Ok(stage) => {
            assert_eq!(stage, "H0");
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid continuation stage"),
    };
    let (identities, native, finalizer, issuer, target_seed, successor, seed, owner, fixture) =
        if continuing {
            load_original_h0(&root)
        } else {
            retain_json(
                &root.join("EXECUTION-STARTED.json"),
                &json!({"schema":"cec-b10-p5-fresh-v1","runtime_seconds":900,"cleanup_seconds":120,"scope":"signed-offline component, not live consensus","helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"producer_sha256":hex::encode(Sha256::digest(fs::read(&producer).unwrap()))}),
            );
            retain_json(&root.join("EXECUTION-BOUNDS.json"), &workload_plan());
            for name in [
                "custody",
                "genesis-signing",
                "requests",
                "controls",
                "public",
            ] {
                private_dir(&root.join(name));
            }
            let custody = root.join("custody");
            let identities = (0..4)
                .map(|i| ProvisionedIdentity::provision(&config(&root, i).identity).unwrap())
                .collect::<Vec<_>>();
            let public: [_; 4] = std::array::from_fn(|i| identities[i].public_key());
            let native: [_; 4] = std::array::from_fn(|i| {
                SigningKey::from_bytes(&fresh(&custody, &format!("native-{i}.seed")))
            });
            let operators: [_; 4] = std::array::from_fn(|i| {
                SigningKey::from_bytes(&fresh(&custody, &format!("operator-{i}.seed")))
            });
            let finalizer = SigningKey::from_bytes(&fresh(&custody, "finalizer.seed"));
            let issuer = SigningKey::from_bytes(&fresh(&custody, "issuer.seed"));
            let target_seed = fresh(&custody, "target-owner.seed");
            let successor = SigningKey::from_bytes(&fresh(&custody, "unused-successor.seed"));
            let seed = zeroize::Zeroizing::new(fresh(&custody, "owner.seed"));
            fresh(&custody, "swap-claim.preimage");
            fresh(&custody, "swap-refund.preimage");
            let spend = crate::nam_spending_secret(&seed).unwrap();
            let bond = fresh_field(&custody, "bond.secret");
            let owner = FieldBytes::from_field(note::owner(spend.field()).unwrap());
            let keys = financial::OperationalEntryFixtureKeys {
                operators: &operators,
                finalizer: &finalizer,
                bond_secret: bond,
                network: fresh(&custody, "network.id"),
            };
            let artifacts = Arc::new(Artifacts::derive().unwrap());
            let mut sink = |purpose: &str,
                            public: [u8; 32],
                            message: &[u8],
                            signature: Option<&[u8]>| {
                let suffix = if signature.is_some() {
                    "response"
                } else {
                    "request"
                };
                if purpose.starts_with("transport-key-") && signature.is_none() {
                    retain(
                        &root.join(format!("genesis-signing/{purpose}.{suffix}")),
                        message,
                    );
                } else {
                    retain_json(
                        &root.join(format!("genesis-signing/{purpose}.{suffix}")),
                        &json!({"public":hex::encode(public),"message":hex::encode(message),"signature":signature.map(hex::encode)}),
                    );
                }
            };
            let target_owner = owner; // Four independent ordinary allocations for separate principal/fee inputs.
            let (mut fixture, plan) = financial::fixture_with_conditional_funding(
                &public,
                artifacts.clone(),
                &native,
                &keys,
                owner,
                target_owner,
                &mut sink,
            );
            let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
            descriptor["schema_version"] = json!(selected::DESCRIPTOR_SCHEMA);
            descriptor["staking"]["local_profile_hex"] = json!(hex::encode(selected::profile()));
            descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
            descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
            descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
            fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
            fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
            retain(&root.join("descriptor.json"), &fixture.descriptor);
            retain(&root.join("nam-genesis.bin"), &fixture.genesis_bytes);
            retain(&root.join("partition-plan.bin"), &plan.encode().unwrap());
            retain_json(
                &root.join("initialization-trust.json"),
                &json!({
                    "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),
                    "proof":hex::encode(fixture.trust.genesis.proof),
                    "policy":hex::encode(fixture.trust.genesis.policy),
                    "descriptor":hex::encode(fixture.trust.descriptor)
                }),
            );
            (
                identities,
                native,
                finalizer,
                issuer,
                target_seed,
                successor,
                seed,
                owner,
                GenesisParts::from(fixture),
            )
        };
    let artifacts = fixture.artifacts.clone();
    let initial = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &fixture.descriptor,
        &fixture.genesis_bytes,
        &fixture.trust,
    )
    .unwrap();
    assert_eq!(
        initial.staking().unwrap().config().epoch_blocks(),
        selected::EPOCH_BLOCKS
    );
    if continuing {
        check_original_genesis_decisions(
            &root,
            &initial,
            &fixture,
            &std::array::from_fn(|i| native[i].verifying_key().to_bytes()),
            finalizer.verifying_key().to_bytes(),
        );
    }
    let checked_genesis = initial.descriptor().nam_genesis();
    let entitlement_count = checked_genesis.partition().entitlements().len();
    let pool_count = checked_genesis.partition().pools().len();
    let prepaid_claim_slots = 8 * entitlement_count + 16 * pool_count;
    assert_eq!(entitlement_count, 4);
    assert_eq!(pool_count, 4);
    assert_eq!(
        initial.staking().unwrap().native_completion_reserve(),
        prepaid_claim_slots
    );
    // Four funding inputs, at most fourteen protected/ordinary output slots,
    // and two seven-note resolution promises remain separate from genesis96.

    assert!(max_marker <= initial.descriptor().limits().max_checkpoint_bytes);
    assert_eq!(selected::MAX_ORIGINALS, 12);
    assert_eq!(selected::MAX_ADMISSION_MARKERS, 8);
    assert_eq!(selected::BLOCK_INTERVAL_MS, 12000);
    assert!(max_candidate <= initial.descriptor().limits().max_transaction_bytes);
    // The complete actual contextual entry is checked against the unchanged
    // frame ceiling before native signing; grammar ceilings are not a promise
    // to fit two worst-case standalone candidates in a single native frame.
    let claimant_owner = crate::nam_owner_from_seed(&target_seed).unwrap();
    assert_ne!(claimant_owner, owner.bytes());
    let authorization = cec_core::cj::encode(&json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":selected::RUN_ROOT,"local_profile_hex":hex::encode(selected::profile()),
        "network_id_hex":hex::encode(initial.descriptor().network_id()),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),
        "proof_profile_id_hex":hex::encode(initial.descriptor().profile_id()),"genesis_artifact_hex":hex::encode(checked_genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(initial.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),"owner_root":root.join("owner").to_str().unwrap(),"owner_key_hex":hex::encode(owner.bytes()),"claimant_root":root.join("claimant").to_str().unwrap(),"claimant_key_hex":hex::encode(claimant_owner),"nodes":[{"api_address":api_address.to_string()},{"api_address":proxy_address.to_string()}]})).unwrap();
    retain(&root.join("authorization.json"), &authorization);
    let mut authorized = initial.clone();
    authorized
        .authorize_dpos_b10_swap_local(&authorization)
        .unwrap();
    let mut crossed: Value = serde_json::from_slice(&authorization).unwrap();
    crossed["schema_version"] = json!(cec_core::pndr_dpos_b10_p2_binding::AUTHORIZATION_SCHEMA);
    assert!(
        initial
            .clone()
            .authorize_dpos_b10_swap_local(&cec_core::cj::encode(&crossed).unwrap())
            .is_err()
    );
    assert!(
        initial
            .clone()
            .authorize_dpos_b10_swap_local(b"{}")
            .is_err()
    );
    for (field, value) in [
        (
            "schema_version",
            cec_core::pndr_dpos_b10_p3_binding::AUTHORIZATION_SCHEMA.to_owned(),
        ),
        (
            "run_root",
            cec_core::pndr_dpos_b10_p3_binding::RUN_ROOT.to_owned(),
        ),
        (
            "local_profile_hex",
            hex::encode(cec_core::pndr_dpos_b10_p3_binding::profile()),
        ),
        (
            "owner_root",
            Path::new(cec_core::pndr_dpos_b10_p3_binding::RUN_ROOT)
                .join("owner")
                .to_str()
                .unwrap()
                .to_owned(),
        ),
    ] {
        let mut wrong: Value = serde_json::from_slice(&authorization).unwrap();
        wrong[field] = json!(value);
        assert!(
            initial
                .clone()
                .authorize_dpos_b10_swap_local(&cec_core::cj::encode(&wrong).unwrap())
                .is_err()
        );
    }

    for (field, value) in [
        (
            "schema_version",
            cec_core::pndr_dpos_b10_p4_binding::AUTHORIZATION_SCHEMA.to_owned(),
        ),
        (
            "run_root",
            cec_core::pndr_dpos_b10_p4_binding::RUN_ROOT.to_owned(),
        ),
        (
            "local_profile_hex",
            hex::encode(cec_core::pndr_dpos_b10_p4_binding::profile()),
        ),
        (
            "claimant_root",
            root.join("owner").to_str().unwrap().to_owned(),
        ),
        ("claimant_key_hex", hex::encode(owner.bytes())),
        ("claimant_key_hex", hex::encode([0; 32])),
    ] {
        let mut wrong: Value = serde_json::from_slice(&authorization).unwrap();
        wrong[field] = json!(value);
        assert!(
            initial
                .clone()
                .authorize_dpos_b10_swap_local(&cec_core::cj::encode(&wrong).unwrap())
                .is_err()
        );
    }
    let mut driver = signed::Driver::with_retained_timeout(
        &producer,
        &root.join("public"),
        Duration::from_secs(780),
    );
    let initial_powers = powers(&initial, 1);
    let validators = native.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),"power":initial_powers.iter().find(|p| p.consensus == key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let app_state = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: initial.context().config,
    };
    let init = driver.call(json!({"op":"init","chain_id":initial.chain_id(),"app_state_hex":hex::encode(app_state.encode().unwrap()),"app_hash_hex":hex::encode(initial.state_hash()),
        "validators":validators,"successor_seed_hex":hex::encode(successor.to_bytes())}));
    retain_json(&root.join("native-init-result.json"), &init);
    private_dir(&root.join("engine"));
    private_dir(&root.join("engine/config"));
    let engine = root.join("engine/config/genesis.json");
    retain(
        &engine,
        &fs::read(root.join("public/engine-genesis.json")).unwrap(),
    );
    let rpc = signed::PublicRpc::new(root.join("public/blocks"));
    // The offline verifier remains separately selected for signed replay;
    // actual ABCI callbacks use only the pinned local signed-history RPC.
    let mut operational_genesis = ApplicationGenesis::load_b10_swap_local(
        &helper,
        &engine,
        &root.join("public/blocks"),
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    operational_genesis
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let genesis = Arc::new(operational_genesis);
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            Arc::new(
                DurableWriter::create_nam_with_limits(
                    config(&root, i),
                    identity,
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap(),
            )
        })
        .collect();
    let mut history = History {
        root: root.clone(),
        engine,
        helper,
        genesis: genesis.clone(),
        rpc,
        driver,
        writers,
    };
    assert!(
        history
            .writers
            .iter()
            .all(|writer| writer.financial_handover_status().unwrap().ready)
    );
    for (i, writer) in history.writers.iter().enumerate() {
        let status = writer.financial_handover_status().unwrap();
        let native = writer.status().unwrap();
        assert!(
            native.reserve_count
                + prepaid_claim_slots as u64
                + 4 * cec_nam::operation::MAX_OUTPUTS as u64
                + 2 * cec_nam::operation::MAX_OUTPUTS as u64
                <= native.reserve_budget
        );
        assert!(
            status
                .reserved_journal_bytes
                .checked_add(16 * 1024 * 1024)
                .unwrap()
                <= status.max_journal_bytes
        );
        retain_json(
            &root.join(format!("writer-v{i}-completion-headroom.json")),
            &json!({
                "reserved_completion_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes,
                "anticipated_write_bound_bytes":16 * 1024 * 1024,"remaining_handovers":status.remaining_handovers
            }),
        );
    }

    for _ in 1..=10 {
        history.advance(vec![], false);
        finish_handover(&history);
    }
    println!("B10_P5_BASIC_GATES_PASS H1 H5 H10");
    run_trace(
        history,
        fixture,
        initial,
        init,
        authorization,
        Some(FreshOwnerCustody {
            seed: *seed,
            finalizer,
            issuer,
            claimant_seed: target_seed,
        }),
        started,
        api_listener,
        proxy_listener,
    )
    .await;
}

async fn cluster(history: &History, queue: &SubmissionQueue) -> ComponentCluster {
    let transports = (0..4)
        .map(|i| {
            fs::read(
                history
                    .root
                    .join(format!("genesis-signing/transport-key-{i}.request")),
            )
            .unwrap()
        })
        .collect();
    let engines = (0..4)
        .map(|_| cec_node::engine::Engine {
            address: queue.address,
            max_response: 1024,
            expected_chain_id: history.genesis.ledger().chain_id(),
            expected_node_id: "component-broadcast-queue".into(),
        })
        .collect();
    ComponentCluster::new(
        history.writers.clone(),
        history.genesis.clone(),
        transports,
        engines,
        (0..4).map(|i| config(&history.root, i).database).collect(),
    )
    .await
}
async fn api(node: Arc<Node>, request: cec_api::Request) -> cec_api::Response {
    let cec_api::http::ServerResponse::Json(response) = node.api(request, None).await else {
        panic!("expected JSON")
    };
    response
}

fn native_statement(raw: &[u8]) -> cec_nam::swap::Statement {
    let c = Candidate::decode(raw).unwrap();
    let Kind::Swap { statement } = c.body.kind else {
        panic!("native swap");
    };
    cec_nam::swap::Statement::decode(&statement).unwrap()
}
fn advance_owner(owner: &mut caller::Caller, history: &History, height: u64) {
    let blocks = history.root.join("public/blocks");
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&history.genesis, &paths, height);
    assert_owner_head(owner, history, height);
}
fn assert_owner_head(owner: &mut caller::Caller, history: &History, height: u64) {
    let native = history.writers[0].snapshot().unwrap();
    assert_eq!(
        native.height(),
        height,
        "native owner advancement coordinate"
    );
    assert_eq!(
        owner.view.height(),
        height,
        "actual verified owner replay coordinate"
    );
    assert_eq!(
        owner.view.state_hash(),
        native.state_hash(),
        "owner/native authenticated state join"
    );
    assert_eq!(
        owner.view.consensus_time(),
        native.block_context().time,
        "owner/native prior committed clock join"
    );
    let actual = owner
        .view
        .consensus_time()
        .expect("authenticated owner timestamp");
    let expected = 100 + selected::BLOCK_INTERVAL_MS / 1000 * (height - 1);
    assert_eq!(
        (actual.seconds, actual.nanos),
        (expected as i64, 123),
        "signed H timestamp coordinate"
    );
    owner.now = u64::try_from(actual.seconds).unwrap();
}
async fn collect_entry(history: &History, raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    work_budget();
    let queue = SubmissionQueue::new();
    let connected = cluster(history, &queue).await;
    component_fixture::collect(connected.nodes[0].clone(), raw.to_vec())
        .await
        .unwrap();
    let tx = Candidate::decode(raw).unwrap().identity().unwrap();
    let status = api(
        connected.nodes[0].clone(),
        cec_api::Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
    )
    .await;
    assert!(status.ok, "normal original query: {status:?}");
    let receipt = cec_api::decode(
        status.data.as_ref().unwrap()["receipt_b64"]
            .as_str()
            .unwrap(),
        131072,
    )
    .unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &receipt).unwrap();
    assert!(queue.entries.lock().unwrap().contains(&entry));
    connected.shutdown().await.unwrap();
    (receipt, entry)
}
/// API acceptance queues work; the normal admitted-lease collector then queues
/// the exact permission marker while refusing private Reserve before Commit.
/// Claim callers must cross the owner disclosure gate before entering here.
async fn queue_marker(history: &History, raw: &[u8]) -> Vec<u8> {
    work_budget();
    marker_refusals(history, raw);
    let candidate = Candidate::decode(raw).unwrap();
    let tx = candidate.identity().unwrap();
    let expected = cec_ledger::admission::encode(raw).unwrap();
    let queue = SubmissionQueue::new();
    let connected = cluster(history, &queue).await;
    let before = history
        .writers
        .iter()
        .map(|w| {
            (
                w.status().unwrap(),
                w.snapshot().unwrap().state_hash(),
                w.historical_payment_duties(tx).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let accepted = api(
        connected.nodes[0].clone(),
        cec_api::Request::SubmitPayment {
            payment_b64: cec_api::encode(raw),
        },
    )
    .await;
    assert!(accepted.ok, "normal API acceptance: {accepted:?}");
    assert_eq!(accepted.data.as_ref().unwrap()["status"], "PENDING_UNKNOWN");
    let (dispatched, result) = component_fixture::collect_next_admitted(connected.nodes[0].clone())
        .await
        .unwrap();
    assert_eq!(dispatched, tx);
    // The existing bounded collector exhausts three unchanged NotReady rounds
    // as Unavailable; do not relabel its outer result as a successful Reserve.
    assert_eq!(result, Err(cec_api::Code::Unavailable));
    let queued = queue.entries.lock().unwrap().clone();
    assert_eq!(queued.len(), 3);
    assert!(queued.iter().all(|entry| entry == &expected));
    for ((writer, node), (status, hash, duties)) in
        history.writers.iter().zip(&connected.nodes).zip(before)
    {
        assert!(!writer.reservation_admitted(raw).unwrap());
        assert_eq!(
            component_fixture::peer_vote(node, raw, None).await,
            Err(cec_api::Code::NotReady)
        );
        assert_eq!(writer.status().unwrap(), status);
        assert_eq!(writer.snapshot().unwrap().state_hash(), hash);
        assert_eq!(writer.historical_payment_duties(tx).unwrap(), duties);
        assert!(!duties.has_duty());
        assert!(
            writer
                .artifacts(cec_store::ArtifactKind::Receipt, tx, 1)
                .unwrap()
                .is_empty()
        );
    }
    retain_json(
        &history.root.join(format!(
            "requests/marker-H{}.api.json",
            history.writers[0].snapshot().unwrap().height() + 1
        )),
        &json!({"candidate":hex::encode(tx),"api_status":"PENDING_UNKNOWN","collector_result":"UNAVAILABLE",
            "reserve_peer_result":"NOT_READY","queued_exact_marker_copies":queued.len(),"permission_committed":false,
            "new_private_duty":false,"native_effect":false}),
    );
    connected.shutdown().await.unwrap();
    queued.into_iter().next().unwrap()
}

/// Mutations of saved public bytes are refusal controls, never newly approved
/// originals. The same proof/context checks own all native branches.
fn marker_refusals(history: &History, raw: &[u8]) {
    let ledger = history.writers[0].snapshot().unwrap();
    let hash = ledger.state_hash();
    let original = Candidate::decode(raw).unwrap();
    let verifier = crate::wallet_v2::native_verifier(ledger.descriptor()).unwrap();
    verifier.verify(raw).unwrap();
    let marker = cec_ledger::admission::encode(raw).unwrap();
    ledger
        .validate_checkpoint_entry(&NativeCrypto::new(), &marker)
        .unwrap();
    let mut malformed = marker;
    malformed.push(0);
    assert!(
        ledger
            .validate_checkpoint_entry(&NativeCrypto::new(), &malformed)
            .is_err()
    );
    for mutation in 0..3 {
        let mut changed = original.clone();
        match mutation {
            0 => changed.proof[0] ^= 1,
            1 => {
                changed.body.context.bootstrap[0] ^= 1;
                let mut statement = native_statement(raw);
                statement.context = changed.body.context.identity();
                changed.body.kind = Kind::Swap {
                    statement: statement.encode().unwrap(),
                };
            }
            _ => {
                let AdmissionPolicy::ThroughHeight(d) = changed.body.admission else {
                    panic!("finite original");
                };
                changed.body.admission = AdmissionPolicy::ThroughHeight(d + 1);
            }
        }
        let changed = changed.encode().unwrap();
        assert!(verifier.verify(&changed).is_err());
        assert!(
            ledger
                .validate_checkpoint_entry(
                    &NativeCrypto::new(),
                    &cec_ledger::admission::encode(&changed).unwrap()
                )
                .is_err()
        );
    }
    assert_eq!(ledger.state_hash(), hash);
}

fn retain_prepared(root: &Path, label: &str, prepared: &caller::Prepared) {
    retain(
        &root.join(format!("requests/{label}.candidate")),
        &prepared.bytes,
    );
    assert_eq!(prepared.tx, prepared.candidate().identity().unwrap());
}

async fn run_trace(
    mut history: History,
    fixture: GenesisParts,
    initial: Ledger,
    init: Value,
    authorization: Vec<u8>,
    fresh_owner: Option<FreshOwnerCustody>,
    started: Instant,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
) {
    let prepared = std::env::var("CEC_B10_P5_CONTINUE").as_deref() == Ok("H10P");
    assert!(!prepared || fresh_owner.is_none());
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = started + Duration::from_secs(780);
    let roles: Value = serde_json::from_slice(
        &fs::read(root.parent().unwrap().join("worker-roles.json")).unwrap(),
    )
    .unwrap();
    let workers = caller::Workers {
        fixture: role(&roles["pndr-nd1-fixture"]),
        contact: role(&roles["pndr-contact-history-worker"]),
        seal: role(&roles["pndr-nd1-seal-worker"]),
        open: role(&roles["pndr-nd1-worker"]),
    };
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    let (mut funder, mut claimant) = if let Some(custody) = fresh_owner {
        let funder = caller::Caller::create(
            &root.join("owner"),
            &genesis,
            &paths,
            workers.clone(),
            custody.seed,
            custody.finalizer.to_bytes(),
            custody.issuer.to_bytes(),
            10,
            208,
            86400,
        );
        let claimant = caller::Caller::create(
            &root.join("claimant"),
            &genesis,
            &paths,
            workers,
            custody.claimant_seed,
            custody.finalizer.to_bytes(),
            custody.issuer.to_bytes(),
            10,
            208,
            86400,
        );
        (funder, claimant)
    } else {
        assert!(matches!(
            std::env::var("CEC_B10_P5_CONTINUE").as_deref(),
            Ok("H10" | "H10P")
        ));
        let mut funder = caller::Caller::open(&root.join("owner"), &genesis, workers.clone(), 208);
        let mut claimant = caller::Caller::open(&root.join("claimant"), &genesis, workers, 208);
        for (index, owner) in [&mut funder, &mut claimant].into_iter().enumerate() {
            assert_eq!(owner.view.height(), 10);
            let metadata = owner.wallet.store.metadata().unwrap();
            let originals = if prepared && index == 0 { 2 } else { 0 };
            assert_eq!(
                (metadata.intent_count, metadata.operation_count),
                (originals, originals)
            );
            assert_eq!(
                owner.wallet.store.swap_trade_ids().unwrap().len(),
                originals as usize
            );
            for command in [[3; 16], [4; 16]] {
                assert!(
                    owner
                        .wallet
                        .store
                        .pndr_workflow_operation(&command)
                        .unwrap()
                        .is_none()
                );
            }
            if !prepared || index == 1 {
                for command in [[1; 16], [2; 16]] {
                    assert!(
                        owner
                            .wallet
                            .store
                            .pndr_workflow_operation(&command)
                            .unwrap()
                            .is_none()
                    );
                }
            }
        }
        (funder, claimant)
    };
    assert_owner_head(&mut funder, &history, 10);
    assert_owner_head(&mut claimant, &history, 10);
    // Invocation03 selects these prospective unsigned trade terms before the
    // first SignedOffer/approval/proof. Earlier scope/failure records and all
    // native H1..10 signatures remain untouched.
    let timing_record = root
        .parent()
        .unwrap()
        .join("invocation-03/swap-timing-plan.json");
    assert!(timing_record.parent().unwrap().is_dir());
    if prepared {
        assert!(timing_record.is_file());
    }
    retain_json(
        &timing_record,
        &json!({
        "schema":"cec-b10-p5-prospective-swap-timing-v1","invocation":"03","selected_before_first_swap_signature":true,
        "prior_signed_native_height":10,"prior_native_seconds":208,"native_history_unchanged":true,
        "block_interval_seconds":12,"funding_admission_deadline":11,
        "claim_first_release_height":12,"claim_first_release_seconds":232,"claim_admission_deadline":13,
        "claim_marker_and_partial_reserve_height":13,"empty_pending_height":14,"handover_heights":[15,16],
        "late_writer_height":17,"claim_settlement_height":18,"refund_admission_deadline":17,"refund_settlement_height":19,
        "native_claim_budget_seconds":13,"external_refund_seconds":256,"native_refund_seconds":280,
        "quote_and_new_exposure_before_seconds":251,"reveal_before_seconds":252,
        "earliest_native_seconds":278,"new_exposure_budget_finish_seconds":274,"budget_slack_seconds":4,
        "signed_component_claim_settlement_seconds":304,"signed_component_refund_settlement_seconds":316,
        "F":20,"signed_F_plus_1":21,"roster_F_plus_2":22,
        "scope":"prospective native-only component timing; no external finality or wall-clock assurance",
        "supersedes_unsigned_timing_only":true,"prior_bounds_and_failures_preserved":true}),
    );
    let claim_preimage: [u8; 32] = fs::read(root.join("custody/swap-claim.preimage"))
        .unwrap()
        .try_into()
        .unwrap();
    let refund_preimage: [u8; 32] = fs::read(root.join("custody/swap-refund.preimage"))
        .unwrap()
        .try_into()
        .unwrap();
    let (fund_claim, fund_refund) = if prepared {
        let finite = funder.lookup_p5_swap([1; 16]);
        let noexp = funder.lookup_p5_swap([2; 16]);
        for (label, original, policy) in [
            ("claim-funding", &finite, AdmissionPolicy::ThroughHeight(11)),
            ("refund-funding", &noexp, AdmissionPolicy::NoExpiration),
        ] {
            assert_eq!(
                fs::read(root.join(format!("requests/{label}.candidate"))).unwrap(),
                original.bytes
            );
            assert_eq!(original.candidate().body.admission, policy);
            assert!(native_statement(&original.bytes).branch == cec_nam::swap::Branch::Funding);
            assert_eq!(original.candidate().body.root.bytes(), funder.view.root());
            assert_eq!(original.candidate().body.fee, 2);
            assert!(
                funder
                    .wallet
                    .store
                    .pndr_frames(&original.native)
                    .unwrap()
                    .is_some()
            );
            assert_owner_unknown(&mut funder, original);
        }
        (finite, noexp)
    } else {
        let fund_claim = funder.prepare_p5_fund(
            [1; 16],
            &mut claimant,
            80,
            claim_preimage,
            280,
            WalletAdmissionPolicy::ThroughHeight(11),
            deadline,
        );
        let fund_refund = funder.prepare_p5_fund(
            [2; 16],
            &mut claimant,
            80,
            refund_preimage,
            280,
            WalletAdmissionPolicy::NoExpiration,
            deadline,
        );
        (fund_claim, fund_refund)
    };
    for (label, p) in [
        ("claim-funding", &fund_claim),
        ("refund-funding", &fund_refund),
    ] {
        retain_prepared(&root, label, p);
    }
    assert_ne!(fund_claim.trade, fund_refund.trade);
    assert!(
        native_statement(&fund_claim.bytes).escrow != native_statement(&fund_refund.bytes).escrow
    );
    expired_control(&history, &mut funder, &fund_claim, "expired-funding").await;
    let released = funder
        .release_p5_swap([1; 16], |bytes| Ok(bytes.to_vec()))
        .unwrap();
    assert_eq!(released, fund_claim.bytes);
    let before = history.writers[0].snapshot().unwrap();
    let marker = queue_marker(&history, &released).await;
    advance(&mut history, vec![marker], true);
    let admitted = history.writers[0].snapshot().unwrap();
    marker_only(&before, &admitted);
    assert_eq!(
        admitted
            .staking()
            .unwrap()
            .admission_permission(&fund_claim.tx)
            .unwrap(),
        Some(11)
    );
    assert_eq!(
        admitted
            .staking()
            .unwrap()
            .admission_permission(&fund_refund.tx)
            .unwrap(),
        None
    );
    let (_, first) = collect_entry(&history, &fund_claim.bytes).await;
    let released_noexp = funder
        .release_p5_swap([2; 16], |bytes| Ok(bytes.to_vec()))
        .unwrap();
    assert_eq!(released_noexp, fund_refund.bytes);
    let (_, second) = collect_entry(&history, &released_noexp).await;
    advance(&mut history, vec![first, second], false);
    advance_owner(&mut funder, &history, 12);
    advance_owner(&mut claimant, &history, 12);
    claimant.import_p5_funding(&mut funder, &fund_claim);
    assert_eq!((claimant.view.height(), claimant.now), (12, 232));
    let early_refund = early_refund_control(&history, &mut funder, &fund_claim);
    let claim = claimant.prepare_p5_resolution(
        [3; 16],
        fund_claim.trade,
        true,
        Some(claim_preimage),
        WalletAdmissionPolicy::ThroughHeight(13),
        deadline,
    );
    retain_prepared(&root, "claim", &claim);
    assert_eq!(claim.candidate().body.fee, 0);
    let exposed = claimant
        .release_p5_swap([3; 16], |bytes| Ok(bytes.to_vec()))
        .unwrap();
    assert_eq!(exposed, claim.bytes);
    assert!(
        claimant
            .wallet
            .store
            .swap_admission_exposed(claim.native)
            .unwrap()
    );
    expired_control(&history, &mut claimant, &claim, "expired-claim").await;
    let before = history.writers[0].snapshot().unwrap();
    let marker = queue_marker(&history, &exposed).await;
    advance(&mut history, vec![marker], true);
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    assert_eq!(history.writers[0].snapshot().unwrap().height(), 13);
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let partial = component_fixture::peer_vote(&connected.nodes[0], &claim.bytes, None)
        .await
        .unwrap();
    retain(
        &root.join("requests/claim.partial-v0.vote"),
        &partial.encode(),
    );
    assert!(
        !history.writers[1]
            .historical_payment_duties(claim.tx)
            .unwrap()
            .local_reservation
    );
    connected.shutdown().await.unwrap();
    drop(queue);
    history.reopen(0);
    let original = history.writers[0]
        .historical_payment_duties(claim.tx)
        .unwrap();
    assert!(original.local_reservation);
    advance(&mut history, vec![], false); // H14: equality-admitted original remains pending after D13.
    advance(&mut history, vec![], false); // H15 handover seals old reports.
    advance(&mut history, vec![], false); // H16 completes old/target authority cut.
    advance_owner(&mut funder, &history, 16);
    let refund = funder.prepare_p5_resolution(
        [4; 16],
        fund_refund.trade,
        false,
        None,
        WalletAdmissionPolicy::ThroughHeight(17),
        deadline,
    );
    retain_prepared(&root, "refund", &refund);
    assert_eq!(refund.candidate().body.fee, 0);
    let prior = history.writers[0].snapshot().unwrap();
    assert!(!prior.block_context().time.unwrap().before_second(280));
    prior
        .verify_payment_admission(&NativeCrypto::new(), &refund.bytes)
        .unwrap();
    prior
        .verify_payment_admission(&NativeCrypto::new(), &early_refund)
        .unwrap();
    expired_control(&history, &mut funder, &refund, "expired-refund").await;
    let released = funder
        .release_p5_swap([4; 16], |bytes| Ok(bytes.to_vec()))
        .unwrap();
    let before = history.writers[0].snapshot().unwrap();
    let marker = queue_marker(&history, &released).await;
    advance(&mut history, vec![marker], true);
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    claimant = claimant.reopen(&genesis);
    claim.assert_same(&claimant.lookup_p5_swap([3; 16]));
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let late = component_fixture::peer_vote(&connected.nodes[1], &claim.bytes, None)
        .await
        .unwrap();
    assert_eq!(late.tx, partial.tx);
    assert!(
        history.writers[1]
            .historical_payment_duties(claim.tx)
            .unwrap()
            .local_reservation
    );
    retain(&root.join("requests/claim.late-v1.vote"), &late.encode());
    component_fixture::collect(connected.nodes[1].clone(), claim.bytes.clone())
        .await
        .unwrap();
    let address = api_listener.local_addr().unwrap();
    drop(api_listener);
    let serving = connected.nodes[1].clone();
    let server = cec_api::http::serve(address, 2 * 1024 * 1024, 4, move |r, a| {
        let node = serving.clone();
        async move { node.api(r, a).await }
    })
    .await
    .unwrap();
    let cut = ReplyCut::new(proxy_listener, server.address);
    cut.armed.store(true, Ordering::Release);
    let address = cut.address;
    advance_owner(&mut claimant, &history, 17);
    assert_owner_unknown(&mut claimant, &claim);
    let (returned_owner, lost) = tokio::task::spawn_blocking(move || {
        let response = claimant.release_p5_swap([3; 16], |bytes| {
            cec_api::http::post_blocking(
                address,
                &cec_api::Request::SubmitPayment {
                    payment_b64: cec_api::encode(bytes),
                },
                2 * 1024 * 1024,
                Duration::from_secs(30),
            )
            .map_err(|_| crate::WalletError::Io)
        });
        (claimant, response)
    })
    .await
    .unwrap();
    claimant = returned_owner;
    assert!(lost.is_err());
    assert_owner_unknown(&mut claimant, &claim);
    let actual = cut.lost.lock().unwrap().take().unwrap();
    assert!(actual.ok, "withheld real successful response: {actual:?}");
    retain_json(
        &root.join("requests/claim.withheld-response.json"),
        &serde_json::to_value(actual).unwrap(),
    );
    claimant = claimant.reopen(&genesis);
    claim.assert_same(&claimant.lookup_p5_swap([3; 16]));
    assert_owner_unknown(&mut claimant, &claim);
    let query = api(
        connected.nodes[1].clone(),
        cec_api::Request::GetPaymentStatus {
            tx_id_hex: hex::encode(claim.tx),
        },
    )
    .await;
    assert!(query.ok);
    retain_json(
        &root.join("requests/claim.original-query.json"),
        &serde_json::to_value(&query).unwrap(),
    );
    claim.assert_same(&claimant.continue_p5_swap([3; 16]));
    let claim_receipt = cec_api::decode(
        query.data.as_ref().unwrap()["receipt_b64"]
            .as_str()
            .unwrap(),
        131072,
    )
    .unwrap();
    let continue_address = server.address;
    let (returned_owner, continued) = tokio::task::spawn_blocking(move || {
        let result = claimant.release_p5_swap([3; 16], |bytes| {
            cec_api::http::post_blocking(
                continue_address,
                &cec_api::Request::SubmitPayment {
                    payment_b64: cec_api::encode(bytes),
                },
                2 * 1024 * 1024,
                Duration::from_secs(30),
            )
            .map_err(|_| crate::WalletError::Io)
        });
        (claimant, result)
    })
    .await
    .unwrap();
    claimant = returned_owner;
    assert!(continued.unwrap().ok);
    claim.assert_same(&claimant.lookup_p5_swap([3; 16]));
    let reconciled = api(
        connected.nodes[1].clone(),
        cec_api::Request::GetPaymentStatus {
            tx_id_hex: hex::encode(claim.tx),
        },
    )
    .await;
    assert_eq!(
        reconciled.data.as_ref().unwrap()["receipt_b64"],
        query.data.as_ref().unwrap()["receipt_b64"]
    );
    let mut claim_entry = vec![];
    put_bytes(&mut claim_entry, &claim_receipt).unwrap();
    server.shutdown().await;
    drop(cut);
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![claim_entry], false); // H18, same finite Claim after D.
    let consumed = history.writers[0].snapshot().unwrap();
    assert!(matches!(
        consumed.verify_payment_admission(&NativeCrypto::new(), &early_refund),
        Err(LedgerError::Spent)
    ));
    let (_, refund_entry) = collect_entry(&history, &refund.bytes).await;
    advance(&mut history, vec![refund_entry], false); // H19, real mature Refund.
    advance(&mut history, vec![], false); // Named F20.
    finish_trace(
        &mut history,
        &initial,
        &init,
        &authorization,
        &fixture,
        &claim,
        &refund,
        &mut claimant,
        &mut funder,
        started,
    )
    .await;
}

/// Independent, prospectively approved negative identity. Reuse the immutable
/// already selected plan and exact current-root witnesses; never overwrite the owner's retained proof,
/// unlock its inputs or issue a second private financial request.
fn control_proof(
    owner: &mut caller::Caller,
    prepared: &caller::Prepared,
    policy: AdmissionPolicy,
) -> Vec<u8> {
    let saved = owner
        .wallet
        .store
        .pndr_send_request(&prepared.native)
        .unwrap()
        .unwrap();
    let plan = saved.swap.unwrap();
    let draft = owner.wallet.store.intent_data(&prepared.native).unwrap();
    let trade = owner.wallet.store.swap_trade(&plan.trade).unwrap();
    let (_, escrow) = trade.restore(&trade.native, trade.owner).unwrap();
    assert_eq!(draft.anchor, owner.view.root());
    assert_eq!(draft.anchor, prepared.candidate().body.root.bytes());
    assert!(
        matches!(owner.wallet.store.intent_state(&prepared.native).unwrap(),
        Some(crate::wallet_store::IntentState::Proved {tx}) if tx==prepared.tx)
    );
    let secret = owner.wallet.nam_secret().unwrap();
    let mut inputs = vec![];
    for nf in &draft.inputs {
        let note = owner.wallet.store.nam_note(nf).unwrap().unwrap();
        let opening = note.opening().unwrap();
        assert_eq!(
            owner.view.commitment(note.position).unwrap(),
            note.commitment
        );
        assert_eq!(opening.commitment().unwrap().bytes(), note.commitment);
        assert_eq!(opening.nullifier(secret.field()).unwrap().bytes(), *nf);
        assert!(owner.view.spend(nf).unwrap().is_none());
        assert_eq!(
            owner.wallet.store.lock_data(nf).unwrap().unwrap().original,
            prepared.tx
        );
        let membership = owner.view.nam_witness(note.position).unwrap();
        assert_eq!(
            membership.root(opening.commitment().unwrap()).bytes(),
            draft.anchor
        );
        inputs
            .push(cec_nam::proof::SpendWitness::new(opening, secret.field(), membership).unwrap());
    }
    let artifacts =
        cec_nam::swap::Artifacts::shared(owner.view.network_descriptor().nam_artifacts()).unwrap();
    let prover = cec_nam::swap::Prover::new(artifacts).unwrap();
    let candidate = if plan.branch().unwrap() == cec_nam::swap::Branch::Funding {
        let principal = inputs.remove(plan.principal_input.unwrap() as usize);
        prover
            .fund(
                policy,
                &escrow,
                principal,
                inputs,
                plan.principal_change_opening().unwrap(),
                &plan.fee_change_openings().unwrap(),
                plan.fee,
            )
            .unwrap()
    } else {
        prover
            .resolve(
                policy,
                &escrow,
                plan.branch().unwrap(),
                plan.membership().unwrap(),
                inputs,
                &plan.payout_opening().unwrap().unwrap(),
                &plan.fee_change_openings().unwrap(),
                plan.fee,
                plan.preimage,
            )
            .unwrap()
    };
    candidate.encode().unwrap()
}
async fn expired_control(
    history: &History,
    owner: &mut caller::Caller,
    prepared: &caller::Prepared,
    label: &str,
) {
    work_budget();
    let ledger = history.writers[0].snapshot().unwrap();
    let cutoff = ledger.height() - 1;
    retain_json(
        &history.root.join(format!("controls/{label}.approval.json")),
        &json!({
        "schema":"cec-b10-p5-independent-expired-control-v1","branch":native_statement(&prepared.bytes).branch as u8,
        "admission":{"through_height":cutoff},"original_selected_before_proof":true,
        "does_not_replace":hex::encode(prepared.tx),"financial_dispatch_authorized":false}),
    );
    let raw = control_proof(owner, prepared, AdmissionPolicy::ThroughHeight(cutoff));
    retain(
        &history.root.join(format!("controls/{label}.candidate")),
        &raw,
    );
    let candidate = Candidate::decode(&raw).unwrap();
    let tx = candidate.identity().unwrap();
    assert_ne!(tx, prepared.tx);
    ledger
        .verify_payment_admission(&NativeCrypto::new(), &raw)
        .unwrap();
    assert!(matches!(
        ledger.require_reservation_admission(&candidate),
        Err(LedgerError::AdmissionExpired)
    ));
    assert!(matches!(
        ledger.validate_checkpoint_entry(
            &NativeCrypto::new(),
            &cec_ledger::admission::encode(&raw).unwrap()
        ),
        Err(LedgerError::AdmissionExpired)
    ));
    let queue = SubmissionQueue::new();
    let connected = cluster(history, &queue).await;
    let before = history
        .writers
        .iter()
        .map(|writer| writer.status().unwrap())
        .collect::<Vec<_>>();
    for (writer, node) in history.writers.iter().zip(&connected.nodes) {
        assert!(matches!(
            writer.reserve(&raw),
            Err(cec_store::StoreError::Ledger(LedgerError::AdmissionExpired))
        ));
        assert_eq!(
            component_fixture::peer_vote(node, &raw, None).await,
            Err(cec_api::Code::InvalidAuthorization)
        );
    }
    // Supported current Submit API, followed by its actual admitted lease.
    // The unselected Transfer-only ReservePayment route proves no Swap guard.
    let accepted = api(
        connected.nodes[0].clone(),
        cec_api::Request::SubmitPayment {
            payment_b64: cec_api::encode(&raw),
        },
    )
    .await;
    assert!(
        accepted.ok,
        "supported expired candidate queue observation: {accepted:?}"
    );
    assert_eq!(accepted.data.as_ref().unwrap()["status"], "PENDING_UNKNOWN");
    let (dispatched, collection) =
        component_fixture::collect_next_admitted(connected.nodes[0].clone())
            .await
            .unwrap();
    assert_eq!(dispatched, tx);
    // Full collector currently folds failed Reserve phases into its bounded
    // outer Unavailable. Direct writer and peer above isolate exact expiry.
    assert_eq!(collection, Err(cec_api::Code::Unavailable));
    for (writer, status) in history.writers.iter().zip(before) {
        assert_eq!(writer.status().unwrap(), status);
        let duties = writer.historical_payment_duties(tx).unwrap();
        assert!(!duties.has_duty());
    }
    assert!(queue.entries.lock().unwrap().is_empty());
    retain_json(
        &history.root.join(format!("controls/{label}.dispatch.json")),
        &json!({
        "candidate":hex::encode(tx),"writer_result":"ADMISSION_EXPIRED","peer_result":"INVALID_AUTHORIZATION",
        "api_status":"PENDING_UNKNOWN","collector_result":"UNAVAILABLE","queued_markers":0,"new_private_duty":false}),
    );
    connected.shutdown().await.unwrap();
}

fn early_refund_control(
    history: &History,
    funder: &mut caller::Caller,
    funded: &caller::Prepared,
) -> Vec<u8> {
    let ledger = history.writers[0].snapshot().unwrap();
    assert_eq!(ledger.height(), 12);
    let trade = funder.wallet.store.swap_trade(&funded.trade).unwrap();
    let (_, escrow) = trade.restore(&trade.native, trade.owner).unwrap();
    let payout = Opening::new(
        escrow.intent().asset,
        escrow.intent().principal,
        escrow.intent().refund_owner,
    )
    .unwrap();
    retain(
        &history.root.join("controls/early-refund.payout"),
        &payout.encode().unwrap(),
    );
    let position = ledger
        .commitments()
        .iter()
        .position(|cm| *cm == trade.escrow)
        .unwrap() as u64;
    retain_json(
        &history.root.join("controls/early-refund.approval.json"),
        &json!({
        "schema":"cec-b10-p5-independent-early-refund-v1","escrow":hex::encode(trade.escrow),
        "policy":"no_expiration","fee":0,"selected_before_proof":true,"financial_dispatch_authorized":false}),
    );
    let prover = cec_nam::swap::Prover::new(
        cec_nam::swap::Artifacts::shared(ledger.descriptor().nam_artifacts()).unwrap(),
    )
    .unwrap();
    let candidate = prover
        .resolve(
            AdmissionPolicy::NoExpiration,
            &escrow,
            cec_nam::swap::Branch::Refund,
            ledger.tree().nam_witness(position).unwrap(),
            vec![],
            &payout,
            &[],
            0,
            None,
        )
        .unwrap();
    let raw = candidate.encode().unwrap();
    retain(&history.root.join("controls/early-refund.candidate"), &raw);
    // Complete proof verification first isolates the actual prior-clock refusal.
    crate::wallet_v2::native_verifier(ledger.descriptor())
        .unwrap()
        .verify(&raw)
        .unwrap();
    assert!(matches!(
        ledger.verify_payment_admission(&NativeCrypto::new(), &raw),
        Err(LedgerError::Core(cec_core::Error::InvalidState))
    ));
    raw
}

async fn finish_trace(
    history: &mut History,
    initial: &Ledger,
    init: &Value,
    authorization: &[u8],
    fixture: &GenesisParts,
    claim: &caller::Prepared,
    refund: &caller::Prepared,
    claimant: &mut caller::Caller,
    funder: &mut caller::Caller,
    started: Instant,
) {
    work_budget();
    let root = history.root.clone();
    let final_state = history.writers[0].snapshot().unwrap();
    assert_eq!(final_state.height(), 20);
    assert_eq!(final_state.applied().len(), 4);
    assert_eq!(
        final_state.staking().unwrap().admission_permission_count(),
        3
    );
    let mut all_nullifiers = std::collections::BTreeSet::new();
    let mut expected = initial.commitments().iter().copied().collect::<Vec<_>>();
    let mut paid = 0u128;
    let mut members = vec![];
    for payment in final_state.committed_payments() {
        let candidate = payment.payment().nam_candidate().unwrap();
        let tx = candidate.identity().unwrap();
        paid += u128::from(candidate.body.fee);
        assert_eq!(payment.first_position(), expected.len() as u64);
        for nf in &candidate.body.nullifiers {
            assert!(all_nullifiers.insert(nf.bytes()));
            assert_eq!(final_state.spends().get(&nf.bytes()), Some(&tx));
        }
        for cm in &candidate.body.outputs {
            expected.push(cm.bytes());
        }
        let statement = native_statement(&candidate.encode().unwrap());
        match statement.branch {
            cec_nam::swap::Branch::Funding => {
                assert_eq!((payment.height(), candidate.body.fee), (12, 2))
            }
            cec_nam::swap::Branch::Claim => assert_eq!(
                (payment.height(), tx, candidate.body.fee),
                (18, claim.tx, 0)
            ),
            cec_nam::swap::Branch::Refund => assert_eq!(
                (payment.height(), tx, candidate.body.fee),
                (19, refund.tx, 0)
            ),
        }
        members.push(json!({"candidate":hex::encode(tx),"height":payment.height(),"index":payment.index(),
            "branch":statement.branch as u8,"fee":candidate.body.fee,"first_position":payment.first_position(),
            "outputs":candidate.body.outputs.iter().map(|c|hex::encode(c.bytes())).collect::<Vec<_>>()}));
    }
    assert_eq!(
        final_state
            .commitments()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        expected
    );
    assert_eq!(paid, 4);
    assert_eq!(final_state.spends().len(), all_nullifiers.len());
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), 4);
    assert_eq!(final_state.collected_fees(), 0);
    assert!(
        final_state
            .fee_holdings()
            .values()
            .all(|holding| holding.amount == 0)
    );
    let subsidy = final_state.staking().unwrap().funded_subsidy_atoms()
        - initial.staking().unwrap().funded_subsidy_atoms();
    assert_eq!(final_state.issued() - initial.issued(), subsidy);
    assert_eq!(
        final_state.registry().native().future_issued - initial.registry().native().future_issued,
        subsidy
    );
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert!(final_state.registry().tokens() == initial.registry().tokens());
    let mut pool_units = 0u128;
    for pool in final_state.staking().unwrap().pool_ids() {
        let prior = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let final_pool = final_state
            .staking()
            .unwrap()
            .diagnostics_for(pool)
            .unwrap();
        let assets = |d: cec_ledger::staking::Diagnostics| {
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native
        };
        let delta = final_pool.funded_rewards - prior.funded_rewards;
        assert_eq!(assets(final_pool) - assets(prior), delta);
        pool_units += delta;
    }
    assert_eq!(
        pool_units,
        u128::from(
            cec_nam::dpos::Units::from_atoms(u64::try_from(subsidy + paid).unwrap())
                .unwrap()
                .get()
        )
    );
    let committed = history.writers[0].checkpoint_record(20).unwrap().unwrap();
    for writer in &history.writers {
        let before = writer.status().unwrap().durable_sequence;
        writer.commit_checkpoint(20, committed.input_hash).unwrap();
        assert_eq!(writer.status().unwrap().durable_sequence, before);
    }
    let previous = powers(&final_state, 20);
    let current = powers(&final_state, 21);
    let next = powers(&final_state, 22);
    let mut follow = signed::BlockRequest::new(21, final_state.state_hash(), &[]);
    follow.previous_validators = Some(&previous);
    follow.current_validators = Some(&current);
    follow.next_validators = Some(&next);
    follow.time = Some((340, 123));
    history.driver.block(follow);
    let blocks = root.join("public/blocks");
    let replay_genesis = ApplicationGenesis::load_b10_swap_local(
        &history.helper,
        &history.engine,
        &blocks,
        id(&init["genesis_sha256"]),
        initial.context().config,
        fixture.artifacts.clone(),
        &fixture.trust,
        authorization,
    )
    .unwrap();
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &history.helper,
        &history.engine,
        &blocks,
        20,
        (started + Duration::from_secs(780)).min(Instant::now() + Duration::from_secs(90)),
    )
    .unwrap();
    assert_eq!(replay.ledger().state_hash(), final_state.state_hash());
    assert_eq!(
        replay
            .verify_follow_on_until(
                &replay_genesis,
                &history.helper,
                &history.engine,
                &blocks,
                started + Duration::from_secs(780)
            )
            .unwrap()
            .height,
        21
    );
    advance_owner(claimant, history, 20);
    advance_owner(funder, history, 20);
    claim.assert_same(&claimant.lookup_p5_swap([3; 16]));
    refund.assert_same(&funder.lookup_p5_swap([4; 16]));
    let claim_notes = claimant.complete_p5_swap([3; 16]);
    let refund_notes = funder.complete_p5_swap([4; 16]);
    assert!(!claim_notes.is_empty() && !refund_notes.is_empty());
    for (owner, prepared) in [(&mut *claimant, claim), (&mut *funder, refund)] {
        for opening in prepared.openings() {
            assert_eq!(opening.amount, 80);
            let commitment = opening.commitment().unwrap().bytes();
            let note = owner
                .wallet
                .store
                .nam_notes(None, 128)
                .unwrap()
                .into_iter()
                .find(|note| note.commitment == commitment)
                .unwrap();
            assert!(note.opening().unwrap() == opening);
            assert_eq!(
                final_state.commitments()[note.position as usize],
                commitment
            );
            assert_eq!(note.origin, prepared.tx);
        }
    }
    // Release actor ownership before guarded native reopen; every original
    // private signing history remains unchanged and is reauthenticated once.
    for i in 0..4 {
        history.reopen(i);
        assert_eq!(
            history.writers[i].snapshot().unwrap().state_hash(),
            final_state.state_hash()
        );
    }
    assert!(started.elapsed() < Duration::from_secs(780));
    retain_json(
        &root.join("RESULT.json"),
        &json!({
        "status":"PASS_B10_P5_NATIVE_SWAP_SIGNED_OFFLINE_COMPONENT","F":20,"signed_F_plus_1":21,"next_roster_height":22,
        "marker_equality":13,"partial_reserve":13,"late_writer":17,"claim_settlement":18,"refund_settlement":19,
        "settled":4,"markers":3,"original_candidates":8,"paid_fees":paid.to_string(),"subsidy_atoms":subsidy.to_string(),
        "final_state":hex::encode(final_state.state_hash()),"members":members,"total_seconds":started.elapsed().as_secs_f64(),
        "scope":"normal semantic owner proof/encrypted original/exposure/receipt import; real node peer collector writer; signed offline native history, no provider publication or external settlement claim"}),
    );
}

fn assert_owner_unknown(owner: &mut caller::Caller, prepared: &caller::Prepared) {
    let operation = owner
        .wallet
        .store
        .pndr_workflow_operation(&prepared.command)
        .unwrap()
        .unwrap();
    let activity = owner
        .contact
        .activity(
            &mut owner.wallet,
            &mut owner.view,
            &NativeCrypto::new(),
            &operation,
        )
        .unwrap();
    assert!(activity.financial == crate::pndr_api::FinancialState::OutcomeUncertain);
    assert!(activity.initial_protection == crate::pndr_api::InitialProtection::NotEstablished);
    let outbox = owner
        .wallet
        .store
        .pndr_outbox(&prepared.native)
        .unwrap()
        .unwrap();
    assert!(matches!(
        outbox.exposure,
        crate::wallet_store::pndr_send_store::ExposurePresumption::PotentialExternalExposure
    ));
    assert!(
        matches!(owner.wallet.store.intent_state(&prepared.native).unwrap(),
        Some(crate::wallet_store::IntentState::Proved {tx}) if tx==prepared.tx)
    );
    assert!(
        owner
            .wallet
            .store
            .state_data(&prepared.tx)
            .unwrap()
            .unwrap()
            .state
            == crate::wallet_store::CurrentState::Pending
    );
    let intent = owner.wallet.store.intent_data(&prepared.native).unwrap();
    let request = owner
        .wallet
        .store
        .pndr_send_request(&prepared.native)
        .unwrap()
        .unwrap();
    owner
        .wallet
        .store
        .check_swap_reservation(&intent, request.swap.as_ref().unwrap())
        .unwrap();
    for nf in &intent.inputs {
        assert_eq!(
            owner.wallet.store.lock_data(nf).unwrap().unwrap().original,
            prepared.tx
        );
    }
}
