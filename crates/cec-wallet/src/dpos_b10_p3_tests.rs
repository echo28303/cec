//! Owner-authorized P3 F1 fresh signed-offline supply/vesting caller integration. All money, ownership,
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
    pndr_dpos_b10_p3_f1_binding as selected,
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
static WORK_END: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn work_budget() {
    assert!(
        Instant::now() < *WORK_END.get().unwrap(),
        "P3 cleanup reserve reached: preserve originals and stop new effects"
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
fn policy_refusals(
    ledger: &Ledger,
    bytes: &[u8],
    artifacts: Arc<Artifacts>,
    key: Option<&SigningKey>,
) {
    ledger
        .verify_payment_admission(&NativeCrypto::new(), bytes)
        .unwrap();
    let candidate = Candidate::decode(bytes).unwrap();
    let original = candidate.identity().unwrap();
    for policy in [
        AdmissionPolicy::HistoricalNam2,
        AdmissionPolicy::NoExpiration,
        AdmissionPolicy::ThroughHeight(31),
    ] {
        if policy == candidate.body.admission {
            continue;
        }
        let mut changed = candidate.clone();
        changed.body.admission = policy;
        let raw = changed.encode().unwrap();
        assert_ne!(changed.identity().unwrap(), original);
        assert!(
            ledger
                .verify_payment_admission(&NativeCrypto::new(), &raw)
                .is_err()
        );
        if let Some(key) = key {
            assert!(
                changed
                    .check_signature(
                        ledger.descriptor().nam_context(),
                        key.verifying_key().to_bytes()
                    )
                    .is_err()
            );
            if !changed.proof.is_empty() {
                // This owning verifier checks the monetary proof independently
                // of issuer authorization, so original signatures cannot mask
                // a failure to bind the mutated policy in the proof.
                cec_nam::proof::Verifier::new(
                    ledger.descriptor().nam_context().clone(),
                    artifacts.clone(),
                )
                .unwrap()
                .verify(&candidate.encode().unwrap())
                .unwrap();
                assert!(
                    cec_nam::proof::Verifier::new(
                        ledger.descriptor().nam_context().clone(),
                        artifacts.clone()
                    )
                    .unwrap()
                    .verify(&changed.encode().unwrap())
                    .is_err()
                );
            }
        } else {
            assert!(
                cec_nam::vesting::Artifacts::shared()
                    .unwrap()
                    .verify(&changed.body, &changed.proof)
                    .is_err()
            );
        }
    }
}
fn vesting(
    root: &Path,
    ledger: &Ledger,
    seed: &[u8; 32],
    tranche: u8,
    policy: AdmissionPolicy,
) -> (Vec<u8>, Opening, cec_nam::vesting::Statement) {
    work_budget();
    let original_path = root.join(format!("vesting-{tranche}.candidate"));
    if original_path.exists() {
        let identity = fs::read_to_string(root.join(format!("vesting-{tranche}.identity")))
            .unwrap()
            .parse::<age::x25519::Identity>()
            .unwrap();
        let archive = fs::read(root.join(format!("vesting-{tranche}.archive.age"))).unwrap();
        let original = crate::dpos_vesting::open_retained(
            &identity,
            &archive,
            ledger.descriptor().nam_context(),
        )
        .unwrap();
        let bytes = fs::read(original_path).unwrap();
        assert_eq!(original.candidate().encode().unwrap(), bytes);
        assert_eq!(original.candidate().body.admission, policy);
        assert!(original.secret() == crate::nam_spending_secret(seed).unwrap());
        let Kind::Vesting { statement } = &original.candidate().body.kind else {
            panic!()
        };
        let statement = cec_nam::vesting::Statement::decode(statement).unwrap();
        assert_eq!(statement.tranche, tranche);
        let mut crossed = ledger.descriptor().nam_context().clone();
        crossed.genesis[0] ^= 1;
        assert!(crate::dpos_vesting::open_retained(&identity, &archive, &crossed).is_err());
        if ledger
            .applied()
            .contains_key(&original.candidate().identity().unwrap())
        {
            crate::dpos_vesting::open_archive(&identity, &archive, ledger).unwrap();
            original.spend_witness(ledger).unwrap();
        } else {
            assert!(crate::dpos_vesting::open_archive(&identity, &archive, ledger).is_err());
            assert!(
                original.spend_witness(ledger).is_err(),
                "retention grants no inclusion/spend permission"
            );
        }
        println!("B10_P3_VESTING_PROOF_REUSED tranche={tranche}");
        return (bytes, original.opening().clone(), statement);
    }
    let secret = crate::nam_spending_secret(seed).unwrap();
    let opening = Opening::new(
        NATIVE,
        cec_nam::genesis_partition::TRILLION,
        FieldBytes::from_field(note::owner(secret.field()).unwrap()),
    )
    .unwrap();
    let staking = ledger.staking().unwrap();
    let statement = cec_nam::vesting::Statement::for_locked(
        ledger.descriptor().nam_context(),
        staking.binding(),
        selected::profile(),
        staking.locked_allocation().unwrap(),
        tranche,
        opening.commitment().unwrap(),
    )
    .unwrap();
    let identity = age::x25519::Identity::generate();
    use age::secrecy::ExposeSecret;
    retain(
        &root.join(format!("vesting-{tranche}.identity")),
        identity.to_string().expose_secret().as_bytes(),
    );
    let intent = crate::dpos_vesting::seal_intent(
        seed,
        ledger.descriptor().nam_context(),
        FieldBytes::new(ledger.root()).unwrap(),
        policy,
        &statement,
        &opening,
        &identity.to_public(),
    )
    .unwrap();
    retain(&root.join(format!("vesting-{tranche}.intent.age")), &intent);
    let started = Instant::now();
    let candidate = cec_nam::vesting::Artifacts::shared()
        .unwrap()
        .deliver(
            ledger.descriptor().nam_context(),
            FieldBytes::new(ledger.root()).unwrap(),
            policy,
            statement.clone(),
            secret,
            &opening,
        )
        .unwrap();
    println!(
        "B10_P3_VESTING_PROOF tranche={tranche} job_seconds={:.6}",
        started.elapsed().as_secs_f64()
    );
    retain(
        &root.join(format!("vesting-{tranche}.archive.age")),
        &crate::dpos_vesting::seal_archive(seed, &candidate, &opening, &identity.to_public())
            .unwrap(),
    );
    let bytes = candidate.encode().unwrap();
    retain(&root.join(format!("vesting-{tranche}.candidate")), &bytes);
    (bytes, opening, statement)
}
async fn settle(
    history: &mut History,
    bytes: &[u8],
    first: Option<Vote>,
    name: &str,
    reopen: bool,
) {
    work_budget();
    let queue = SubmissionQueue::new();
    let nodes = nodes(history, &queue).await;
    let current = history.writers[0].snapshot().unwrap();
    let (receipt, entry) = certify(&nodes, &current, bytes, first).await;
    retain(
        &history.root.join(format!("requests/{name}.receipt")),
        &receipt,
    );
    for w in &history.writers {
        w.learn_receipt(&receipt).unwrap();
    }
    component_fixture::collect(nodes[0].clone(), bytes.to_vec())
        .await
        .unwrap();
    for n in &nodes {
        component_fixture::await_idle(n).await;
    }
    drop(nodes);
    drop(queue);
    advance(history, vec![entry], reopen);
}
fn role(value: &Value) -> crate::dpos_b10_p3_caller::Role {
    crate::dpos_b10_p3_caller::Role {
        path: value["path"].as_str().unwrap().into(),
        sha256: id(&value["sha256"]),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one exact fresh owner-approved P3 primary and pinned normal roles"]
async fn genuine_supply_vesting_admission_and_signed_replay() {
    let started = Instant::now();
    WORK_END.set(started + Duration::from_secs(780)).unwrap();
    let root = PathBuf::from(std::env::var_os("CEC_B10_P3_AREA").expect("P3 primary"));
    assert_eq!(root, Path::new(selected::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let helper = PathBuf::from(std::env::var_os("CEC_B10_P3_HELPER").unwrap());
    let producer = PathBuf::from(std::env::var_os("CEC_B10_P3_FIXTURE_BIN").unwrap());
    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let max_candidate = cec_nam::operation::MAX_CANDIDATE;
    let max_marker = max_candidate + 16;
    retain_json(
        &root.join("EXECUTION-STARTED.json"),
        &json!({"schema":"cec-b10-p3-fresh-v1","runtime_seconds":900,"cleanup_seconds":120,"scope":"signed-offline component, not live consensus","helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"producer_sha256":hex::encode(Sha256::digest(fs::read(&producer).unwrap()))}),
    );
    retain_json(
        &root.join("EXECUTION-BOUNDS.json"),
        &json!({"F":25,"signed_F_plus_1":26,"native_horizon":32,"original_envelope":12,"selected_originals":10,"marker_envelope":8,"selected_markers":6,"initial_identities":4,"quorum":3,"epoch_blocks":5,"block_interval_ms":12000,"schedule":{"origin":0,"interval":1},"positive_self_bond_minimum":10,"existing_financial_capacity":"DposB03Local","required_cuts_max":6,"existing_transition_ceiling":8,"payments_per_origin":6,"native_completion_reserve":96,"future_completion_retained":true,"no_B04_B08_override":true,"journal_write_bound_bytes":67108864,"chronology":["H1/H5/H10 basic committed gates before new family proofs","Register marker11 settle12/auth13","Mint marker14 partial14 late15 settle16/auth17","Burn marker18 settle19/auth20","Rotate plus alternative marker21 settle22, current stale issuer refusal","Vesting marker23 settle24","NoExpiration Register settles25","expired independent Register/Vesting refuse at15; immature45 marker refuses","signed26 authenticatesF25"]}),
    );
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
    let rotated = SigningKey::from_bytes(&fresh(&custody, "rotated.seed"));
    for name in ["asset.id", "noexp-asset.id", "expired-asset.id"] {
        fresh(&custody, name);
    }
    let successor = SigningKey::from_bytes(&fresh(&custody, "unused-successor.seed"));
    let seed = zeroize::Zeroizing::new(fresh(&custody, "owner.seed"));
    let spend = crate::nam_spending_secret(&seed).unwrap();
    let bond = spend;
    let owner = FieldBytes::from_field(note::owner(spend.field()).unwrap());
    let keys = financial::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: bond,
        network: fresh(&custody, "network.id"),
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let mut sink = |purpose: &str, public: [u8; 32], message: &[u8], signature: Option<&[u8]>| {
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
    let (mut fixture, plan) = financial::fixture_with_prospective_genesis(
        &public,
        artifacts.clone(),
        &native,
        &keys,
        owner,
        financial::ProspectiveGenesisParameters {
            schedule: cec_nam::genesis_partition::Schedule {
                origin_height: 0,
                interval_blocks: 1,
            },
            self_bond_minimum: 10,
            locked_owner: owner,
        },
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
    let initial = fixture.ledger(&NativeCrypto::new());
    assert_eq!(
        initial.staking().unwrap().config().epoch_blocks(),
        selected::EPOCH_BLOCKS
    );
    let entitlement_count = fixture.genesis.partition().entitlements().len();
    let pool_count = fixture.genesis.partition().pools().len();
    let prepaid_claim_slots = 8 * entitlement_count + 16 * pool_count;
    assert_eq!(entitlement_count, 4);
    assert_eq!(pool_count, 4);
    assert_eq!(
        initial.staking().unwrap().native_completion_reserve(),
        prepaid_claim_slots
    );
    assert!(max_marker <= initial.descriptor().limits().max_checkpoint_bytes);
    assert_eq!(selected::MAX_ORIGINALS, 12);
    assert_eq!(selected::MAX_ADMISSION_MARKERS, 8);
    assert_eq!(selected::BLOCK_INTERVAL_MS, 12000);
    assert!(max_candidate <= initial.descriptor().limits().max_transaction_bytes);
    assert!(max_marker <= initial.descriptor().limits().max_frame_bytes);
    let authorization = cec_core::cj::encode(&json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":selected::RUN_ROOT,"local_profile_hex":hex::encode(selected::profile()),
        "network_id_hex":hex::encode(initial.descriptor().network_id()),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),
        "proof_profile_id_hex":hex::encode(initial.descriptor().profile_id()),"genesis_artifact_hex":hex::encode(fixture.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(initial.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),"owner_root":root.join("owner").to_str().unwrap(),"owner_key_hex":hex::encode(owner.bytes()),"nodes":[{"api_address":api_address.to_string()},{"api_address":proxy_address.to_string()}]})).unwrap();
    retain(&root.join("authorization.json"), &authorization);
    let mut authorized = initial.clone();
    authorized
        .authorize_dpos_b10_supply_vesting_local(&authorization)
        .unwrap();
    let mut crossed: Value = serde_json::from_slice(&authorization).unwrap();
    crossed["schema_version"] = json!(cec_core::pndr_dpos_b10_p2_binding::AUTHORIZATION_SCHEMA);
    assert!(
        initial
            .clone()
            .authorize_dpos_b10_supply_vesting_local(&cec_core::cj::encode(&crossed).unwrap())
            .is_err()
    );
    assert!(
        initial
            .clone()
            .authorize_dpos_b10_supply_vesting_local(b"{}")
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
                .authorize_dpos_b10_supply_vesting_local(&cec_core::cj::encode(&wrong).unwrap())
                .is_err()
        );
    }

    let mut driver = signed::Driver::with_b10_p3_f1_retained_timeout(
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
    let mut operational_genesis = ApplicationGenesis::load_b10_supply_vesting_f1_local(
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
    println!("B10_P3_BASIC_GATES_PASS H1 H5 H10");
    run_trace(
        history,
        fixture,
        initial,
        init,
        authorization,
        *seed,
        finalizer,
        issuer,
        rotated,
        started,
        api_listener,
        proxy_listener,
    )
    .await;
}

async fn run_trace(
    mut history: History,
    fixture: base::Fixture,
    initial: Ledger,
    init: Value,
    authorization: Vec<u8>,
    seed: [u8; 32],
    finalizer: SigningKey,
    issuer: SigningKey,
    rotated: SigningKey,
    started: Instant,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
) {
    use crate::{
        dpos_b10_p3_caller as caller,
        pndr_api::{PaymentLeg, SupplyPolicy as P, SupplyRequest as S},
    };
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let blocks = root.join("public/blocks");
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    println!(
        "B10_P3_CALLER_PREPARATION_BEGIN elapsed_seconds={:.6}",
        started.elapsed().as_secs_f64()
    );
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
    let mut owner = caller::Caller::create(
        &root.join("owner"),
        &genesis,
        &paths,
        workers,
        seed,
        finalizer.to_bytes(),
        issuer.to_bytes(),
        10,
        1_800_000_000,
        1_800_086_400,
    );
    println!(
        "B10_P3_CALLER_PREPARATION_END elapsed_seconds={:.6}",
        started.elapsed().as_secs_f64()
    );
    let asset: [u8; 32] = fs::read(root.join("custody/asset.id"))
        .unwrap()
        .try_into()
        .unwrap();
    let noexp_asset: [u8; 32] = fs::read(root.join("custody/noexp-asset.id"))
        .unwrap()
        .try_into()
        .unwrap();
    let expired_asset: [u8; 32] = fs::read(root.join("custody/expired-asset.id"))
        .unwrap()
        .try_into()
        .unwrap();
    let deadline = started + Duration::from_secs(780);
    let register = owner.prepare_supply(
        [1; 16],
        S::Register {
            admission: WalletAdmissionPolicy::ThroughHeight(11),
            asset_hex: hex::encode(asset),
            precision: 0,
            policy: P::LifetimeCap { cap: 100 },
            issuer_hex: hex::encode(issuer.verifying_key().to_bytes()),
            fee: 0,
        },
        deadline,
    );
    policy_refusals(
        &history.writers[0].snapshot().unwrap(),
        &register.bytes,
        fixture.artifacts.clone(),
        Some(&finalizer),
    );
    assert!(register.candidate().proof.is_empty());
    let register_marker = cec_ledger::admission::encode(&register.bytes).unwrap();
    let before = history.writers[0].snapshot().unwrap();
    assert!(!before.registry().tokens().contains_key(&asset));
    advance(&mut history, vec![register_marker], true);
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    assert!(
        !history.writers[0]
            .snapshot()
            .unwrap()
            .registry()
            .tokens()
            .contains_key(&asset)
    );
    settle(&mut history, &register.bytes, None, "register", false).await;
    assert_eq!(history.writers[0].snapshot().unwrap().height(), 12);
    advance(&mut history, vec![], false);
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 12);
    owner.complete_self_outputs([1; 16]);
    let now = history.writers[0].snapshot().unwrap();
    let record = now.registry().tokens().get(&asset).unwrap();
    assert_eq!(
        (
            record.lifetime_issued,
            record.burned,
            record.authority_nonce
        ),
        (0, 0, 0)
    );
    // A Register permission alone cannot support a Mint: registration had to settle.
    let mint = owner.prepare_supply(
        [2; 16],
        S::Mint {
            admission: WalletAdmissionPolicy::ThroughHeight(14),
            asset_hex: hex::encode(asset),
            legs: vec![PaymentLeg {
                root_hex: owner.receive_root_hex(),
                asset_hex: hex::encode(asset),
                amount: 80,
            }],
            fee: 2,
        },
        deadline,
    );
    let expired = owner.prepare_supply(
        [7; 16],
        S::Register {
            admission: WalletAdmissionPolicy::ThroughHeight(14),
            asset_hex: hex::encode(expired_asset),
            precision: 0,
            policy: P::IssuerManaged,
            issuer_hex: hex::encode(issuer.verifying_key().to_bytes()),
            fee: 0,
        },
        deadline,
    );
    let (expired_vesting, _, expired_right) = vesting(
        &root.join("requests"),
        &now,
        &seed,
        2,
        AdmissionPolicy::ThroughHeight(14),
    );
    let (early_vesting, _, early_right) = vesting(
        &root.join("requests"),
        &now,
        &seed,
        45,
        AdmissionPolicy::ThroughHeight(23),
    );
    assert!(
        now.verify_payment_admission(&NativeCrypto::new(), &early_vesting)
            .is_err()
    );
    assert!(
        now.validate_checkpoint_entry(
            &NativeCrypto::new(),
            &cec_ledger::admission::encode(&early_vesting).unwrap()
        )
        .is_err()
    );
    assert!(!now.staking().unwrap().source_consumed(early_right.source()));
    policy_refusals(&now, &mint.bytes, fixture.artifacts.clone(), Some(&issuer));
    policy_refusals(&now, &expired_vesting, fixture.artifacts.clone(), None);
    let funding = owner.wallet.store.intent_data(&mint.native).unwrap();
    let mut funding_atoms = 0u64;
    for nf in &funding.inputs {
        let note = owner.wallet.store.nam_note(nf).unwrap().unwrap();
        let opening = Opening::decode(&note.opening).unwrap();
        assert_eq!(opening.asset, NATIVE);
        funding_atoms = funding_atoms.checked_add(opening.amount).unwrap();
    }
    assert!(funding_atoms >= 2);
    assert_eq!(
        mint.openings()
            .iter()
            .find(|o| o.asset == NATIVE)
            .unwrap()
            .amount,
        funding_atoms - 2
    );
    assert_eq!(
        mint.openings()
            .iter()
            .find(|o| o.asset == asset)
            .unwrap()
            .amount,
        80
    );
    retain(&root.join("requests/mint.candidate"), &mint.bytes);
    let marker = cec_ledger::admission::encode(&mint.bytes).unwrap();
    // Exercise a real API handler, omit its already successful response, then
    // reopen/lookup the protected original. No publication result is fabricated.
    let queue = SubmissionQueue::new();
    let ns = nodes(&history, &queue).await;
    let api_address = api_listener.local_addr().unwrap();
    drop(api_listener);
    let target = ns[0].clone();
    let server = cec_api::http::serve(api_address, 2 * 1024 * 1024, 4, move |r, a| {
        let n = target.clone();
        async move { n.api(r, a).await }
    })
    .await
    .unwrap();
    let response = cec_api::http::post(
        api_address,
        &cec_api::Request::SubmitPayment {
            payment_b64: cec_api::encode(&mint.bytes),
        },
        2 * 1024 * 1024,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(response.ok);
    retain_json(
        &root.join("requests/mint.omitted-success.json"),
        &serde_json::to_value(&response).unwrap(),
    );
    drop(response);
    assert_eq!(
        component_fixture::ensure_reservation_admission(&ns[0], &mint.bytes).await,
        Err(cec_api::Code::NotReady)
    );
    assert_eq!(queue.entries.lock().unwrap().as_slice(), &[marker.clone()]);
    assert_eq!(
        component_fixture::peer_vote(&ns[0], &mint.bytes, None).await,
        Err(cec_api::Code::NotReady)
    );
    owner = owner.reopen(&genesis);
    mint.assert_same(&owner.lookup([2; 16]));
    let continuation_started = Instant::now();
    let continued = owner.prepare_supply([2; 16], mint.request.clone(), deadline);
    mint.assert_same(&continued);
    println!(
        "B10_P3_CONTINUATION seconds={:.6}",
        continuation_started.elapsed().as_secs_f64()
    );
    for nf in &mint.candidate().body.nullifiers {
        assert!(owner.wallet.store.lock_data(&nf.bytes()).unwrap().is_some());
    }
    assert!(
        matches!(owner.wallet.store.intent_state(&mint.native).unwrap(),Some(crate::wallet_store::IntentState::Proved { tx }) if tx==mint.tx)
    );
    assert!(
        !history.writers[0]
            .reservation_admitted(&mint.bytes)
            .unwrap()
    );
    server.shutdown().await;
    drop(ns);
    drop(queue);
    let before = history.writers[0].snapshot().unwrap();
    advance(&mut history, vec![marker.clone()], true);
    let admitted = history.writers[0].snapshot().unwrap();
    marker_only(&before, &admitted);
    assert_eq!(
        admitted
            .staking()
            .unwrap()
            .admission_permission(&mint.tx)
            .unwrap(),
        Some(14)
    );
    let queue = SubmissionQueue::new();
    let ns = nodes(&history, &queue).await;
    let partial = component_fixture::peer_vote(&ns[0], &mint.bytes, None)
        .await
        .unwrap();
    retain(
        &root.join("requests/mint.partial-v0.vote"),
        &partial.encode(),
    );
    assert!(
        !history.writers[1]
            .historical_payment_duties(mint.tx)
            .unwrap()
            .local_reservation
    );
    drop(ns);
    drop(queue);
    history.reopen(0);
    advance(&mut history, vec![], false);
    let at14 = history.writers[0].snapshot().unwrap();
    for bytes in [&expired.bytes, &expired_vesting] {
        at14.verify_payment_admission(&NativeCrypto::new(), bytes)
            .unwrap();
        assert!(matches!(
            at14.require_reservation_admission(&Candidate::decode(bytes).unwrap()),
            Err(LedgerError::AdmissionExpired)
        ));
        let status = history.writers[1].status().unwrap();
        let queue = SubmissionQueue::new();
        let ns = nodes(&history, &queue).await;
        assert_eq!(
            component_fixture::peer_vote(&ns[1], bytes, None).await,
            Err(cec_api::Code::InvalidAuthorization)
        );
        assert_eq!(history.writers[1].status().unwrap(), status);
        drop(ns);
        drop(queue);
    }
    assert!(
        !at14
            .staking()
            .unwrap()
            .source_consumed(expired_right.source())
    );
    assert!(!at14.registry().tokens().contains_key(&expired_asset));
    // Distinct writers join at H14>D13 from the original committed permission.
    settle(&mut history, &mint.bytes, Some(partial), "mint", true).await;
    let at15 = history.writers[0].snapshot().unwrap();
    advance(&mut history, vec![], false);
    assert_eq!(at15.applied().get(&mint.tx).unwrap().0, 16);
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 16);
    owner.complete_self_outputs([2; 16]);
    mint.assert_same(&owner.lookup([2; 16]));
    let burn = owner.prepare_supply(
        [3; 16],
        S::Burn {
            admission: WalletAdmissionPolicy::ThroughHeight(18),
            asset_hex: hex::encode(asset),
            amount: 20,
            fee: 0,
        },
        deadline,
    );
    policy_refusals(&at15, &burn.bytes, fixture.artifacts.clone(), Some(&issuer));
    let before = history.writers[0].snapshot().unwrap();
    advance(
        &mut history,
        vec![cec_ledger::admission::encode(&burn.bytes).unwrap()],
        false,
    );
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    settle(&mut history, &burn.bytes, None, "burn", false).await;
    let at17 = history.writers[0].snapshot().unwrap();
    advance(&mut history, vec![], false);
    let record = at17.registry().tokens().get(&asset).unwrap();
    assert_eq!(
        (
            record.lifetime_issued,
            record.burned,
            record.outstanding().unwrap(),
            record.authority_nonce
        ),
        (80, 20, 60, 2)
    );
    assert_eq!(record.remaining().unwrap(), Some(20));
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 19);
    owner.complete_self_outputs([3; 16]);
    let rotate = owner.prepare_supply(
        [4; 16],
        S::Rotate {
            admission: WalletAdmissionPolicy::ThroughHeight(21),
            asset_hex: hex::encode(asset),
            new_issuer_hex: hex::encode(rotated.verifying_key().to_bytes()),
            fee: 0,
        },
        deadline,
    );
    policy_refusals(
        &at17,
        &rotate.bytes,
        fixture.artifacts.clone(),
        Some(&issuer),
    );
    assert!(rotate.candidate().proof.is_empty());
    // Alternative has a permission, but no private Reserve. Applying the actual
    // rotation must make this old-issuer/nonce candidate ineligible, even late.
    let mut stale = rotate.candidate();
    if let Kind::Rotate { new_issuer, .. } = &mut stale.body.kind {
        *new_issuer = finalizer.verifying_key().to_bytes();
    }
    stale.signature = None;
    retain(
        &root.join("requests/stale-rotation.authorization"),
        &stale.authorization_message().unwrap(),
    );
    stale.signature = Some(
        issuer
            .sign(&stale.authorization_message().unwrap())
            .to_bytes(),
    );
    let stale = stale.encode().unwrap();
    retain(&root.join("requests/stale-rotation.candidate"), &stale);
    at17.verify_payment_admission(&NativeCrypto::new(), &stale)
        .unwrap();
    let before = history.writers[0].snapshot().unwrap();
    advance(
        &mut history,
        vec![
            cec_ledger::admission::encode(&rotate.bytes).unwrap(),
            cec_ledger::admission::encode(&stale).unwrap(),
        ],
        false,
    );
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    assert_eq!(
        history.writers[0]
            .snapshot()
            .unwrap()
            .registry()
            .tokens()
            .get(&asset)
            .unwrap()
            .issuer,
        issuer.verifying_key().to_bytes()
    );
    settle(&mut history, &rotate.bytes, None, "rotate", false).await;
    let at19 = history.writers[0].snapshot().unwrap();
    let record = at19.registry().tokens().get(&asset).unwrap();
    assert_eq!(record.issuer, rotated.verifying_key().to_bytes());
    assert_eq!(
        (
            record.lifetime_issued,
            record.burned,
            record.authority_nonce
        ),
        (80, 20, 3)
    );
    assert_eq!(record.remaining().unwrap(), Some(20));
    assert!(
        at19.verify_payment_admission(&NativeCrypto::new(), &stale)
            .is_err()
    );
    assert!(history.writers[0].reservation_admitted(&stale).unwrap());
    let queue = SubmissionQueue::new();
    let ns = nodes(&history, &queue).await;
    let status = history.writers[0].status().unwrap();
    assert!(
        component_fixture::peer_vote(&ns[0], &stale, None)
            .await
            .is_err()
    );
    assert_eq!(history.writers[0].status().unwrap(), status);
    drop(ns);
    drop(queue);
    let (delivery, opening, right) = vesting(
        &root.join("requests"),
        &at19,
        &seed,
        1,
        AdmissionPolicy::ThroughHeight(23),
    );
    policy_refusals(&at19, &delivery, fixture.artifacts.clone(), None);
    let before = history.writers[0].snapshot().unwrap();
    advance(
        &mut history,
        vec![cec_ledger::admission::encode(&delivery).unwrap()],
        false,
    );
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    let at20 = history.writers[0].snapshot().unwrap();
    settle(&mut history, &delivery, None, "vesting", true).await;
    let at21 = history.writers[0].snapshot().unwrap();
    assert!(at21.staking().unwrap().source_consumed(right.source()));
    assert!(
        !at21
            .staking()
            .unwrap()
            .source_consumed(expired_right.source())
    );
    assert_eq!(
        at21.issued() - at20.issued(),
        at21.staking().unwrap().funded_subsidy_atoms()
            - at20.staking().unwrap().funded_subsidy_atoms()
    );
    let secret = fs::read_to_string(root.join("requests/vesting-1.identity"))
        .unwrap()
        .parse::<age::x25519::Identity>()
        .unwrap();
    let recovered = crate::dpos_vesting::open_archive(
        &secret,
        &fs::read(root.join("requests/vesting-1.archive.age")).unwrap(),
        &at21,
    )
    .unwrap();
    assert!(recovered.opening() == &opening);
    recovered.spend_witness(&at21).unwrap();
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 22);
    owner.complete_self_outputs([4; 16]);
    let noexp = owner.prepare_supply(
        [6; 16],
        S::Register {
            admission: WalletAdmissionPolicy::NoExpiration,
            asset_hex: hex::encode(noexp_asset),
            precision: 0,
            policy: P::IssuerManaged,
            issuer_hex: hex::encode(rotated.verifying_key().to_bytes()),
            fee: 0,
        },
        deadline,
    );
    assert!(
        history.writers[0]
            .reservation_admitted(&noexp.bytes)
            .unwrap()
    );
    settle(&mut history, &noexp.bytes, None, "noexpiration", false).await;

    let final_state = history.writers[0].snapshot().unwrap();
    assert_eq!(final_state.height(), 25);
    assert_eq!(final_state.applied().len(), 6);
    assert_eq!(final_state.committed_payments().len(), 6);
    assert_eq!(
        final_state.staking().unwrap().admission_permission_count(),
        6
    );
    assert_eq!(final_state.spends().len(), 2);
    assert!(
        final_state.staking().unwrap().commitments() == initial.staking().unwrap().commitments()
    );
    for pool in final_state.staking().unwrap().pool_ids() {
        let before = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let after = final_state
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
        assert_eq!(
            assets(after),
            assets(before) + after.funded_rewards - before.funded_rewards
        );
        assert_eq!(after.transfer_in, 0);
        assert_eq!(after.transfer_out, 0);
        assert_eq!(after.paid_native, 0);
    }
    assert_eq!(final_state.tree_size(), initial.tree_size() + 4);
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), 2);
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert_eq!(
        final_state.issued() - initial.issued(),
        final_state.staking().unwrap().funded_subsidy_atoms()
    );
    for tranche in 1..=45 {
        assert_eq!(
            final_state
                .staking()
                .unwrap()
                .source_consumed(cec_nam::vesting::source(right.locked, tranche)),
            tranche == 1
        );
    }
    let sequence = history.writers[0].status().unwrap().durable_sequence;
    let committed = history.writers[0].checkpoint_record(25).unwrap().unwrap();
    history.writers[0]
        .commit_checkpoint(25, committed.input_hash)
        .unwrap();
    assert_eq!(
        history.writers[0].status().unwrap().durable_sequence,
        sequence
    );
    let follow_height = final_state.height().checked_add(1).unwrap();
    assert_eq!(follow_height, 26);
    let previous = powers(&final_state, follow_height - 1);
    let current = powers(&final_state, follow_height);
    let next = powers(&final_state, follow_height.checked_add(1).unwrap());
    assert!(!blocks.join(format!("block-{follow_height}.json")).exists());
    let mut follow = signed::BlockRequest::new(follow_height, final_state.state_hash(), &[]);
    follow.previous_validators = Some(&previous);
    follow.current_validators = Some(&current);
    follow.next_validators = Some(&next);
    follow.time = Some((400, 123));
    history.driver.block(follow);
    let replay_genesis = ApplicationGenesis::load_b10_supply_vesting_f1_local(
        &history.helper,
        &history.engine,
        &blocks,
        id(&init["genesis_sha256"]),
        initial.context().config,
        fixture.artifacts.clone(),
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    let replay_start = Instant::now();
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &history.helper,
        &history.engine,
        &blocks,
        25,
        Instant::now() + Duration::from_secs(90),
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
                Instant::now() + Duration::from_secs(30)
            )
            .unwrap()
            .height,
        26
    );
    let replay_seconds = replay_start.elapsed().as_secs_f64();
    let altered = root.join("controls/altered-blocks");
    private_dir(&altered);
    for e in fs::read_dir(&blocks).unwrap() {
        let e = e.unwrap();
        let mut raw = fs::read(e.path()).unwrap();
        if e.file_name() == "block-14.json" {
            let mut block: Value = serde_json::from_slice(&raw).unwrap();
            block["block"]["data"]["txs"][0] = json!(cec_api::encode(
                &cec_ledger::admission::encode(&expired.bytes).unwrap()
            ));
            raw = serde_json::to_vec(&block).unwrap();
        }
        retain(&altered.join(e.file_name()), &raw);
    }
    let altered_genesis = ApplicationGenesis::load_b10_supply_vesting_f1_local(
        &history.helper,
        &history.engine,
        &altered,
        id(&init["genesis_sha256"]),
        initial.context().config,
        fixture.artifacts.clone(),
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    assert!(
        VerifiedReplay::replay_until(
            &altered_genesis,
            &history.helper,
            &history.engine,
            &altered,
            14,
            Instant::now() + Duration::from_secs(30)
        )
        .is_err()
    );
    let final_paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &final_paths, 25);
    owner.complete_self_outputs([6; 16]);
    noexp.assert_same(&owner.lookup([6; 16]));
    let cleanup_started = Instant::now();
    owner = owner.reopen(&genesis);
    mint.assert_same(&owner.lookup([2; 16]));
    drop(owner);
    history.reopen(0);
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        final_state.state_hash()
    );
    history.driver.finish();
    drop(history);
    drop(proxy_listener);
    drop(TcpListener::bind(api_address).unwrap());
    assert!(started.elapsed() < Duration::from_secs(900));
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"PASS_B10_P3_SUPPLY_VESTING_SIGNED_OFFLINE_COMPONENT","F":25,"signed_F_plus_1":26,"settled_originals":6,"markers":6,"token_issued":80,"token_burned":20,"token_outstanding":60,"authority_nonce":3,"native_fee_atoms":2,"vesting_rights_consumed":1,"vesting_issuance_delta":0,"replay_seconds":replay_seconds,"cleanup_seconds":cleanup_started.elapsed().as_secs_f64(),"total_seconds":started.elapsed().as_secs_f64(),"final_state":hex::encode(final_state.state_hash()),"scope":"genuine supply caller consent/encrypted plans and outputs; exact node API peer/collector/writer; signed offline native replay; no PNDR publication or live consensus"}),
    );
}
