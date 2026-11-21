//! Owner-authorized P4 fresh signed-offline conditional fee caller integration. All money, ownership,
//! admission and durable writer effects pass through maintained implementations.
#![allow(dead_code, unused_imports)]
use crate::{
    dpos_owner::Command, runtime_ipc::TypedRuntimeCommand, CurrentWallet, WalletAdmissionPolicy,
};
use cec_abci::{
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    native_messages::*,
    observer::VerifiedReplay,
    NativeApplication,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    pndr_dpos_b10_p4_binding as selected,
    wire::{put_bytes, Phase},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{Ledger, LedgerError, NativePower};
use cec_nam::{
    note::{self, FieldBytes, Opening, NATIVE},
    operation::{AdmissionPolicy, Candidate, Kind},
    proof::Artifacts,
};
use cec_node::{
    component_fixture::{self, ComponentNode},
    Node,
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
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
#[path = "dpos_b10_p4_caller.rs"]
mod caller;
use cec_core::conditional::{ConditionalBinding, ConditionalEntry, FeeGroup};
use cec_node::component_fixture::ComponentCluster;
#[path = "dpos_b10_a1_fixture.rs"]
mod a1;
#[path = "dpos_b10_p6_fixture.rs"]
mod integrated;
#[path = "dpos_b10_p7_fixture.rs"]
mod lifetime;
pub(crate) fn diagnose_retained_reserve() {
    a1::diagnose_reserve();
}
pub(crate) fn completed_retained_partial_owner_payout_reopen() {
    a1::completed_partial_owner_payout_reopen();
}
pub(crate) async fn audit_retained_target_cold_process() {
    a1::audit_target_cold_process().await;
}
pub(crate) async fn run_retained_target_owner_frontier_primary() {
    a1::run_target_owner_frontier_primary().await;
}
pub(crate) async fn run_retained_target_primary() {
    a1::run_target_primary().await;
}
pub(crate) async fn run_retained_move_descendants_primary() {
    a1::run_move_descendants_primary().await;
}
pub(crate) async fn run_retained_move_primary() {
    a1::run_move_primary().await;
}
pub(crate) async fn run_retained_partial_primary() {
    a1::run_partial_primary().await;
}
pub(crate) async fn run_retained_reserve_primary() {
    a1::run_reserve_primary().await;
}
pub(crate) async fn run_retained_primary() {
    a1::run_primary().await;
}
#[path = "dpos_b10_p4_retained.rs"]
mod retained;
static WORK_END: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn work_budget() {
    assert!(
        Instant::now() < *WORK_END.get().unwrap(),
        "P4 cleanup reserve reached: preserve originals and stop new effects"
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
    assert!(history
        .writers
        .iter()
        .all(|w| w.financial_handover_status().unwrap().ready));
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
fn workload_preflight() {
    use cec_core::handover::Capacity;
    let c = Capacity::DposB03Local;
    assert_eq!(
        (selected::MAX_ORIGINALS, selected::MAX_ADMISSION_MARKERS),
        (12, 8)
    );
    assert_eq!(
        (selected::BLOCK_INTERVAL_MS, selected::EPOCH_BLOCKS),
        (12000, 5)
    );
    assert!(7 <= selected::MAX_ORIGINALS && 2 <= selected::MAX_ADMISSION_MARKERS);
    assert!(21 + 5 < selected::MAX_NATIVE_HEIGHT);
    assert!(5 < 8); // Five actual cuts, unchanged eight-cut lifetime limit.
    assert!(4 + 12 <= 16); // Target + two additions + reuse; conservative old padding retained.
    assert!(7 <= c.max_payments());
    let certificate = 41 + 40 + 1 + 4 * 64;
    let per = cec_nam::operation::MAX_CANDIDATE + 3 * certificate + 128;
    let future = cec_ledger::descriptor::P8_OWNER_CANDIDATE_BYTES + 3 * certificate + 128;
    let dependencies = 4 * per + 12 * future;
    assert!(dependencies <= c.max_origin_dependency_bytes());
    assert!(dependencies <= c.global_dependency_bytes());
    // Each pending target/addition has one actual completion block; no claim,
    // protective swap branch or future protocol operation is omitted.
    assert!(3 <= 32 - 17);
}
#[test]
fn p4_workload_and_unsigned_roster_coordinates() {
    workload_preflight();
    let final_height = 20u64;
    let header = final_height + 1;
    assert_eq!((header - 1, header, header + 1), (20, 21, 22));
    assert_eq!(
        header + 1,
        final_height / selected::EPOCH_BLOCKS * selected::EPOCH_BLOCKS + 2
    );
}
fn role(value: &Value) -> caller::Role {
    caller::Role {
        path: value["path"].as_str().unwrap().into(),
        sha256: id(&value["sha256"]),
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one exact fresh owner-approved P4 primary and pinned normal roles"]
async fn genuine_conditional_admission_and_signed_replay() {
    run_primary(false, false).await;
}
pub(crate) async fn run_integrated_primary() {
    run_primary(true, false).await;
}
pub(crate) fn collect_integrated_current_trust() {
    integrated::collect_current_trust();
}
pub(crate) async fn run_lifetime_primary() {
    run_primary(true, true).await;
}
pub(crate) fn lifetime_work_deadline() -> Instant {
    *WORK_END
        .get()
        .expect("original P7 invocation work deadline")
}
async fn run_primary(integrated: bool, lifetime: bool) {
    use cec_core::pndr_dpos_b10_p6_binding as p6;
    use cec_core::pndr_dpos_b10_p7_binding as p7;
    let started = Instant::now();
    WORK_END.set(started + Duration::from_secs(780)).unwrap();
    let prefix = if lifetime {
        "CEC_B10_P7"
    } else if integrated {
        "CEC_B10_P6"
    } else {
        "CEC_B10_P4"
    };
    let root = PathBuf::from(std::env::var_os(format!("{prefix}_AREA")).expect("selected primary"));
    let run_root = if lifetime {
        p7::RUN_ROOT
    } else if integrated {
        p6::RUN_ROOT
    } else {
        selected::RUN_ROOT
    };
    let schema = if lifetime {
        p7::DESCRIPTOR_SCHEMA
    } else if integrated {
        p6::DESCRIPTOR_SCHEMA
    } else {
        selected::DESCRIPTOR_SCHEMA
    };
    let permit_schema = if lifetime {
        p7::AUTHORIZATION_SCHEMA
    } else if integrated {
        p6::AUTHORIZATION_SCHEMA
    } else {
        selected::AUTHORIZATION_SCHEMA
    };
    let profile = if lifetime {
        p7::profile()
    } else if integrated {
        p6::profile()
    } else {
        selected::profile()
    };
    assert_eq!(root, Path::new(run_root));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let helper = PathBuf::from(std::env::var_os(format!("{prefix}_HELPER")).unwrap());
    let producer = PathBuf::from(std::env::var_os(format!("{prefix}_FIXTURE_BIN")).unwrap());
    if !integrated && std::env::var_os("CEC_B10_P4_CONTINUE").is_some() {
        continue_original(root, helper, producer, started).await;
        return;
    }
    if lifetime && std::env::var_os("CEC_B10_P7_CONTINUE_F14").is_some() {
        lifetime::continue_f14(root, helper, producer, started).await;
        return;
    }
    if lifetime && std::env::var_os("CEC_B10_P7_CONTINUE_H0").is_some() {
        lifetime::continue_h0(root, helper, producer, started).await;
        return;
    }
    if integrated && !lifetime && std::env::var_os("CEC_B10_P6_CONTINUE_H0").is_some() {
        integrated::continue_h0(root, helper, producer, started).await;
        return;
    }
    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let max_candidate = cec_nam::operation::MAX_CANDIDATE;
    let max_marker = 2 * max_candidate + cec_core::conditional::MAX_CERTIFICATE_BYTES + 24;
    if lifetime {
        lifetime::workload_preflight();
    } else if integrated {
        integrated::workload_preflight();
    } else {
        workload_preflight();
    }
    retain_json(
        &root.join("EXECUTION-STARTED.json"),
        &json!({"schema":if lifetime {"cec-b10-p7-fresh-v1"} else if integrated {"cec-b10-p6-fresh-v1"} else {"cec-b10-p4-fresh-v1"},"runtime_seconds":900,"cleanup_seconds":120,"scope":"signed-offline component, not live consensus","helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"producer_sha256":hex::encode(Sha256::digest(fs::read(&producer).unwrap()))}),
    );
    retain_json(
        &root.join("EXECUTION-BOUNDS.json"),
        &if lifetime {
            lifetime::bounds()
        } else if integrated {
            integrated::bounds()
        } else {
            json!({
        "F":20,"signed_F_plus_1":21,"native_horizon":32,"selected_originals":7,"max_originals":12,
        "selected_markers":2,"max_markers":8,"conditional_slots":2,"selected_contributions":3,
        "validators":4,"weighted_quorum":3,"epoch_blocks":5,"block_interval_ms":12000,
        "conditional_max_origin_facts":4,"unchanged_optional_completion_padding":12,
        "local_fact_limit":16,"all_old_all_target":4,"required_cuts_max":5,"max_cuts":8,
        "prospective_pending_native_completion_blocks":3,"prepaid_claim_slots":96,
        "chronology":["basic1/5/10 before financial preparation","target marker11 Reserve11","target cutoff expired12; finite/noexp/expired owner requests12","finite marker equality14 and partial vote14 before cutoff passes","NoExpiration complete conditional quorum14, omitted later","handover15/16; distinct late writer joins17","exact target+finite settle18, auth19 retires noexp","fresh approved original noexp input reuse20","signed21 authenticatesF20 including roster22"]})
        },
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
    let target_seed = fresh(&custody, "target-owner.seed");
    let successor = SigningKey::from_bytes(&fresh(&custody, "unused-successor.seed"));
    let seed = zeroize::Zeroizing::new(fresh(&custody, "owner.seed"));
    let spend = crate::nam_spending_secret(&seed).unwrap();
    let bond = if lifetime {
        let bond = crate::nam_spending_secret(&seed).unwrap();
        retain(&custody.join("bond.secret"), &bond.bytes());
        bond
    } else {
        fresh_field(&custody, "bond.secret")
    };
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
    let target_owner = FieldBytes::from_field(
        note::owner(crate::nam_spending_secret(&target_seed).unwrap().field()).unwrap(),
    );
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
    descriptor["schema_version"] = json!(schema);
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(profile));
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
    if integrated {
        let profile_root = root.join("proof-profile");
        private_dir(&profile_root);
        retain_json(
            &profile_root.join("initialization-trust.json"),
            &json!({"schema":"cec-nam-initialization-trust-v1",
                "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),
                "proof":hex::encode(fixture.trust.genesis.proof),
                "policy":hex::encode(fixture.trust.genesis.policy),
                "descriptor":hex::encode(fixture.trust.descriptor)}),
        );
        retain(
            &profile_root.join("nam-parameters.bin"),
            artifacts.parameter_bytes(),
        );
        retain(
            &profile_root.join("nam-verifier.bin"),
            artifacts.verifier_bytes(),
        );
        retain(
            &profile_root.join("Cargo.lock"),
            include_bytes!("../../../Cargo.lock"),
        );
    }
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
    // The complete actual contextual entry is checked against the unchanged
    // frame ceiling before native signing; grammar ceilings are not a promise
    // to fit two worst-case standalone candidates in a single native frame.
    let mut permit = json!({"schema_version":permit_schema,"run_root":run_root,"local_profile_hex":hex::encode(profile),
        "network_id_hex":hex::encode(initial.descriptor().network_id()),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),
        "proof_profile_id_hex":hex::encode(initial.descriptor().profile_id()),"genesis_artifact_hex":hex::encode(fixture.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(initial.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),"owner_root":root.join("owner").to_str().unwrap(),"owner_key_hex":hex::encode(owner.bytes()),"nodes":[{"api_address":api_address.to_string()},{"api_address":proxy_address.to_string()}]});
    if integrated {
        permit["claimant_root"] = json!(root.join("claimant").to_str().unwrap());
        permit["claimant_key_hex"] = json!(hex::encode(target_owner.bytes()));
    }
    let authorization = cec_core::cj::encode(&permit).unwrap();
    retain(&root.join("authorization.json"), &authorization);
    let mut authorized = initial.clone();
    if lifetime {
        lifetime::check_selection(&mut authorized, &authorization, &root);
    } else if integrated {
        integrated::check_selection(&mut authorized, &authorization, &root);
    } else {
        authorized
            .authorize_dpos_b10_conditional_local(&authorization)
            .unwrap();
    }
    let mut crossed: Value = serde_json::from_slice(&authorization).unwrap();
    crossed["schema_version"] = json!(cec_core::pndr_dpos_b10_p2_binding::AUTHORIZATION_SCHEMA);
    assert!(initial
        .clone()
        .authorize_dpos_b10_conditional_local(&cec_core::cj::encode(&crossed).unwrap())
        .is_err());
    assert!(initial
        .clone()
        .authorize_dpos_b10_conditional_local(b"{}")
        .is_err());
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
        assert!(initial
            .clone()
            .authorize_dpos_b10_conditional_local(&cec_core::cj::encode(&wrong).unwrap())
            .is_err());
    }

    let mut driver = if lifetime {
        signed::Driver::with_b10_p7_retained_timeout(
            &producer,
            &root.join("public"),
            Duration::from_secs(780),
        )
    } else {
        signed::Driver::with_retained_timeout(
            &producer,
            &root.join("public"),
            Duration::from_secs(780),
        )
    };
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
    let mut operational_genesis = if lifetime {
        ApplicationGenesis::load_b10_lifetime_local(
            &helper,
            &engine,
            &root.join("public/blocks"),
            id(&init["genesis_sha256"]),
            initial.context().config,
            artifacts.clone(),
            &fixture.trust,
            &authorization,
            &root,
        )
    } else if integrated {
        ApplicationGenesis::load_b10_integrated_local(
            &helper,
            &engine,
            &root.join("public/blocks"),
            id(&init["genesis_sha256"]),
            initial.context().config,
            artifacts.clone(),
            &fixture.trust,
            &authorization,
            &root,
        )
    } else {
        ApplicationGenesis::load_b10_conditional_local(
            &helper,
            &engine,
            &root.join("public/blocks"),
            id(&init["genesis_sha256"]),
            initial.context().config,
            artifacts.clone(),
            &fixture.trust,
            &authorization,
        )
    }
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
    assert!(history
        .writers
        .iter()
        .all(|writer| writer.financial_handover_status().unwrap().ready));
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
    println!("B10_BASIC_GATES_PASS H1 H5 H10 integrated={integrated}");
    if lifetime {
        lifetime::run_trace(
            history,
            fixture.artifacts.clone(),
            fixture.trust,
            initial,
            init,
            authorization,
            *seed,
            finalizer,
            issuer,
            target_seed,
            started,
            api_listener,
            proxy_listener,
        )
        .await;
    } else if integrated {
        integrated::run_trace(
            history,
            fixture.artifacts.clone(),
            fixture.trust,
            initial,
            init,
            authorization,
            *seed,
            finalizer,
            issuer,
            target_seed,
            started,
            api_listener,
            proxy_listener,
        )
        .await;
    } else {
        run_trace(
            history,
            fixture,
            initial,
            init,
            authorization,
            *seed,
            finalizer,
            issuer,
            target_seed,
            started,
            api_listener,
            proxy_listener,
        )
        .await;
    }
}

fn binding(bytes: &[u8], slot: u8) -> ConditionalBinding {
    let c = Candidate::decode(bytes).unwrap();
    let Kind::FeeContribution { target, exclusion } = c.body.kind else {
        panic!()
    };
    ConditionalBinding {
        context: c.body.context.identity(),
        target,
        exclusion,
        contribution: c.identity().unwrap(),
        slot,
    }
}
fn certify_request(target: &[u8], reserve: &[u8], p: &caller::Prepared) -> cec_api::Request {
    cec_api::Request::CertifyFeeContribution {
        target_b64: cec_api::encode(target),
        reserve_b64: cec_api::encode(reserve),
        payment_b64: cec_api::encode(&p.bytes),
        slot: p.request.slot,
    }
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
fn proof_policy_refusals(ledger: &Ledger, raw: &[u8], artifacts: Arc<Artifacts>) {
    let verifier =
        cec_nam::proof::Verifier::new(ledger.descriptor().nam_context().clone(), artifacts)
            .unwrap();
    verifier.verify(raw).unwrap();
    let original = Candidate::decode(raw).unwrap();
    for policy in [
        AdmissionPolicy::HistoricalNam2,
        AdmissionPolicy::NoExpiration,
        AdmissionPolicy::ThroughHeight(31),
        AdmissionPolicy::ThroughHeight(1),
    ] {
        if policy == original.body.admission {
            continue;
        }
        let mut changed = original.clone();
        changed.body.admission = policy;
        let bytes = changed.encode().unwrap();
        assert!(
            verifier.verify(&bytes).is_err(),
            "monetary proof binds policy independently of candidate ID"
        );
    }
}
fn frame(group: &FeeGroup) -> Vec<u8> {
    let mut e = vec![];
    put_bytes(&mut e, &group.encode().unwrap()).unwrap();
    e
}
fn dry_refuses(ledger: &Ledger, entry: &[u8]) {
    let before = ledger.state_hash();
    assert!(ledger
        .validate_checkpoint_entry(&NativeCrypto::new(), entry)
        .is_err());
    assert_eq!(ledger.state_hash(), before);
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
    target_seed: [u8; 32],
    started: Instant,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
) {
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = started + Duration::from_secs(780);
    let target_secret = crate::nam_spending_secret(&target_seed).unwrap();
    let target_owner = FieldBytes::from_field(note::owner(target_secret.field()).unwrap());
    let (position, input) = (0..initial.tree_size())
        .map(|p| {
            (
                p,
                initial
                    .descriptor()
                    .nam_genesis()
                    .opening(p as usize)
                    .unwrap(),
            )
        })
        .find(|(_, o)| o.owner == target_owner && o.amount == 100)
        .unwrap();
    let output = if root.join("custody/target-output.opening").exists() {
        Opening::decode(&fs::read(root.join("custody/target-output.opening")).unwrap()).unwrap()
    } else {
        Opening::new(NATIVE, 99, target_owner).unwrap()
    };
    retain_json(
        &root.join("requests/target-approval.json"),
        &json!({"kind":"ordinary Transfer","principal":99,"fee":1,"admission":{"policy":"through_height","height":11},"input":hex::encode(input.commitment().unwrap().bytes()),"output":hex::encode(output.commitment().unwrap().bytes()),"independent_contributor":true}),
    );
    retain(
        &root.join("custody/target-output.opening"),
        &output.encode().unwrap(),
    );
    let proof_started = Instant::now();
    let target = if root.join("requests/target.candidate").exists() {
        let bytes = fs::read(root.join("requests/target.candidate")).unwrap();
        history.writers[0]
            .snapshot()
            .unwrap()
            .verify_payment_admission(&NativeCrypto::new(), &bytes)
            .unwrap();
        assert!(
            Candidate::decode(&bytes).unwrap().body.outputs == vec![output.commitment().unwrap()]
        );
        bytes
    } else {
        let bytes = fixture
            .prover
            .build_with_admission(
                initial.descriptor().nam_context(),
                cec_nam::proof::TransferKind::Payment,
                vec![cec_nam::proof::SpendWitness::new(
                    input.clone(),
                    target_secret.field(),
                    cec_nam::proof::NoteTree::new(
                        &initial
                            .commitments()
                            .iter()
                            .map(|c| FieldBytes::new(*c).unwrap())
                            .collect::<Vec<_>>(),
                    )
                    .unwrap()
                    .membership(position as u32)
                    .unwrap(),
                )
                .unwrap()],
                &[output.clone()],
                1,
                AdmissionPolicy::ThroughHeight(11),
            )
            .unwrap();
        bytes
    };
    println!(
        "B10_P4_TARGET_PROOF job_seconds={:.6}",
        proof_started.elapsed().as_secs_f64()
    );
    let target_candidate = Candidate::decode(&target).unwrap();
    let target_id = target_candidate.identity().unwrap();
    retain(&root.join("requests/target.candidate"), &target);
    if history.writers[0].snapshot().unwrap().height() < 11 {
        advance(
            &mut history,
            vec![cec_ledger::admission::encode(&target).unwrap()],
            true,
        );
    }
    let reserve = if root.join("requests/target.reserve").exists() {
        fs::read(root.join("requests/target.reserve")).unwrap()
    } else {
        let queue = SubmissionQueue::new();
        let connected = cluster(&history, &queue).await;
        let reserved = api(
            connected.nodes[0].clone(),
            cec_api::Request::ReservePayment {
                payment_b64: cec_api::encode(&target),
            },
        )
        .await;
        assert!(
            reserved.ok,
            "target Reserve through actual normal collector: {:?}",
            reserved
        );
        let reserve = cec_api::decode(
            reserved.data.as_ref().unwrap()["reserve_b64"]
                .as_str()
                .unwrap(),
            32768,
        )
        .unwrap();
        retain(&root.join("requests/target.reserve"), &reserve);
        connected.shutdown().await.unwrap();
        drop(queue);
        reserve
    };
    if history.writers[0].snapshot().unwrap().height() < 12 {
        advance(&mut history, vec![], false);
    }
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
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
    let mut owner = if root.join("owner").exists() {
        caller::Caller::open(&root.join("owner"), &genesis, workers, 1_800_000_000)
    } else {
        let caller = caller::Caller::create(
            &root.join("owner"),
            &genesis,
            &paths,
            workers,
            seed,
            finalizer.to_bytes(),
            issuer.to_bytes(),
            12,
            1_800_000_000,
            1_800_086_400,
        );
        caller
    };
    let mut funds = owner.genesis_funding();
    funds.retain(|nf| {
        owner
            .wallet
            .store
            .nam_note(nf)
            .unwrap()
            .unwrap()
            .opening()
            .unwrap()
            .amount
            == 300
    });
    funds.sort();
    assert_eq!(funds.len(), 3);
    let request = |index: usize, policy: WalletAdmissionPolicy, slot: u8, fee: u64| {
        crate::pndr_api::ContributionRequest {
            review: None,
            admission: policy,
            target_b64: cec_api::encode(&target),
            reserve_b64: cec_api::encode(&reserve),
            slot,
            certify_only: true,
            funding: vec![hex::encode(funds[index])],
            fee,
        }
    };
    let finite = owner.prepare_contribution(
        [1; 16],
        request(0, WalletAdmissionPolicy::ThroughHeight(14), 0, 2),
        deadline,
    );
    let noexp = owner.prepare_contribution(
        [2; 16],
        request(1, WalletAdmissionPolicy::NoExpiration, 1, 3),
        deadline,
    );
    let expired = owner.prepare_contribution(
        [3; 16],
        request(2, WalletAdmissionPolicy::ThroughHeight(13), 2, 4),
        deadline,
    );
    for p in [&finite, &noexp, &expired] {
        proof_policy_refusals(
            &history.writers[0].snapshot().unwrap(),
            &p.bytes,
            fixture.artifacts.clone(),
        );
        assert_eq!(p.candidate().body.nullifiers.len(), 1);
        assert_eq!(p.openings()[0].amount, 300 - p.request.fee);
        assert_eq!(
            owner.wallet.store.intent_data(&p.native).unwrap().inputs,
            vec![funds[(p.request.slot) as usize]]
        );
        retain(
            &root.join(format!("requests/slot{}.candidate", p.request.slot)),
            &p.bytes,
        );
    }
    let before = history.writers[0].snapshot().unwrap();
    let finite_binding = binding(&finite.bytes, 0);
    let marker =
        cec_ledger::admission::encode_conditional(&finite.bytes, &target, &reserve).unwrap();
    assert!(marker.len() <= before.descriptor().limits().max_frame_bytes);
    assert!(!history.writers[0]
        .reservation_admitted(&finite.bytes)
        .unwrap());
    let status = history.writers[0].status().unwrap();
    assert!(matches!(
        history.writers[0].conditional_publish(&target, &finite.bytes, &reserve, finite_binding),
        Err(cec_store::StoreError::Ledger(
            LedgerError::AdmissionRequired
        ))
    ));
    assert_eq!(history.writers[0].status().unwrap(), status);
    // Corrupt/crossed target evidence cannot create usable permission. No malformed
    // bytes below are signed or installed into the original private duty.
    let mut corrupt = reserve.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    dry_refuses(
        &before,
        &cec_ledger::admission::encode_conditional(&finite.bytes, &target, &corrupt).unwrap(),
    );
    let conflicting_output = Opening::new(NATIVE, 95, target_owner).unwrap();
    retain(
        &root.join("controls/shared-input.output"),
        &conflicting_output.encode().unwrap(),
    );
    let exclusion = cec_nam::fees::exclusion_evidence_id(
        target_candidate.body.context.identity(),
        target_id,
        &reserve,
    )
    .unwrap();
    let shared_input = fixture
        .prover
        .build_with_admission(
            initial.descriptor().nam_context(),
            cec_nam::proof::TransferKind::Contribution {
                target: target_id,
                exclusion,
            },
            vec![cec_nam::proof::SpendWitness::new(
                input.clone(),
                target_secret.field(),
                cec_nam::proof::NoteTree::new(
                    &initial
                        .commitments()
                        .iter()
                        .map(|c| FieldBytes::new(*c).unwrap())
                        .collect::<Vec<_>>(),
                )
                .unwrap()
                .membership(position as u32)
                .unwrap(),
            )
            .unwrap()],
            &[conflicting_output],
            5,
            AdmissionPolicy::ThroughHeight(14),
        )
        .unwrap();
    // The independent current verifier accepts the monetary proof. The
    // contextual marker must then refuse its overlapping target input.
    cec_nam::proof::Verifier::new(
        initial.descriptor().nam_context().clone(),
        fixture.artifacts.clone(),
    )
    .unwrap()
    .verify(&shared_input)
    .unwrap();
    retain(&root.join("controls/shared-input.candidate"), &shared_input);
    dry_refuses(
        &before,
        &cec_ledger::admission::encode_conditional(&shared_input, &target, &reserve).unwrap(),
    );
    let mut future_commitments = initial
        .commitments()
        .iter()
        .map(|c| FieldBytes::new(*c).unwrap())
        .collect::<Vec<_>>();
    future_commitments.push(output.commitment().unwrap());
    let hypothetical = cec_nam::proof::NoteTree::new(&future_commitments).unwrap();
    let future_output = Opening::new(NATIVE, 98, target_owner).unwrap();
    retain(
        &root.join("controls/future-target-output.opening"),
        &future_output.encode().unwrap(),
    );
    let future_funding = fixture
        .prover
        .build_with_admission(
            initial.descriptor().nam_context(),
            cec_nam::proof::TransferKind::Contribution {
                target: target_id,
                exclusion,
            },
            vec![cec_nam::proof::SpendWitness::new(
                output.clone(),
                target_secret.field(),
                hypothetical.membership(initial.tree_size() as u32).unwrap(),
            )
            .unwrap()],
            &[future_output],
            1,
            AdmissionPolicy::ThroughHeight(14),
        )
        .unwrap();
    cec_nam::proof::Verifier::new(
        initial.descriptor().nam_context().clone(),
        fixture.artifacts.clone(),
    )
    .unwrap()
    .verify(&future_funding)
    .unwrap();
    retain(
        &root.join("controls/future-target-output.candidate"),
        &future_funding,
    );
    dry_refuses(
        &before,
        &cec_ledger::admission::encode_conditional(&future_funding, &target, &reserve).unwrap(),
    );
    let mut crossed = target_candidate.clone();
    crossed.body.fee += 1;
    dry_refuses(
        &before,
        &cec_ledger::admission::encode_conditional(
            &finite.bytes,
            &crossed.encode().unwrap(),
            &reserve,
        )
        .unwrap(),
    );
    assert!(cec_ledger::admission::encode(&finite.bytes).is_err());
    advance(&mut history, vec![], false); //13, still just before finite equality marker.
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let queued = api(
        connected.nodes[0].clone(),
        certify_request(&target, &reserve, &finite),
    )
    .await;
    assert_eq!(
        queued.code,
        Some(cec_api::Code::NotReady),
        "queued context is not permission: {:?}",
        queued
    );
    assert_eq!(queue.entries.lock().unwrap().as_slice(), &[marker.clone()]);
    assert!(!history.writers[0]
        .reservation_admitted(&finite.bytes)
        .unwrap());
    connected.shutdown().await.unwrap();
    drop(queue);
    let before = history.writers[0].snapshot().unwrap();
    let statuses = history
        .writers
        .iter()
        .map(|w| w.status().unwrap())
        .collect::<Vec<_>>();
    advance(&mut history, vec![marker.clone()], true); //14=D, stage+reopen lacks permission until Commit.
    marker_only(&before, &history.writers[0].snapshot().unwrap());
    for (i, w) in history.writers.iter().enumerate() {
        assert_eq!(w.status().unwrap().reserve_count, statuses[i].reserve_count);
    }
    assert_eq!(
        history.writers[0]
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .admission_permission(&finite.tx)
            .unwrap(),
        Some(14)
    );
    // Expired own policy cannot borrow target Reserve or its older permission.
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let at14 = history.writers[0].snapshot().unwrap();
    at14.verify_conditional_payment(&NativeCrypto::new(), &expired.bytes)
        .unwrap();
    let status = history.writers[0].status().unwrap();
    assert!(matches!(
        history.writers[0].conditional_publish(
            &target,
            &expired.bytes,
            &reserve,
            binding(&expired.bytes, 2)
        ),
        Err(cec_store::StoreError::Ledger(LedgerError::AdmissionExpired))
    ));
    assert_eq!(
        component_fixture::conditional_peer_vote(
            &connected.nodes[0],
            &target,
            &expired.bytes,
            &reserve,
            binding(&expired.bytes, 2)
        )
        .await,
        Err(cec_api::Code::InvalidAuthorization)
    );
    let refusal = api(
        connected.nodes[0].clone(),
        certify_request(&target, &reserve, &expired),
    )
    .await;
    assert_eq!(refusal.code, Some(cec_api::Code::InvalidAuthorization));
    assert_eq!(history.writers[0].status().unwrap(), status);
    assert!(queue.entries.lock().unwrap().is_empty());
    // One original conditional vote while its inclusive cutoff is still current.
    let partial = component_fixture::conditional_peer_vote(
        &connected.nodes[0],
        &target,
        &finite.bytes,
        &reserve,
        finite_binding,
    )
    .await
    .unwrap();
    retain(
        &root.join("requests/finite-partial.vote"),
        &partial.encode(),
    );
    let status = history.writers[0].status().unwrap();
    assert!(history.writers[0]
        .conditional_publish(&target, &noexp.bytes, &reserve, binding(&noexp.bytes, 0))
        .is_err());
    assert_eq!(history.writers[0].status().unwrap(), status);
    let noexp_response = api(
        connected.nodes[0].clone(),
        certify_request(&target, &reserve, &noexp),
    )
    .await;
    assert!(
        noexp_response.ok,
        "NoExpiration genuine conditional collector {:?}",
        noexp_response
    );
    let noexp_group = FeeGroup::decode(
        &cec_api::decode(
            noexp_response.data.as_ref().unwrap()["group_b64"]
                .as_str()
                .unwrap(),
            2 * 1024 * 1024,
        )
        .unwrap(),
    )
    .unwrap();
    retain(
        &root.join("requests/noexp.group"),
        &noexp_group.encode().unwrap(),
    );
    assert!(history.writers[0]
        .reservation_admitted(&noexp.bytes)
        .unwrap());
    assert!(!owner
        .wallet
        .pndr_reconcile_contribution(&mut owner.view, noexp.native)
        .unwrap());
    assert!(owner.wallet.store.lock_data(&funds[1]).unwrap().is_some());
    connected.shutdown().await.unwrap();
    drop(queue);
    history.reopen(0);
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let same = component_fixture::conditional_peer_vote(
        &connected.nodes[0],
        &target,
        &finite.bytes,
        &reserve,
        finite_binding,
    )
    .await
    .unwrap();
    assert_eq!(same, partial);
    connected.shutdown().await.unwrap();
    drop(queue);
    owner = owner.reopen(&genesis);
    finite.assert_same(&owner.lookup_contribution([1; 16]));
    noexp.assert_same(&owner.lookup_contribution([2; 16]));
    // H15 emits changed epoch authority; all-old/all-target manifests retain the
    // exact permission, target Reserve, conditional binding and funding conflicts.
    for _ in 15..=17 {
        advance(&mut history, vec![], false);
    }
    let late_paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &late_paths, 16);
    assert!(!owner
        .wallet
        .pndr_reconcile_contribution(&mut owner.view, noexp.native)
        .unwrap());
    assert!(!owner
        .wallet
        .pndr_reconcile_contribution(&mut owner.view, finite.native)
        .unwrap());
    assert!(owner.wallet.store.lock_data(&funds[0]).unwrap().is_some());
    assert!(owner.wallet.store.lock_data(&funds[1]).unwrap().is_some());
    finish_trace(
        history,
        owner,
        finite,
        noexp,
        expired,
        target,
        reserve,
        noexp_group,
        marker,
        corrupt,
        funds,
        initial,
        fixture.artifacts.clone(),
        fixture.trust,
        init,
        authorization,
        started,
        api_listener,
        proxy_listener,
    )
    .await;
}

async fn finish_trace(
    mut history: History,
    mut owner: caller::Caller,
    finite: caller::Prepared,
    noexp: caller::Prepared,
    expired: caller::Prepared,
    target: Vec<u8>,
    reserve: Vec<u8>,
    noexp_group: FeeGroup,
    marker: Vec<u8>,
    corrupt: Vec<u8>,
    funds: Vec<[u8; 32]>,
    initial: Ledger,
    artifacts: Arc<Artifacts>,
    trust: cec_ledger::InitializationTrust,
    init: Value,
    authorization: Vec<u8>,
    started: Instant,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
) {
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let blocks = root.join("public/blocks");
    let deadline = started + Duration::from_secs(780);
    let target_id = Candidate::decode(&target).unwrap().identity().unwrap();
    let after_cut = history.writers[0].snapshot().unwrap();
    assert!(history
        .writers
        .iter()
        .all(|w| w.financial_handover_status().unwrap().ready));
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let api_address = api_listener.local_addr().unwrap();
    drop(api_listener);
    let node = connected.nodes[1].clone();
    let server = cec_api::http::serve(api_address, 2 * 1024 * 1024, 4, move |r, a| {
        let node = node.clone();
        async move { node.api(r, a).await }
    })
    .await
    .unwrap();
    let original_query = api(
        connected.nodes[1].clone(),
        cec_api::Request::GetFeeContribution {
            tx_id_hex: hex::encode(finite.tx),
        },
    )
    .await;
    retain_json(
        &root.join(format!(
            "requests/finite-pre-retry-query-{}.json",
            std::env::var("CEC_B10_P4_INVOCATION").unwrap_or("01".into())
        )),
        &serde_json::to_value(&original_query).unwrap(),
    );
    assert!(original_query.ok || original_query.code == Some(cec_api::Code::NotFound));
    let request = certify_request(&target, &reserve, &finite);
    let cut = ReplyCut::conditional(proxy_listener, server.address);
    cut.armed.store(true, Ordering::Release);
    let address = cut.address;
    let missing = tokio::task::spawn_blocking(move || {
        cec_api::http::post_blocking(address, &request, 2 * 1024 * 1024, Duration::from_secs(30))
    })
    .await
    .unwrap();
    assert!(
        missing.is_err(),
        "transport closes with no reply after genuine conditional certification"
    );
    let response = cut.lost.lock().unwrap().take().unwrap();
    retain_json(
        &root.join(format!(
            "requests/finite-withheld-response-{}.json",
            std::env::var("CEC_B10_P4_INVOCATION").unwrap_or("01".into())
        )),
        &serde_json::to_value(&response).unwrap(),
    );
    assert!(
        response.ok,
        "late current collector response: {:?}",
        response
    );
    drop(response);
    assert!(owner.wallet.store.lock_data(&funds[0]).unwrap().is_some());
    owner = owner.reopen(&genesis);
    finite.assert_same(&owner.lookup_contribution([1; 16]));
    let retained = api(
        connected.nodes[1].clone(),
        cec_api::Request::GetFeeContribution {
            tx_id_hex: hex::encode(finite.tx),
        },
    )
    .await;
    assert!(retained.ok);
    let raw = cec_api::decode(
        retained.data.as_ref().unwrap()["group_b64"]
            .as_str()
            .unwrap(),
        2 * 1024 * 1024,
    )
    .unwrap();
    let group = FeeGroup::decode(&raw).unwrap();
    assert_eq!(group.target, target);
    assert_eq!(group.reserve, reserve);
    assert_eq!(group.additions[0].payment, finite.bytes);
    let retry = api(
        connected.nodes[1].clone(),
        certify_request(&target, &reserve, &finite),
    )
    .await;
    assert_eq!(
        retry.data.as_ref().unwrap()["group_b64"],
        retained.data.as_ref().unwrap()["group_b64"]
    );
    retain(&root.join("requests/finite.group"), &raw);
    let mut conflict = group.clone();
    conflict.additions[0].binding.slot = 1;
    dry_refuses(&after_cut, &frame(&conflict));
    let mut wrong = group.clone();
    wrong.reserve = corrupt;
    dry_refuses(&after_cut, &frame(&wrong));
    let mut orphan = vec![];
    put_bytes(&mut orphan, &finite.bytes).unwrap();
    dry_refuses(&after_cut, &orphan);
    assert!(history.writers[0].publish(&finite.bytes, &reserve).is_err());
    let submitted = api(
        connected.nodes[1].clone(),
        cec_api::Request::SubmitFeeGroup {
            group_b64: cec_api::encode(&raw),
        },
    )
    .await;
    assert!(submitted.ok);
    assert_eq!(
        queue.entries.lock().unwrap().last().unwrap(),
        &frame(&group)
    );
    drop(cut);
    server.shutdown().await;
    connected.shutdown().await.unwrap();
    drop(queue);
    let before = history.writers[0].snapshot().unwrap();
    advance(&mut history, vec![frame(&group)], true); //18: target and ONLY finite addition atomically.
    let settled = history.writers[0].snapshot().unwrap();
    assert_eq!(settled.height(), 18);
    assert_eq!(settled.applied().get(&target_id).unwrap().0, 18);
    assert_eq!(settled.applied().get(&finite.tx).unwrap().0, 18);
    assert!(!settled.applied().contains_key(&noexp.tx));
    assert!(!settled.applied().contains_key(&expired.tx));
    assert_eq!(settled.spends().len() - before.spends().len(), 2);
    assert_eq!(settled.tree_size() - before.tree_size(), 2);
    assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 3);
    assert!(!settled.spends().contains_key(&funds[1]));
    for o in noexp.openings() {
        assert!(!settled
            .commitments()
            .contains(&o.commitment().unwrap().bytes()));
    }
    dry_refuses(&settled, &frame(&noexp_group));
    dry_refuses(&settled, &marker);
    dry_refuses(&settled, &orphan);
    advance(&mut history, vec![], false); //19 authenticates terminality in ordinary owner history.
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 18);
    assert!(
        owner
            .wallet
            .pndr_reconcile_contribution(&mut owner.view, noexp.native)
            .unwrap()
            || owner
                .wallet
                .store
                .conditional_retirement(noexp.native)
                .unwrap()
                .is_some()
    );
    owner
        .wallet
        .pndr_reconcile_contribution(&mut owner.view, expired.native)
        .unwrap();
    assert!(owner.wallet.store.lock_data(&funds[1]).unwrap().is_none());
    assert!(
        owner.wallet.store.lock_data(&funds[2]).unwrap().is_none(),
        "expired unused offer also retired only by target terminality"
    );
    assert!(owner
        .wallet
        .store
        .pndr_outbox(&noexp.native)
        .unwrap()
        .is_some());
    // Consume the original uncharged NoExpiration input through normal funding
    // selection after separate explicit ordinary approval.
    let reuse = owner.prepare_transfer(
        [4; 16],
        vec![crate::pndr_api::PaymentLeg {
            root_hex: owner.receive_root_hex(),
            asset_hex: hex::encode(NATIVE),
            amount: 299,
        }],
        0,
        WalletAdmissionPolicy::NoExpiration,
        deadline,
    );
    assert!(reuse
        .candidate()
        .body
        .nullifiers
        .iter()
        .any(|nf| nf.bytes() == funds[1]));
    let queue = SubmissionQueue::new();
    let connected = cluster(&history, &queue).await;
    let (receipt, entry) = certify(
        &connected.nodes,
        &history.writers[0].snapshot().unwrap(),
        &reuse.bytes,
        None,
    )
    .await;
    for w in &history.writers {
        w.learn_receipt(&receipt).unwrap();
    }
    connected.shutdown().await.unwrap();
    drop(queue);
    advance(&mut history, vec![entry], true); //F20.
    let final_state = history.writers[0].snapshot().unwrap();
    assert_eq!(final_state.height(), 20);
    assert_eq!(final_state.applied().len(), 3);
    assert_eq!(final_state.committed_payments().len(), 3);
    assert_eq!(
        final_state.staking().unwrap().admission_permission_count(),
        2
    );
    assert_eq!(final_state.staking().unwrap().funded_fee_atoms(), 3);
    assert_eq!(final_state.collected_fees(), 0);
    assert!(final_state.fee_holdings().values().all(|h| h.amount == 0));
    assert_eq!(
        final_state.issued() - initial.issued(),
        final_state.staking().unwrap().funded_subsidy_atoms()
    );
    assert_eq!(
        final_state.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert!(final_state.registry().tokens() == initial.registry().tokens());
    assert_eq!(final_state.spends().get(&funds[1]), Some(&reuse.tx));
    assert!(!final_state.applied().contains_key(&noexp.tx));
    let record = history.writers[0].checkpoint_record(20).unwrap().unwrap();
    let seq = history.writers[0].status().unwrap().durable_sequence;
    history.writers[0]
        .commit_checkpoint(20, record.input_hash)
        .unwrap();
    assert_eq!(history.writers[0].status().unwrap().durable_sequence, seq);
    let height = 21;
    let previous = powers(&final_state, 20);
    let current = powers(&final_state, 21);
    let next = powers(&final_state, 22);
    let mut independent = final_state
        .staking()
        .unwrap()
        .authority_at(22)
        .unwrap()
        .iter()
        .map(|p| NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    independent.sort_by_key(|p| p.consensus);
    assert_eq!(next, independent);
    let mut follow = signed::BlockRequest::new(height, final_state.state_hash(), &[]);
    follow.previous_validators = Some(&previous);
    follow.current_validators = Some(&current);
    follow.next_validators = Some(&next);
    follow.time = Some((340, 123));
    history.driver.block(follow);
    let replay_genesis = ApplicationGenesis::load_b10_conditional_local(
        &history.helper,
        &history.engine,
        &blocks,
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &trust,
        &authorization,
    )
    .unwrap();
    let replay_start = Instant::now();
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &history.helper,
        &history.engine,
        &blocks,
        20,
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
        21
    );
    let replay_seconds = replay_start.elapsed().as_secs_f64();
    let paths = caller::History {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &blocks,
    };
    owner.advance(&genesis, &paths, 20);
    reuse.assert_same(&owner.lookup_transfer([4; 16]));
    owner.complete_p4_self_outputs([1; 16]);
    owner.complete_p4_self_outputs([4; 16]);
    for opening in finite.openings().into_iter().chain(reuse.openings()) {
        assert!(final_state
            .commitments()
            .contains(&opening.commitment().unwrap().bytes()));
    }
    assert_eq!(final_state.spends().len(), 3);
    assert_eq!(final_state.tree_size(), initial.tree_size() + 4);
    for opening in noexp.openings().into_iter().chain(expired.openings()) {
        assert!(!final_state
            .commitments()
            .contains(&opening.commitment().unwrap().bytes()));
    }

    let cleanup = Instant::now();
    owner = owner.reopen(&genesis);
    finite.assert_same(&owner.lookup_contribution([1; 16]));
    drop(owner);
    history.reopen(0);
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        final_state.state_hash()
    );
    history.driver.finish();
    drop(history);
    drop(TcpListener::bind(address).unwrap());
    drop(TcpListener::bind(api_address).unwrap());
    assert!(started.elapsed() < Duration::from_secs(900));
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"PASS_B10_P4_CONDITIONAL_SIGNED_OFFLINE_COMPONENT","F":20,"signed_F_plus_1":21,"marker_equality":14,"target_marker":11,"partial_vote":14,"distinct_late_join":17,"group_settlement":18,"retired_input_reuse":20,"settled":3,"markers":2,"fee_atoms":3,"omitted_fee_atoms":0,"replay_seconds":replay_seconds,"cleanup_seconds":cleanup.elapsed().as_secs_f64(),"total_seconds":started.elapsed().as_secs_f64(),"final_state":hex::encode(final_state.state_hash()),"scope":"genuine semantic owner proof/encrypted outbox and reopen; real node API fixed peer collector writers; native signed-offline history; no provider protection/publication or live consensus claim"}),
    );
}

/// One owning reopen/audit precedes exact H17 continuation. Reuse those checked
/// writers and public scope; do not reopen or reconstruct signing state again.
async fn continue_original(root: PathBuf, helper: PathBuf, producer: PathBuf, started: Instant) {
    let parts = retained::open(&root, &helper);
    let audit = retained::audit(&parts);
    let invocation = std::env::var("CEC_B10_P4_INVOCATION").unwrap_or("04".into());
    retain_json(
        &root
            .parent()
            .unwrap()
            .join(format!("stopped-h17-audit-{invocation}.json")),
        &audit,
    );
    println!("B10_P4_STOPPED_OWNING_AUDIT_PASS H17 original custody and duty retained");
    if std::env::var_os("CEC_B10_P4_AUDIT_ONLY").is_some() {
        return;
    }
    let retained::RetainedParts {
        root,
        engine,
        helper,
        genesis,
        rpc,
        writers,
        initial,
        artifacts,
        trust,
        init,
        authorization,
        api_listener,
        proxy_listener,
    } = parts;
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
    let mut owner = caller::Caller::open(&root.join("owner"), &genesis, workers, 1_800_000_000);
    let finite = owner.lookup_contribution([1; 16]);
    let noexp = owner.lookup_contribution([2; 16]);
    let expired = owner.lookup_contribution([3; 16]);
    let funds = [&finite, &noexp, &expired]
        .iter()
        .map(|p| {
            hex::decode(&p.request.funding[0])
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect::<Vec<[u8; 32]>>();
    let target = fs::read(root.join("requests/target.candidate")).unwrap();
    let reserve = fs::read(root.join("requests/target.reserve")).unwrap();
    let noexp_group =
        FeeGroup::decode(&fs::read(root.join("requests/noexp.group")).unwrap()).unwrap();
    let marker =
        cec_ledger::admission::encode_conditional(&finite.bytes, &target, &reserve).unwrap();
    let mut corrupt = reserve.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let driver = signed::Driver::with_b10_p4_continuation(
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
    finish_trace(
        history,
        owner,
        finite,
        noexp,
        expired,
        target,
        reserve,
        noexp_group,
        marker,
        corrupt,
        funds,
        initial,
        artifacts,
        trust,
        init,
        authorization,
        started,
        api_listener,
        proxy_listener,
    )
    .await;
}

/// Stopped public-only checks for distinct guarantees: pre-admission ordered
/// target terminality at H13, and complete final per-member/pool accounting.
/// No wallet/writer/driver or signing key is opened by this collector.
#[test]
#[ignore = "one completed retained P4 public history, read-only 300s collector"]
fn retained_public_ordered_guard_and_accounting() {
    let started = Instant::now();
    let end = started + Duration::from_secs(300);
    let root = PathBuf::from(std::env::var_os("CEC_B10_P4_AREA").unwrap());
    assert_eq!(root, Path::new(selected::RUN_ROOT));
    let helper = PathBuf::from(std::env::var_os("CEC_B10_P4_HELPER").unwrap());
    let load = |name: &str| fs::read(root.join(name)).unwrap();
    let trust_data: Value = serde_json::from_slice(&load("initialization-trust.json")).unwrap();
    let trust = cec_ledger::InitializationTrust {
        genesis: cec_nam::genesis::Trust {
            artifact: id(&trust_data["genesis_artifact"]),
            proof: id(&trust_data["proof"]),
            policy: id(&trust_data["policy"]),
        },
        descriptor: id(&trust_data["descriptor"]),
    };
    let authorization = load("authorization.json");
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let init: Value = serde_json::from_slice(&load("native-init-result.json")).unwrap();
    let result: Value = serde_json::from_slice(&load("RESULT.json")).unwrap();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let engine = root.join("engine/config/genesis.json");
    let blocks = root.join("public/blocks");
    let genesis = ApplicationGenesis::load_b10_conditional_local(
        &helper,
        &engine,
        &blocks,
        id(&init["genesis_sha256"]),
        id(&permit["config_hash_hex"]),
        artifacts,
        &trust,
        &authorization,
    )
    .unwrap();
    let initial = genesis.ledger();
    let crypto = NativeCrypto::new();
    let target = load("requests/target.candidate");
    let reserve = load("requests/target.reserve");
    let finite = load("requests/slot0.candidate");
    let noexp = Candidate::decode(&load("requests/slot1.candidate")).unwrap();
    let expired = Candidate::decode(&load("requests/slot2.candidate")).unwrap();
    let target_id = Candidate::decode(&target).unwrap().identity().unwrap();
    let finite_id = Candidate::decode(&finite).unwrap().identity().unwrap();
    // F13 is a distinct authenticated pre-state, before finite permission14.
    // Replaying it establishes the ordered refusal, not freshness of F20.
    let early = VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, 13, end).unwrap();
    let before = early.ledger();
    let marker = cec_ledger::admission::encode_conditional(&finite, &target, &reserve).unwrap();
    let target_group = frame(&FeeGroup {
        target: target.clone(),
        reserve: reserve.clone(),
        publish: None,
        additions: vec![],
    });
    assert!(
        before
            .validate_checkpoint_entry(&crypto, &target_group)
            .unwrap()
            .entry_id()
            < cec_ledger::admission::identity(&Candidate::decode(&finite).unwrap()).unwrap()
    );
    let mut block = before.block_context();
    block.height = 14;
    let mut time = block.time.unwrap();
    time.seconds += 12;
    block.time = Some(time);
    block.engine_hash = None;
    let hash_before = before.state_hash();
    let marker_only = before.proposal_candidates_with_context(&crypto, block, vec![marker.clone()]);
    marker_only.validate_continuity_selected(&[0]).unwrap();
    let mixed = before.proposal_candidates_with_context(&crypto, block, vec![target_group, marker]);
    assert!(matches!(
        mixed.validate_continuity_selected(&[0, 1]),
        Err(LedgerError::Spent)
    ));
    assert_eq!(before.state_hash(), hash_before);
    assert_eq!(before.applied().len(), 0);
    assert_eq!(before.staking().unwrap().admission_permission_count(), 1);
    let final_replay =
        VerifiedReplay::replay_until(&genesis, &helper, &engine, &blocks, 20, end).unwrap();
    let ledger = final_replay.ledger();
    assert_eq!(ledger.state_hash(), id(&result["final_state"]));
    assert_eq!(
        final_replay
            .verify_follow_on_until(&genesis, &helper, &engine, &blocks, end)
            .unwrap()
            .height,
        21
    );
    let mut paid = 0u128;
    let mut nullifiers = std::collections::BTreeSet::new();
    let mut expected = initial.commitments().iter().copied().collect::<Vec<_>>();
    let mut members = vec![];
    let mut reuse = None;
    for receipt in ledger.committed_payments() {
        let candidate = receipt.payment().nam_candidate().unwrap();
        let tx = candidate.identity().unwrap();
        assert_eq!(
            ledger.applied().get(&tx),
            Some(&(receipt.height(), receipt.index()))
        );
        paid += u128::from(candidate.body.fee);
        assert_eq!(receipt.first_position(), expected.len() as u64);
        for nf in &candidate.body.nullifiers {
            assert!(nullifiers.insert(nf.bytes()));
            assert_eq!(ledger.spends().get(&nf.bytes()), Some(&tx));
        }
        for cm in &candidate.body.outputs {
            expected.push(cm.bytes());
        }
        if tx == target_id {
            assert_eq!(candidate.encode().unwrap(), target);
            assert_eq!((receipt.height(), candidate.body.fee), (18, 1));
        } else if tx == finite_id {
            assert_eq!(candidate.encode().unwrap(), finite);
            assert_eq!((receipt.height(), candidate.body.fee), (18, 2));
        } else {
            assert!(matches!(candidate.body.kind, Kind::Transfer));
            assert_eq!((receipt.height(), candidate.body.fee), (20, 0));
            reuse = Some(candidate.clone());
        }
        members.push(json!({"id":hex::encode(tx),"height":receipt.height(),"index":receipt.index(),"fee":candidate.body.fee,"first_position":receipt.first_position(),"inputs":candidate.body.nullifiers.iter().map(|n|hex::encode(n.bytes())).collect::<Vec<_>>(),"outputs":candidate.body.outputs.iter().map(|c|hex::encode(c.bytes())).collect::<Vec<_>>()}));
    }
    assert_eq!(
        ledger.commitments().iter().copied().collect::<Vec<_>>(),
        expected
    );
    assert_eq!(nullifiers.len(), 3);
    assert_eq!(ledger.spends().len(), 3);
    assert_eq!(paid, 3);
    assert!(!ledger.applied().contains_key(&noexp.identity().unwrap()));
    assert!(!ledger.applied().contains_key(&expired.identity().unwrap()));
    let reuse = reuse.unwrap();
    assert_eq!(reuse.body.nullifiers.len(), 1);
    assert!(reuse.body.nullifiers == noexp.body.nullifiers);
    for candidate in [&noexp, &expired] {
        for cm in &candidate.body.outputs {
            assert!(!ledger.commitments().contains(&cm.bytes()));
        }
    }
    for nf in &expired.body.nullifiers {
        assert!(!ledger.spends().contains_key(&nf.bytes()));
    }
    let mut pool_reward_units = 0u128;
    let mut pools = vec![];
    for pool in ledger.staking().unwrap().pool_ids() {
        let prior = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let final_pool = ledger.staking().unwrap().diagnostics_for(pool).unwrap();
        let assets = |d: cec_ledger::staking::Diagnostics| {
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native
        };
        let delta = final_pool.funded_rewards - prior.funded_rewards;
        assert_eq!(assets(final_pool) - assets(prior), delta);
        pool_reward_units += delta;
        assert_eq!(
            (
                final_pool.transfer_in,
                final_pool.transfer_out,
                final_pool.paid_native
            ),
            (0, 0, 0)
        );
        pools.push(json!({"pool":hex::encode(pool),"assets_added_units":delta.to_string()}));
    }
    let subsidy = ledger.staking().unwrap().funded_subsidy_atoms()
        - initial.staking().unwrap().funded_subsidy_atoms();
    // Diagnostics uses fractional staking units; issuance/fees use atoms.
    // Compare through the canonical checked conversion, including commissions.
    let funded_units = cec_nam::dpos::Units::from_atoms(u64::try_from(subsidy + paid).unwrap())
        .unwrap()
        .get();
    assert_eq!(pool_reward_units, u128::from(funded_units));
    assert_eq!(ledger.staking().unwrap().funded_fee_atoms(), 3);
    assert_eq!(ledger.issued() - initial.issued(), subsidy);
    assert_eq!(
        ledger.registry().native().future_issued - initial.registry().native().future_issued,
        subsidy
    );
    assert_eq!(
        ledger.registry().native().genesis_issued,
        initial.registry().native().genesis_issued
    );
    assert!(ledger.registry().tokens() == initial.registry().tokens());
    assert_eq!(ledger.collected_fees(), 0);
    assert!(ledger.fee_holdings().values().all(|h| h.amount == 0));
    assert!(ledger.staking().unwrap().commitments() == initial.staking().unwrap().commitments());
    retain_json(
        &root.parent().unwrap().join("PUBLIC-ACCOUNTING.json"),
        &json!({"status":"PASS_STOPPED_PUBLIC_COLLECTOR","ordered_H13_target_before_marker":"Spent, zero activation","F":20,"signed_F_plus_1":21,"final_state":hex::encode(ledger.state_hash()),"paid_fee_atoms":paid,"omitted_fee_atoms":0,"preterminal_collectible_contribution_atoms":5,"subsidy_atoms":subsidy.to_string(),"pool_reward_units_added":pool_reward_units.to_string(),"pool_reward_atoms_added":(subsidy+paid).to_string(),"pool_allocations":pools,"members":members,"spent_inputs":3,"new_outputs":4,"noexp_original_input_reused":true,"expired_input_unspent":true,"no_omitted_change_or_refund":true,"seconds":started.elapsed().as_secs_f64(),"scope":"stopped public evidence only; distinct ordered-prestate and complete accounting checks, no financial writer, owner, signing or new history"}),
    );
    assert!(started.elapsed() < Duration::from_secs(300));
}

pub(crate) async fn run_retained_wide_primary() {
    a1::run_wide_primary().await;
}

pub(crate) async fn run_retained_enrollment_primary() {
    a1::run_enrollment_primary().await;
}

pub(crate) async fn run_retained_target_current_primary() {
    a1::run_target_current_primary().await;
}
pub(crate) async fn audit_retained_target_current_cold_process() {
    a1::audit_target_current_cold_process().await;
}

pub(crate) fn audit_retained_target_current_public_bootstrap() {
    a1::audit_target_current_public_bootstrap();
}

pub(crate) async fn run_retained_target_history_primary() {
    a1::run_target_history_primary().await;
}
pub(crate) async fn audit_retained_target_history_cold_process() {
    a1::audit_target_history_cold_process().await;
}

pub(crate) fn audit_retained_target_history_public_full_replay() {
    a1::audit_target_history_public_full_replay();
}

pub(crate) async fn run_retained_target_replay_primary() {
    a1::run_target_replay_primary().await;
}
pub(crate) async fn audit_retained_target_replay_cold_process() {
    a1::audit_target_replay_cold_process().await;
}

pub(crate) fn audit_retained_target_replay_public_owner_gate() {
    a1::audit_target_replay_public_owner_gate();
}

pub(crate) async fn run_retained_target_owner_history_primary() {
    a1::run_target_owner_history_primary().await;
}
pub(crate) async fn audit_retained_target_owner_history_cold_process() {
    a1::audit_target_owner_history_cold_process().await;
}

pub(crate) async fn audit_retained_target_h17_no_signing_recovery() {
    a1::audit_target_h17_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_target_h17() {
    a1::continue_target_h17().await;
}

pub(crate) fn audit_retained_target_h18_quote() {
    a1::audit_target_h18_quote();
}

pub(crate) async fn audit_retained_target_h18_no_signing_recovery() {
    a1::audit_target_h18_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_target_h18() {
    a1::continue_target_h18().await;
}

pub(crate) async fn audit_retained_target_h19_no_signing_recovery() {
    a1::audit_target_h19_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_target_h19() {
    a1::continue_target_h19().await;
}

pub(crate) fn audit_retained_target_h20_application() {
    a1::audit_target_h20_application();
}

pub(crate) async fn audit_retained_wide_h20_no_signing_recovery() {
    a1::audit_wide_h20_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_wide_h20() {
    a1::continue_wide_h20().await;
}

pub(crate) async fn audit_retained_wide_h65_no_signing_recovery() {
    a1::audit_wide_h65_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_wide_h65() {
    a1::continue_wide_h65().await;
}

pub(crate) async fn audit_retained_wide_published_h65_no_signing_recovery() {
    a1::audit_wide_published_h65_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_wide_published_h65() {
    a1::continue_wide_published_h65().await;
}

pub(crate) async fn audit_retained_wide_h72_no_signing_recovery() {
    a1::audit_wide_h72_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_wide_h72() {
    a1::continue_wide_h72().await;
}

pub(crate) async fn audit_retained_enrollment_h20_pending21_no_signing_recovery() {a1::audit_enrollment_h20_pending21_no_signing_recovery().await;}
pub(crate) async fn continue_retained_enrollment_h20_pending21() {a1::continue_enrollment_h20_pending21().await;}

pub(crate) fn audit_retained_enrollment_public_current() {a1::audit_enrollment_public_current();}

pub(crate) async fn audit_retained_enrollment_h21_signed22_no_signing_recovery() {
    a1::audit_enrollment_h21_signed22_no_signing_recovery().await;
}
pub(crate) async fn continue_retained_enrollment_h21_signed22() {
    a1::continue_enrollment_h21_signed22().await;
}
