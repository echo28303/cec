//! Fixed five-block-epoch authenticated creation/spend/successor.
//! Native signatures are real; no live owner/provider/network is started.
#![cfg(feature = "pndr-local-network-candidate")]
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_disclosure::{
    LaterObservationError, SelectedOutputDisclosureV1, SpentStatus,
    control::{self, ControlBinding, Mode},
    observe_later_spent, verify_control, verify_receipt,
};
use cec_ledger::{
    BlockContext, ConsensusTime, InitializationTrust, Ledger, NativeBlockInput, NativePower,
};
use cec_nam::{
    Id,
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis, Trust},
    genesis_partition as gp,
    note::{self, FieldBytes, NATIVE, Opening},
    operation::Candidate,
    proof::{Artifacts, NoteTree, Prover, SpendWitness, TransferKind},
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
fn field(n: u64) -> FieldBytes {
    let mut b = [0; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    FieldBytes::new(b).unwrap()
}
fn owner(n: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(field(n).field()).unwrap())
}
fn signing_key() -> SigningKey {
    let mut seed = Zeroizing::new([0; 32]);
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut *seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}
fn id(s: &str) -> Id {
    hex::decode(s).unwrap().try_into().unwrap()
}
fn sha(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn write(path: &Path, bytes: &[u8]) {
    let pending = path.with_extension("pending");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
    assert!(!path.exists());
    fs::rename(pending, path).unwrap();
}
fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
struct Builder(Child);
impl Drop for Builder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn wait(path: &Path, builder: &mut Builder) -> Value {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if path.exists() {
            return serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        }
        assert!(
            builder.0.try_wait().unwrap().is_none(),
            "native builder ended before handoff"
        );
        assert!(Instant::now() < deadline, "native handoff timeout");
        std::thread::sleep(Duration::from_millis(25));
    }
}
fn entry(ledger: &Ledger, height: u64, candidate: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = Candidate::decode(candidate).unwrap().identity().unwrap();
    let roster = ledger.cec_roster_at(height).unwrap();
    let certificate = |phase| {
        let votes = keys
            .iter()
            .enumerate()
            .map(|(i, key)| Vote {
                phase,
                tx,
                signer: i as u32,
                signature: key
                    .sign(&roster.statement(&ledger.context(), phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(&ledger.context(), &roster, phase, tx, &votes).unwrap()
    };
    let receipt = Receipt::encode_selected(
        candidate,
        &certificate(Phase::Reserve),
        &certificate(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn receipt_binding(receipt: &cec_disclosure::AuthenticatedReceipt) -> ControlBinding {
    ControlBinding {
        context: receipt.context(),
        engine_genesis_sha256: receipt.engine_genesis_sha256(),
        committed_height: receipt.committed_height(),
        transaction_index: receipt.transaction_index(),
        position: receipt.position(),
        cut_height: receipt.cut_height(),
        cut_state_hash: receipt.cut_state_hash(),
        anchor_height: receipt.anchor_height(),
        anchor_block_hash: receipt.anchor_block_hash(),
    }
}
fn run_cli(
    directory: &Path,
    helper: &Path,
    engine_sha: Id,
    config: Id,
    height: u64,
    proof: Option<&Path>,
    mode: Option<&str>,
    challenge: Option<Id>,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cec-disclosure"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("RAYON_NUM_THREADS", "2");
    cmd.arg("verify")
        .arg("--disclosure")
        .arg(directory.join("selected.disclosure"))
        .arg("--profile")
        .arg(directory.join("profile"))
        .arg("--native-helper")
        .arg(helper)
        .arg("--genesis")
        .arg(directory.join("engine-genesis.json"))
        .arg("--genesis-sha256")
        .arg(hex::encode(engine_sha))
        .arg("--config-hash")
        .arg(hex::encode(config))
        .arg("--blocks")
        .arg(directory.join("blocks-3"))
        .arg("--height")
        .arg(height.to_string())
        .arg("--local-authorization")
        .arg(directory.join("local-authorization.json"));
    if let Some(proof) = proof {
        cmd.arg("--control-proof").arg(proof);
    }
    if let Some(mode) = mode {
        cmd.arg("--control-mode").arg(mode);
    }
    if let Some(challenge) = challenge {
        cmd.arg("--challenge").arg(hex::encode(challenge));
    }
    cmd.output().unwrap()
}
fn assert_refusal(output: std::process::Output) {
    assert!(!output.status.success(), "invalid required proof accepted");
    assert!(output.stdout.is_empty(), "refusal emitted partial success");
    assert!(output.stderr.starts_with(b"VERIFICATION_FAILED "));
}

#[test]
#[ignore = "explicit S04 real proofs, fresh signed fast-profile fixture and production replay"]
fn genuine_control_and_spent_at_authenticated_cut() {
    let helper = PathBuf::from(std::env::var_os("CEC_VIEW_OBSERVER").expect("pinned S06 observer"));
    let native_fixture =
        PathBuf::from(std::env::var_os("CEC_VIEW_NATIVE_FIXTURE").expect("Go fixture test binary"));
    // Read only public immutable helper selections; retained S03 owner/signing state is never opened.
    let public_template = PathBuf::from(
        std::env::var_os("CEC_VIEW_PUBLIC_PERMIT")
            .expect("reviewed public helper selection permit"),
    );
    let template: Value = serde_json::from_slice(&fs::read(&public_template).unwrap()).unwrap();
    for role in cec_core::pndr_dpos_s06_binding::ROLES {
        let selected = &template["pndr_binding"]["workers"][role];
        let path = Path::new(selected["path"].as_str().unwrap());
        assert!(path.is_absolute());
        assert_eq!(
            sha(&fs::read(path).unwrap()),
            id(selected["sha256_hex"].as_str().unwrap()),
            "public immutable helper changed"
        );
        assert_eq!(
            selected["abi"].as_str(),
            cec_core::pndr_dpos_s06_binding::abi(role)
        );
    }
    let root = PathBuf::from(
        std::env::var_os("CEC_VIEW_S04_ROOT")
            .unwrap_or_else(|| cec_core::pndr_s28_grant::VIEW_S04_ROOTS[0].into()),
    );
    assert!(
        cec_core::pndr_s28_grant::VIEW_S04_ROOTS
            .iter()
            .any(|s| root == Path::new(s)),
        "exact independently authorized S04 root"
    );
    if std::env::var_os("CEC_VIEW_S04_CONTINUE").as_deref()
        == Some(std::ffi::OsStr::new("verify-complete-prefix"))
    {
        assert!(root.join("completed-schedule.jsonl").is_file());
        assert!(
            !root.join("result.json").exists(),
            "completed result is immutable"
        );
        let stage: Value =
            serde_json::from_slice(&fs::read(root.join("stage-3.json")).unwrap()).unwrap();
        let engine_sha = id(stage["engine_genesis_sha256"].as_str().unwrap());
        let app: Value =
            serde_json::from_slice(&fs::read(root.join("app-state.json")).unwrap()).unwrap();
        let config = id(app["config_hash_hex"].as_str().unwrap());
        let profile = cec_abci::cli::NamProfileFiles::load(&root.join("profile")).unwrap();
        let permit = fs::read(root.join("local-authorization.json")).unwrap();
        let expected = profile
            .load_application(
                &helper,
                &root.join("engine-genesis.json"),
                engine_sha,
                config,
                Some(&permit),
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap();
        assert_eq!(
            expected.ledger().staking().unwrap().config().epoch_blocks(),
            5
        );
        finish_fixture(&root, &helper, &expected);
        return;
    }
    assert!(
        !root.exists(),
        "fresh fixture root required; preserve occupied evidence"
    );
    let parent = root.parent().unwrap();
    if !parent.exists() {
        private_dir(parent);
    }
    private_dir(&root);
    let directory = root.canonicalize().unwrap();
    println!("S04 signed fixture retained at {}", directory.display());
    let log = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("native-builder.log"))
        .unwrap();
    let mut builder = Builder(
        Command::new(native_fixture)
            .args([
                "-test.run",
                "^TestViewControlSignedFixture$",
                "-test.timeout",
                "900s",
            ])
            .env("CEC_VIEW_FIXTURE_DIRECTORY", &directory)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    let native_roster = wait(&directory.join("native-roster.json"), &mut builder);
    let native_keys = native_roster["public_keys_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| id(v.as_str().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(native_keys.len(), 4);
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let policy = ResourcePolicy {
        weights: ResourceUsage::from_terms([1; 7]),
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let finalizer = signing_key();
    let operators = (0..4).map(|_| signing_key()).collect::<Vec<_>>();
    let keys = (0..4).map(|_| signing_key()).collect::<Vec<_>>();
    let mut network = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut network)
        .unwrap();
    let bootstrap = Bootstrap {
        network,
        native_precision: 0,
        admission_key: finalizer.verifying_key().to_bytes(),
    }
    .encode()
    .unwrap();
    let registry = supply::encode_registry(
        &NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        },
        &[],
    )
    .unwrap();
    let t = gp::TRILLION;
    let allocations = supply::encode_allocations(
        &[
            (0, t, 11),
            (1, t, 22),
            (2, t, 33),
            (3, t, 44),
            (4, 50 * t, 55),
            (5, 146 * t - 1000, 55),
            (6, 1000, 11),
        ]
        .map(|(ordinal, amount, s)| Allocation {
            asset: NATIVE,
            ordinal,
            amount,
            owner: owner(s),
        }),
    )
    .unwrap();
    let gc = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    let allocation_state = AllocationState::initialize(&gc, &gc).unwrap();
    let mut plan = gp::Plan {
        config: gp::Config {
            network,
            campaign: [71; 32],
            rules: [72; 32],
            cutoff_policy: [73; 32],
            finalizer: finalizer.verifying_key().to_bytes(),
            protocol_self_bond_minimum: 1,
            schedule: gp::Schedule {
                origin_height: 0,
                interval_blocks: 1_000_000,
            },
            classes: vec![
                gp::AllocationClass::PublicRecipient,
                gp::AllocationClass::PublicRecipient,
                gp::AllocationClass::PublicRecipient,
                gp::AllocationClass::PublicRecipient,
                gp::AllocationClass::PeerLync,
                gp::AllocationClass::PublicInventory,
                gp::AllocationClass::PublicRecipient,
            ],
        },
        registrations: vec![],
        instructions: vec![],
        finalizer_signature: [0; 64],
    };
    let rc = plan
        .registration_context(
            &allocation_state,
            artifacts.identity(),
            policy.id().unwrap(),
        )
        .unwrap();
    let mut messages = vec![];
    for i in 0..4 {
        let registration = gp::Registration {
            pool: gp::stable_pool_id(network, operators[i].verifying_key().to_bytes()),
            operator: operators[i].verifying_key().to_bytes(),
            consensus: native_keys[i],
            financial_owner: owner([11, 22, 33, 44][i]),
            initial_commission: 0,
            commission: 0,
            maximum_commission: 0,
            self_bond_minimum: 1,
            metadata: "CEC-VIEW S04 isolated offline fixture".into(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        messages.push(hex::encode(registration.pop_message(rc).unwrap()));
        plan.registrations.push(gp::SignedRegistration {
            admin_signature: operators[i]
                .sign(&registration.admin_message(rc).unwrap())
                .to_bytes(),
            registration,
            consensus_pop: [0; 64],
        });
    }
    write(
        &directory.join("native-pop-messages.json"),
        &serde_json::to_vec(&json!({"messages_hex":messages})).unwrap(),
    );
    let pops = wait(&directory.join("native-pops.json"), &mut builder);
    for (i, registration) in plan.registrations.iter_mut().enumerate() {
        registration.consensus_pop = hex::decode(pops["signatures_hex"][i].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    }
    plan.registrations.sort_by_key(|r| r.registration.pool);
    let ic = plan
        .instruction_context(
            &allocation_state,
            artifacts.identity(),
            policy.id().unwrap(),
        )
        .unwrap();
    let owner_artifacts = gp::OwnerArtifacts::derive().unwrap();
    for i in 0..4 {
        let instruction = gp::Instruction {
            allocation: gp::AllocationKey {
                asset: NATIVE,
                ordinal: i as u32,
            },
            revision: 1,
            legs: vec![gp::Leg {
                pool: gp::stable_pool_id(network, operators[i].verifying_key().to_bytes()),
                amount: t,
                role: gp::Role::SelfBond,
            }],
        };
        let evidence = owner_artifacts
            .prove(
                field([11, 22, 33, 44][i]).field(),
                instruction.message(ic).unwrap(),
            )
            .unwrap();
        plan.instructions.push(gp::SignedInstruction {
            instruction,
            evidence,
        });
    }
    plan.finalizer_signature = finalizer
        .sign(
            &plan
                .manifest_message(
                    &allocation_state,
                    artifacts.identity(),
                    policy.id().unwrap(),
                )
                .unwrap(),
        )
        .to_bytes();
    let genesis_bytes = genesis::build_partitioned(
        &gc,
        artifacts.identity(),
        policy.id().unwrap(),
        &plan.encode().unwrap(),
    )
    .unwrap();
    let genesis_trust = Trust {
        artifact: genesis::artifact_identity(&genesis_bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let genesis = Genesis::authenticate(&genesis_bytes, &genesis_trust).unwrap();
    assert_eq!(genesis.partition().totals().bonded, 4 * u128::from(t));
    assert_eq!(genesis.partition().totals().locked, 45 * u128::from(t));
    let roster=native_keys.iter().enumerate().map(|(i,native)|json!({"cec_public_key_hex":hex::encode(keys[i].verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(native),"transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let descriptor=cj::encode(&json!({"schema_version":"cec-network-dpos-s06-local-v3","genesis_artifact":hex::encode(genesis_trust.artifact),"profile_id":hex::encode(artifacts.identity()),"roster":roster,"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},"resource_policy":{"weights":policy.weights.terms(),"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()},"staking":{"initial_height":1,"protocol_minimum":1,"trust_seconds":432000,"evidence_seconds":518400,"unbonding_seconds":604800,"local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity())}})).unwrap();
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let crypto = NativeCrypto::new();
    let mut ledger = Ledger::initialize_nam(
        &crypto,
        artifacts.clone(),
        &descriptor,
        &genesis_bytes,
        &trust,
    )
    .unwrap();
    assert!(ledger.descriptor().dpos_s06_local());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    let app = EngineAppState {
        network_descriptor: descriptor,
        nam_genesis: genesis_bytes,
        config_hash: ledger.context().config,
    };
    write(&directory.join("app-state.json"), &app.encode().unwrap());
    write(&directory.join("fixture.json"),&serde_json::to_vec(&json!({"chain_id":ledger.chain_id(),"genesis_app_hash_hex":hex::encode(ledger.state_hash()),"powers":[t,t,t,t]})).unwrap());
    let engine = directory.join("engine-genesis.json");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !engine.exists() {
        assert!(builder.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(25));
    }
    let engine_sha = sha(&fs::read(&engine).unwrap());
    let public_workers = template["pndr_binding"]["workers"].clone();
    let fresh_owner_keys = (0..3)
        .map(|_| signing_key().verifying_key().to_bytes())
        .collect::<Vec<_>>();
    let binding = json!({"capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),"restored_owner_root":directory.join("restored/bob"),"owners":([("alice","p"),("bob","q"),("carol","r")]).into_iter().enumerate().map(|(i,(name,role))|json!({"owner":name,"owner_key_hex":hex::encode(fresh_owner_keys[i]),"owner_root":directory.join("w").join(role),"endpoint_root":directory.join(role)})).collect::<Vec<_>>(),"workers":public_workers});
    assert!(cec_core::pndr_dpos_s06_binding::verify(&binding).is_ok());
    let nodes=ledger.descriptor().members().iter().enumerate().map(|(i,member)|{let pool=genesis.partition().pools().iter().find(|p|p.registration.consensus==member.comet_public_key).unwrap();let base=37000+i*10;json!({"cec_public_key_hex":hex::encode(member.cec_public_key),"comet_public_key_hex":hex::encode(member.comet_public_key),"transport_peer_id":member.transport_peer_id.to_string(),"engine_node_id":format!("{:040x}",i+1),"api_address":format!("127.0.0.1:{}",base),"abci_address":format!("127.0.0.1:{}",base+1),"engine_rpc":format!("127.0.0.1:{}",base+2),"engine_p2p_address":format!("127.0.0.1:{}",base+3),"transport_address":format!("/ip4/127.0.0.1/tcp/{}",base+4),"engine_config_path":directory.join(format!("native/validators/v{i:03}/config/config.toml")),"engine_config_sha256_hex":hex::encode(sha(format!("S04 offline no service config {i}").as_bytes())),"pool_id_hex":hex::encode(pool.registration.pool),"operator_public_key_hex":hex::encode(pool.registration.operator),"initial_power":u64::try_from(pool.power).unwrap()})}).collect::<Vec<_>>();
    let authorization=cj::encode(&json!({"schema_version":"cec-dpos-s06-local-network-authorization-v3","run_id":hex::encode(&network[..16]),"network_id_hex":hex::encode(ledger.context().network),"config_hash_hex":hex::encode(ledger.context().config),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),"engine_genesis_sha256_hex":hex::encode(engine_sha),"proof_profile_id_hex":hex::encode(artifacts.identity()),"genesis_artifact_hex":hex::encode(genesis_trust.artifact),"resource_policy_id_hex":hex::encode(policy.id().unwrap()),"descriptor_id_hex":hex::encode(trust.descriptor),"local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),"native_artifacts":template["native_artifacts"],"optional_selection":{"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()},"pndr_binding":binding,"nodes":nodes})).unwrap();
    ledger
        .authorize_dpos_s06_local(&authorization, engine_sha)
        .unwrap();
    write(&directory.join("local-authorization.json"), &authorization);
    let initial = ledger.clone();
    private_dir(&directory.join("profile"));
    write(&directory.join("profile/initialization-trust.json"),&serde_json::to_vec(&json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(genesis_trust.artifact),"proof":hex::encode(artifacts.identity()),"policy":hex::encode(policy.id().unwrap()),"descriptor":hex::encode(trust.descriptor)})).unwrap());
    write(
        &directory.join("profile/nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    write(
        &directory.join("profile/nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    write(
        &directory.join("profile/Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    let source = (0..genesis.commitments().len())
        .map(|i| genesis.opening(i).unwrap())
        .find(|o| o.amount == 1000 && o.owner == owner(11))
        .unwrap();
    let source_position = genesis
        .commitments()
        .iter()
        .position(|cm| *cm == source.commitment().unwrap())
        .unwrap() as u32;
    let tree = NoteTree::new(genesis.commitments()).unwrap();
    let outputs = [
        Opening::new(NATIVE, 100, owner(33)).unwrap(),
        Opening::new(NATIVE, 893, owner(11)).unwrap(),
    ];
    let prover = Prover::new(artifacts.clone()).unwrap();
    let creation = prover
        .build(
            genesis.context(),
            TransferKind::Payment,
            vec![
                SpendWitness::new(
                    source,
                    field(11).field(),
                    tree.membership(source_position).unwrap(),
                )
                .unwrap(),
            ],
            &outputs,
            7,
        )
        .unwrap();
    let creation_tx = Candidate::decode(&creation).unwrap().identity().unwrap();
    let record = SelectedOutputDisclosureV1 {
        context: genesis.context().clone(),
        transaction: creation_tx,
        output_index: 0,
        opening: outputs[0].clone(),
    };
    let record_bytes = record.encode().unwrap();
    write(&directory.join("selected.disclosure"), &record_bytes);
    let mut spend = vec![];
    let mut schedule = vec![];
    for height in 1..=3u64 {
        if height == 2 {
            let tree = NoteTree::new(
                &ledger
                    .commitments()
                    .iter()
                    .map(|cm| FieldBytes::new(*cm).unwrap())
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            let position = ledger
                .commitments()
                .iter()
                .position(|cm| *cm == outputs[0].commitment().unwrap().bytes())
                .unwrap() as u32;
            spend = prover
                .build(
                    genesis.context(),
                    TransferKind::Payment,
                    vec![
                        SpendWitness::new(
                            outputs[0].clone(),
                            field(33).field(),
                            tree.membership(position).unwrap(),
                        )
                        .unwrap(),
                    ],
                    &[Opening::new(NATIVE, 93, owner(44)).unwrap()],
                    7,
                )
                .unwrap();
        }
        let entries = if height == 1 {
            vec![entry(&ledger, height, &creation, &keys)]
        } else if height == 2 {
            vec![entry(&ledger, height, &spend, &keys)]
        } else {
            vec![]
        };
        schedule.push(json!({"schema":"cec-llwr-signed-schedule-row-v1","height":height,"header_app_hash_hex":hex::encode(ledger.state_hash()),"post_app_hash_hex":hex::encode([0;32]),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>() }));
        let mut rows = vec![];
        for row in &schedule {
            serde_json::to_writer(&mut rows, row).unwrap();
            rows.push(b'\n');
        }
        write(&directory.join(format!("schedule-{height}.jsonl")), &rows);
        let stage = wait(
            &directory.join(format!("stage-{height}.json")),
            &mut builder,
        );
        for prior in 1..height {
            for kind in ["block", "commit"] {
                let name = format!("{kind}-{prior}.json");
                assert_eq!(
                    fs::read(directory.join(format!("blocks-{}", height - 1)).join(&name)).unwrap(),
                    fs::read(directory.join(format!("blocks-{height}")).join(&name)).unwrap(),
                    "signed predecessor bytes changed"
                );
            }
        }
        let native_id = id(stage["final_block_hash_hex"].as_str().unwrap());
        let time = ConsensusTime {
            seconds: stage["native_time_seconds"].as_i64().unwrap(),
            nanos: stage["native_time_nanos"].as_u64().unwrap() as u32,
        };
        let mut current = ledger
            .staking()
            .unwrap()
            .authority_at(height)
            .unwrap()
            .into_iter()
            .map(|p| NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        let mut next = ledger
            .staking()
            .unwrap()
            .authority_at(height + 1)
            .unwrap()
            .into_iter()
            .map(|p| NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        current.sort_by_key(|p| p.consensus);
        next.sort_by_key(|p| p.consensus);
        let native = NativeBlockInput {
            current,
            next,
            evidence_hash: id(stage["native_evidence_hash_hex"].as_str().unwrap()),
            evidence: vec![],
        };
        let prepared = ledger
            .prepare_with_native_context(
                &crypto,
                BlockContext {
                    height,
                    time: Some(time),
                    engine_hash: Some(native_id),
                },
                &entries,
                &native,
            )
            .unwrap();
        ledger.activate(&prepared).unwrap();
        schedule.last_mut().unwrap()["post_app_hash_hex"] = json!(hex::encode(ledger.state_hash()));
    }
    assert!(builder.0.wait().unwrap().success());
    let mut complete = vec![];
    for row in &schedule {
        serde_json::to_writer(&mut complete, row).unwrap();
        complete.push(b'\n');
    }
    write(&directory.join("completed-schedule.jsonl"), &complete);
    let expected = ApplicationGenesis::load_dpos_s06_local(
        &helper,
        &engine,
        engine_sha,
        initial.context().config,
        artifacts.clone(),
        &trust,
        &authorization,
    )
    .unwrap();
    finish_fixture(&directory, &helper, &expected);
}

// Read-only replay/proof continuation is distinct from fresh native construction.
// The same completed schedule/native prefix and public independent pins are reused;
// no native signing key exists after the builder exits and none is reconstructed.
fn finish_fixture(directory: &Path, helper: &Path, expected: &ApplicationGenesis) {
    let engine = directory.join("engine-genesis.json");
    let engine_sha = expected.engine_sha256();
    assert_eq!(sha(&fs::read(&engine).unwrap()), engine_sha);
    let record_bytes = Zeroizing::new(fs::read(directory.join("selected.disclosure")).unwrap());
    let record = SelectedOutputDisclosureV1::decode(&record_bytes).unwrap();
    let schedule = fs::read_to_string(directory.join("completed-schedule.jsonl")).unwrap();
    let rows = schedule
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    let states = rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            assert_eq!(row["height"].as_u64(), Some(i as u64 + 1));
            id(row["post_app_hash_hex"].as_str().unwrap())
        })
        .collect::<Vec<_>>();
    let native_ids = (1..=3)
        .map(|height| {
            let stage: Value = serde_json::from_slice(
                &fs::read(directory.join(format!("stage-{height}.json"))).unwrap(),
            )
            .unwrap();
            assert_eq!(
                id(stage["engine_genesis_sha256"].as_str().unwrap()),
                engine_sha
            );
            id(stage["final_block_hash_hex"].as_str().unwrap())
        })
        .collect::<Vec<_>>();
    let replay = |height| {
        VerifiedReplay::replay_until(
            &expected,
            &helper,
            &engine,
            &directory.join("blocks-3"),
            height,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap()
    };
    let short = replay(2);
    let full = replay(3);
    println!(
        "monetary proof checks R2={} R3={} (per-replay deltas; shared successful cache)",
        short.work().proof_checks,
        full.work().proof_checks
    );
    assert!(short.work().proof_checks >= 2);
    assert_eq!(short.ledger().committed_payments().len(), 2);
    assert!(
        short
            .ledger()
            .committed_payments()
            .iter()
            .all(|p| p.payment().nam().is_some())
    );
    assert_eq!(full.ledger().state_hash(), states[2]);
    assert_eq!(short.ledger().spends().len(), 2);
    assert_eq!(full.ledger().collected_fees(), 0);
    let funding = full.ledger().staking().unwrap();
    println!(
        "native fee funding={}, unallocated fee holding={}",
        funding.funded_fee_atoms(),
        full.ledger().collected_fees()
    );
    assert_eq!(funding.funded_fee_atoms(), 14);
    assert_eq!(funding.funding_record(1).unwrap().fee_atoms, 7);
    assert_eq!(funding.funding_record(2).unwrap().fee_atoms, 7);
    assert_eq!(funding.funding_record(3).unwrap().fee_atoms, 0);
    let selected_nf = record.opening.nullifier(field(33).field()).unwrap();
    let spend_tx = *full.ledger().spends().get(&selected_nf.bytes()).unwrap();
    assert_eq!(full.ledger().applied().get(&spend_tx), Some(&(2, 0)));
    assert_eq!(
        short.ledger().spends().get(&selected_nf.bytes()),
        Some(&spend_tx)
    );
    let challenge = [81; 32];
    let r1 = verify_receipt(&record_bytes, &short, &expected).unwrap();
    let r2 = verify_receipt(&record_bytes, &full, &expected).unwrap();
    assert_eq!((r1.cut_height(), r1.anchor_height()), (1, 2));
    assert_eq!((r2.cut_height(), r2.anchor_height()), (2, 3));
    assert_eq!(r1.cut_state_hash(), states[0]);
    assert_eq!(r2.cut_state_hash(), states[1]);
    assert_eq!(r1.anchor_block_hash(), native_ids[1]);
    assert_eq!(r2.anchor_block_hash(), native_ids[2]);
    let nf1 = control::prove(
        &record,
        &receipt_binding(&r1),
        Mode::Nullifier,
        challenge,
        Zeroizing::new(field(33)),
    )
    .unwrap();
    let nf2 = control::prove(
        &record,
        &receipt_binding(&r2),
        Mode::Nullifier,
        challenge,
        Zeroizing::new(field(33)),
    )
    .unwrap();
    let only = control::prove(
        &record,
        &receipt_binding(&r2),
        Mode::ControlOnly,
        challenge,
        Zeroizing::new(field(33)),
    )
    .unwrap();
    assert!(only.nullifier().is_none());
    assert!(nf1.nullifier() == Some(selected_nf));
    write(&directory.join("nf-F1.control"), &nf1.encode().unwrap());
    write(&directory.join("nf-F2.control"), &nf2.encode().unwrap());
    write(&directory.join("only-F2.control"), &only.encode().unwrap());
    let checked1 = verify_control(
        &record_bytes,
        &nf1.encode().unwrap(),
        Mode::Nullifier,
        challenge,
        &short,
        &expected,
    )
    .unwrap();
    let checked2 = verify_control(
        &record_bytes,
        &nf2.encode().unwrap(),
        Mode::Nullifier,
        challenge,
        &full,
        &expected,
    )
    .unwrap();
    let checked_only = verify_control(
        &record_bytes,
        &only.encode().unwrap(),
        Mode::ControlOnly,
        challenge,
        &full,
        &expected,
    )
    .unwrap();
    assert!(matches!(
        checked1.spent_status(),
        cec_disclosure::SpentStatus::Unspent { cut_height: 1 }
    ));
    assert!(
        matches!(checked2.spent_status(),cec_disclosure::SpentStatus::Spent{cut_height:2,height:2,transaction_index:0,transaction} if transaction==spend_tx)
    );
    assert!(matches!(
        checked_only.spent_status(),
        cec_disclosure::SpentStatus::NotChecked
    ));
    // Later observation consumes the original composed proof authority. At R2
    // the complete index already contains the H2 spend, but F1 excludes it.
    let at_anchor = observe_later_spent(&checked1, &short, expected, &record).unwrap();
    assert_eq!(
        at_anchor.spent_status(),
        SpentStatus::Unspent { cut_height: 1 }
    );
    let later = observe_later_spent(&checked1, &full, expected, &record).unwrap();
    assert_eq!(later.original_binding().cut_height, 1);
    assert_eq!(later.original_binding().anchor_height, 2);
    assert_eq!(later.receipt().cut_height(), 2);
    assert_eq!(later.receipt().anchor_height(), 3);
    assert_eq!(
        later.receipt().commitment(),
        checked1.receipt().commitment()
    );
    assert_eq!(later.receipt().position(), checked1.receipt().position());
    assert_eq!(
        later.spent_status(),
        SpentStatus::Spent {
            cut_height: 2,
            height: 2,
            transaction_index: 0,
            transaction: spend_tx,
        }
    );
    assert_eq!(
        checked1.spent_status(),
        SpentStatus::Unspent { cut_height: 1 }
    );
    assert!(
        verify_control(
            &record_bytes,
            &nf1.encode().unwrap(),
            Mode::Nullifier,
            challenge,
            &full,
            expected,
        )
        .is_err(),
        "direct verification cannot rebind the original attachment"
    );
    for wrong in [
        SelectedOutputDisclosureV1 {
            output_index: 1,
            ..record.clone()
        },
        SelectedOutputDisclosureV1 {
            transaction: [17; 32],
            ..record.clone()
        },
        SelectedOutputDisclosureV1 {
            opening: Opening::new(NATIVE, 100, owner(44)).unwrap(),
            ..record.clone()
        },
    ] {
        assert!(matches!(
            observe_later_spent(&checked1, &full, expected, &wrong),
            Err(LaterObservationError::RecordMismatch)
        ));
    }
    assert!(matches!(
        observe_later_spent(&checked2, &short, expected, &record),
        Err(LaterObservationError::HistoryMismatch)
    ));
    assert!(matches!(
        observe_later_spent(&checked_only, &full, expected, &record),
        Err(LaterObservationError::NullifierRequired)
    ));
    let mut reports = vec![];
    for (height, file, mode, status) in [
        (2, "nf-F1.control", "nullifier", "UNSPENT_AT_CUT"),
        (3, "nf-F2.control", "nullifier", "SPENT_AT_CUT"),
        (3, "only-F2.control", "control-only", "NOT_CHECKED"),
    ] {
        let out = run_cli(
            &directory,
            &helper,
            engine_sha,
            expected.ledger().context().config,
            height,
            Some(&directory.join(file)),
            Some(mode),
            Some(challenge),
        );
        assert!(
            out.status.success(),
            "standalone verifier: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["status"], "AUTHENTICATED_CONTROL");
        assert_eq!(report["spent_status"]["status"], status);
        if status == "SPENT_AT_CUT" {
            assert_eq!(
                report["spent_status"]["transaction_id"],
                hex::encode(spend_tx)
            );
        }
        write(
            &directory.join(format!("verified-{file}.json")),
            &out.stdout,
        );
        reports.push(report);
    }
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        Some(&directory.join("nf-F1.control")),
        Some("nullifier"),
        Some(challenge),
    ));
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        Some(&directory.join("nf-F2.control")),
        Some("nullifier"),
        Some([82; 32]),
    ));
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        Some(&directory.join("only-F2.control")),
        Some("nullifier"),
        Some(challenge),
    ));
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        1,
        Some(&directory.join("nf-F1.control")),
        Some("nullifier"),
        Some(challenge),
    ));
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        [0x91; 32],
        3,
        Some(&directory.join("nf-F2.control")),
        Some("nullifier"),
        Some(challenge),
    ));
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        None,
        Some("nullifier"),
        Some(challenge),
    ));
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        Some(&directory.join("selected.disclosure")),
        Some("nullifier"),
        Some(challenge),
    ));
    let mut unrelated = nf2.encode().unwrap();
    unrelated[73..105].copy_from_slice(&field(1).bytes());
    write(&directory.join("unrelated-nullifier.control"), &unrelated);
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        Some(&directory.join("unrelated-nullifier.control")),
        Some("nullifier"),
        Some(challenge),
    ));
    let mut tail = nf2.encode().unwrap();
    tail.push(0);
    write(&directory.join("trailing.control"), &tail);
    assert_refusal(run_cli(
        &directory,
        &helper,
        engine_sha,
        expected.ledger().context().config,
        3,
        Some(&directory.join("trailing.control")),
        Some("nullifier"),
        Some(challenge),
    ));
    write(&directory.join("result.json"),&serde_json::to_vec(&json!({"schema":"cec-view-s04-focused-history-v1","status":"PASS","fixture_scope":"offline signed native blocks plus production replay and standalone process; no live owner/payment journey","epoch_blocks":expected.ledger().staking().unwrap().config().epoch_blocks(),"profile":"DposS06Local","profile_interval_ms":cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,"offline_signed_header_spacing_seconds":1,"native_headers":3,"monetary_proofs":2,"funded_fee_atoms":funding.funded_fee_atoms().to_string(),"unallocated_fee_holding":full.ledger().collected_fees().to_string(),"r2_fresh_proof_checks":short.work().proof_checks,"r3_fresh_proof_checks":full.work().proof_checks,"genesis_owner_proofs":4,"creation_height":1,"spend_height":2,"successor_height":3,"f1_state":hex::encode(states[0]),"f2_state":hex::encode(states[1]),"r2_anchor":hex::encode(native_ids[1]),"r3_anchor":hex::encode(native_ids[2]),"nam_profile":hex::encode(expected.ledger().descriptor().profile_id()),"control_profile":hex::encode(control::profile_identity().unwrap()),"lock_sha256":hex::encode(sha(include_bytes!("../../../Cargo.lock"))),"observer_sha256":hex::encode(sha(&fs::read(&helper).unwrap())),"verifier_sha256":hex::encode(sha(&fs::read(env!("CARGO_BIN_EXE_cec-disclosure")).unwrap())),"engine_genesis_sha256":hex::encode(engine_sha),"descriptor_id":hex::encode(cec_ledger::descriptor_digest(expected.ledger().descriptor().bytes())),"genesis_artifact":hex::encode(expected.ledger().descriptor().nam_genesis().artifact_identity()),"standalone_results":reports.len(),"standalone_refusals":9})).unwrap());
    println!(
        "PASS: genuine fast E5 signed H1 creation/H2 spend/H3 successor; separate verifier F1 unspent, F2 spent; control-only not checked; nine refusals"
    );
}
