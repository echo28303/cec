//! S05/S06: fresh five-block-epoch authenticated creation/spend/successor.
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
    SelectedOutputDisclosureV1,
    control::{self, ControlBinding},
    grant,
    snapshot::{self, Bundle, Coverage, Manifest, Mode, Role, Row},
    verify_receipt,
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
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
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
#[test]
#[ignore = "explicit S05 real proofs, fresh signed fast-profile fixture and production replay"]
fn genuine_snapshot_accounting_at_authenticated_cuts() {
    fresh_fixture(false);
}
#[test]
#[ignore = "explicit S06 final-profile real proofs, fresh signed fast5 fixture and independent encrypted grants"]
fn genuine_encrypted_grants_at_authenticated_cuts() {
    fresh_fixture(true);
}
fn fresh_fixture(encrypted: bool) {
    let slice = if encrypted { "S06" } else { "S05" };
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
    let roots = if encrypted {
        cec_core::pndr_dpos_s06_binding::VIEW_GRANT_ROOTS
    } else {
        cec_core::pndr_dpos_s06_binding::VIEW_SNAPSHOT_ROOTS
    };
    let root = PathBuf::from(
        std::env::var_os(if encrypted {
            "CEC_VIEW_S06_ROOT"
        } else {
            "CEC_VIEW_S05_ROOT"
        })
        .unwrap_or_else(|| roots[0].into()),
    );
    assert!(
        roots.iter().any(|s| root == Path::new(s)),
        "exact independently authorized {slice} root"
    );
    if !encrypted
        && std::env::var_os("CEC_VIEW_S05_CONTINUE").as_deref()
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
        finish_fixture(&root, &helper, &expected, false);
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
    println!("{slice} signed fixture retained at {}", directory.display());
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
    let token = [19; 32];
    let registry = supply::encode_registry(
        &NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        },
        &[supply::TokenRecord {
            asset: token,
            precision: 0,
            issuer: finalizer.verifying_key().to_bytes(),
            policy: supply::SupplyPolicy::LifetimeCap(500),
            lifetime_issued: 500,
            burned: 0,
            authority_nonce: 0,
        }],
    )
    .unwrap();
    let t = gp::TRILLION;
    let mut allocations_list = [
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
    })
    .to_vec();
    allocations_list.push(Allocation {
        asset: token,
        ordinal: 0,
        amount: 500,
        owner: owner(11),
    });
    let allocations = supply::encode_allocations(&allocations_list).unwrap();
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
                gp::AllocationClass::Token,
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
            metadata: format!("CEC-VIEW {slice} isolated offline fixture"),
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
    let nodes=ledger.descriptor().members().iter().enumerate().map(|(i,member)|{let pool=genesis.partition().pools().iter().find(|p|p.registration.consensus==member.comet_public_key).unwrap();let base=37000+i*10;json!({"cec_public_key_hex":hex::encode(member.cec_public_key),"comet_public_key_hex":hex::encode(member.comet_public_key),"transport_peer_id":member.transport_peer_id.to_string(),"engine_node_id":format!("{:040x}",i+1),"api_address":format!("127.0.0.1:{}",base),"abci_address":format!("127.0.0.1:{}",base+1),"engine_rpc":format!("127.0.0.1:{}",base+2),"engine_p2p_address":format!("127.0.0.1:{}",base+3),"transport_address":format!("/ip4/127.0.0.1/tcp/{}",base+4),"engine_config_path":directory.join(format!("native/validators/v{i:03}/config/config.toml")),"engine_config_sha256_hex":hex::encode(sha(format!("{slice} offline no service config {i}").as_bytes())),"pool_id_hex":hex::encode(pool.registration.pool),"operator_public_key_hex":hex::encode(pool.registration.operator),"initial_power":u64::try_from(pool.power).unwrap()})}).collect::<Vec<_>>();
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
        .find(|o| o.asset == NATIVE && o.amount == 1000 && o.owner == owner(11))
        .unwrap();
    let source_position = genesis
        .commitments()
        .iter()
        .position(|cm| *cm == source.commitment().unwrap())
        .unwrap() as u32;
    let token_source = (0..genesis.commitments().len())
        .map(|i| genesis.opening(i).unwrap())
        .find(|o| o.asset == token && o.amount == 500 && o.owner == owner(11))
        .unwrap();
    let token_position = genesis
        .commitments()
        .iter()
        .position(|cm| *cm == token_source.commitment().unwrap())
        .unwrap() as u32;
    let tree = NoteTree::new(genesis.commitments()).unwrap();
    let outputs = [
        Opening::new(NATIVE, 100, owner(11)).unwrap(),
        Opening::new(NATIVE, 893, owner(11)).unwrap(),
        Opening::new(token, 100, owner(11)).unwrap(),
        Opening::new(token, 400, owner(11)).unwrap(),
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
                SpendWitness::new(
                    token_source,
                    field(11).field(),
                    tree.membership(token_position).unwrap(),
                )
                .unwrap(),
            ],
            &outputs,
            7,
        )
        .unwrap();
    let creation_tx = Candidate::decode(&creation).unwrap().identity().unwrap();
    let records = outputs
        .iter()
        .enumerate()
        .map(|(i, opening)| SelectedOutputDisclosureV1 {
            context: genesis.context().clone(),
            transaction: creation_tx,
            output_index: i as u16,
            opening: opening.clone(),
        })
        .collect::<Vec<_>>();
    let mut record_bytes = Zeroizing::new(Vec::new());
    for record in &records {
        record_bytes.extend_from_slice(&record.encode().unwrap());
    }
    write(&directory.join("selected-records.bin"), &record_bytes);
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
            let recipient_output = Opening::new(NATIVE, 93, owner(44)).unwrap();
            spend = prover
                .build(
                    genesis.context(),
                    TransferKind::Payment,
                    vec![
                        SpendWitness::new(
                            outputs[0].clone(),
                            field(11).field(),
                            tree.membership(position).unwrap(),
                        )
                        .unwrap(),
                    ],
                    std::slice::from_ref(&recipient_output),
                    7,
                )
                .unwrap();
            let spent_to = SelectedOutputDisclosureV1 {
                context: genesis.context().clone(),
                transaction: Candidate::decode(&spend).unwrap().identity().unwrap(),
                output_index: 0,
                opening: recipient_output,
            };
            write(
                &directory.join("other-record.disclosure"),
                &spent_to.encode().unwrap(),
            );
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
    finish_fixture(&directory, &helper, &expected, encrypted);
}

fn run_cli(
    directory: &Path,
    helper: &Path,
    expected: &ApplicationGenesis,
    height: u64,
    bundle: &Path,
    manifest: Id,
    mode: Mode,
    challenge: Option<Id>,
) -> std::process::Output {
    run_snapshot_cli(
        directory, helper, expected, height, bundle, None, manifest, mode, challenge,
    )
}
fn run_snapshot_cli(
    directory: &Path,
    helper: &Path,
    expected: &ApplicationGenesis,
    height: u64,
    input: &Path,
    audit_key: Option<&Path>,
    manifest: Id,
    mode: Mode,
    challenge: Option<Id>,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cec-disclosure"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("RAYON_NUM_THREADS", "2");
    if let Some(key) = audit_key {
        cmd.arg("verify-grant")
            .arg("--grant")
            .arg(input)
            .arg("--audit-key-file")
            .arg(key);
    } else {
        cmd.arg("verify-snapshot").arg("--snapshot").arg(input);
    }
    cmd.arg("--expected-manifest")
        .arg(hex::encode(manifest))
        .arg("--mode")
        .arg(match mode {
            Mode::ReceiptOnly => "receipt-only",
            Mode::ControlOnly => "control-only",
            Mode::Nullifier => "nullifier",
        })
        .arg("--profile")
        .arg(directory.join("profile"))
        .arg("--native-helper")
        .arg(helper)
        .arg("--genesis")
        .arg(directory.join("engine-genesis.json"))
        .arg("--genesis-sha256")
        .arg(hex::encode(expected.engine_sha256()))
        .arg("--config-hash")
        .arg(hex::encode(expected.ledger().context().config))
        .arg("--blocks")
        .arg(directory.join("blocks-3"))
        .arg("--height")
        .arg(height.to_string())
        .arg("--local-authorization")
        .arg(directory.join("local-authorization.json"));
    if let Some(q) = challenge {
        cmd.arg("--challenge").arg(hex::encode(q));
    }
    cmd.output().unwrap()
}
fn assert_refusal(output: std::process::Output, label: &str) {
    assert!(
        !output.status.success(),
        "{label}: invalid snapshot accepted"
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: refusal emitted partial success"
    );
    assert!(
        output.stderr.starts_with(b"VERIFICATION_FAILED "),
        "{label}: expected bounded verification refusal"
    );
}
// Deliberately skip typed validation only when encoding invalid untrusted evidence.
fn untrusted_bundle(bundle: &Bundle) -> Zeroizing<Vec<u8>> {
    let manifest = bundle.manifest.encode().unwrap();
    let mut bytes = Zeroizing::new(b"CECVSB01".to_vec());
    bytes.extend((manifest.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&manifest);
    for attachment in &bundle.attachments {
        bytes.extend((attachment.len() as u32).to_le_bytes());
        bytes.extend_from_slice(attachment);
    }
    bytes
}
fn immutable_public_report(path: &Path, bytes: &[u8]) {
    if path.exists() {
        assert!(fs::read(path).unwrap() == bytes);
    } else {
        write(path, bytes);
    }
}
fn stored_bundle(path: &Path, build: impl FnOnce() -> Bundle) -> Bundle {
    if path.exists() {
        return Bundle::decode(&Zeroizing::new(fs::read(path).unwrap())).unwrap();
    }
    let bundle = build();
    write(path, &bundle.encode().unwrap());
    bundle
}
fn manifest(
    records: &[SelectedOutputDisclosureV1],
    replay: &VerifiedReplay,
    expected: &ApplicationGenesis,
    mode: Mode,
) -> Manifest {
    let receipt = verify_receipt(&records[0].encode().unwrap(), replay, expected).unwrap();
    Manifest {
        mode,
        coverage: Coverage::SelectedRecords,
        context: receipt.context(),
        nam_context: records[0].context.clone(),
        engine_genesis_sha256: expected.engine_sha256(),
        cut_height: receipt.cut_height(),
        cut_state_hash: receipt.cut_state_hash(),
        anchor_height: receipt.anchor_height(),
        anchor_block_hash: receipt.anchor_block_hash(),
        creation_start: 1,
        creation_end: 1,
        assets: vec![NATIVE, [19; 32]],
        control_profile: (mode != Mode::ReceiptOnly).then(|| control::profile_identity().unwrap()),
        rows: records
            .iter()
            .enumerate()
            .map(|(i, record)| Row {
                disclosure: record.clone(),
                role: if i % 2 == 1 {
                    Role::Change
                } else {
                    Role::IncomingOutput
                },
            })
            .collect(),
    }
}
fn build_bundle(
    manifest: Manifest,
    replay: &VerifiedReplay,
    expected: &ApplicationGenesis,
    base: Id,
) -> Bundle {
    let digest = manifest.digest().unwrap();
    let attachments = if manifest.mode == Mode::ReceiptOnly {
        vec![]
    } else {
        manifest
            .rows
            .iter()
            .enumerate()
            .map(|(i, row)| {
                let receipt =
                    verify_receipt(&row.disclosure.encode().unwrap(), replay, expected).unwrap();
                let mode = if manifest.mode == Mode::Nullifier {
                    control::Mode::Nullifier
                } else {
                    control::Mode::ControlOnly
                };
                control::prove(
                    &row.disclosure,
                    &receipt_binding(&receipt),
                    mode,
                    snapshot::row_challenge(base, digest, i as u32),
                    Zeroizing::new(field(11)),
                )
                .unwrap()
                .encode()
                .unwrap()
            })
            .collect()
    };
    Bundle {
        manifest,
        attachments,
    }
}
fn assert_accounting(checked: &snapshot::AuthenticatedSnapshot, cut: u64, mode: Mode) {
    assert_eq!(checked.totals().len(), 2);
    for total in checked.totals() {
        let (output, spent) = if total.asset == NATIVE {
            (993, if cut == 2 { 100 } else { 0 })
        } else {
            assert_eq!(total.asset, [19; 32]);
            (500, 0)
        };
        assert_eq!(total.selected_output_total, output);
        assert_eq!(
            total.selected_unspent_at_cut,
            (mode == Mode::Nullifier).then_some(output - spent)
        );
        assert_eq!(
            total.selected_spent_by_cut,
            (mode == Mode::Nullifier).then_some(spent)
        );
    }
    assert_eq!(checked.public_cec_fee_total(), 7);
    assert_eq!(checked.fees().len(), 1);
    assert_eq!(checked.fees()[0].fee, 7);
    assert_eq!(checked.rows().len(), 4);
}

// This continuation only replays an immutable completed prefix and preserves all
// generated proofs. It neither reconstructs native keys nor mutates old S04 evidence.
fn finish_fixture(directory: &Path, helper: &Path, expected: &ApplicationGenesis, encrypted: bool) {
    let records_bytes = Zeroizing::new(fs::read(directory.join("selected-records.bin")).unwrap());
    let records = records_bytes
        .chunks_exact(cec_disclosure::SELECTED_OUTPUT_DISCLOSURE_V1_LEN)
        .map(|bytes| SelectedOutputDisclosureV1::decode(bytes).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 4);
    let engine = directory.join("engine-genesis.json");
    assert_eq!(sha(&fs::read(&engine).unwrap()), expected.engine_sha256());
    let replay = |height| {
        VerifiedReplay::replay_until(
            expected,
            helper,
            &engine,
            &directory.join("blocks-3"),
            height,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap()
    };
    let short = replay(2);
    let full = replay(3);
    assert_eq!(
        expected.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    assert_eq!(full.ledger().committed_payments().len(), 2);
    assert_eq!(full.ledger().spends().len(), 3);
    assert_eq!(full.ledger().collected_fees(), 0);
    assert_eq!(full.ledger().staking().unwrap().funded_fee_atoms(), 14);
    let nf = records[0].opening.nullifier(field(11).field()).unwrap();
    let spend_tx = full.ledger().spends().get(&nf.bytes()).unwrap();
    assert_eq!(full.ledger().applied().get(spend_tx), Some(&(2, 0)));
    let base = [81; 32];
    let nf1 = stored_bundle(&directory.join("nf-F1.snapshot"), || {
        build_bundle(
            manifest(&records, &short, expected, Mode::Nullifier),
            &short,
            expected,
            base,
        )
    });
    let nf2 = stored_bundle(&directory.join("nf-F2.snapshot"), || {
        build_bundle(
            manifest(&records, &full, expected, Mode::Nullifier),
            &full,
            expected,
            base,
        )
    });
    let only = stored_bundle(&directory.join("only-F2.snapshot"), || {
        let mut assertion = manifest(&records, &full, expected, Mode::ControlOnly);
        assertion.coverage = Coverage::OwnerAssertedSnapshot;
        build_bundle(assertion, &full, expected, base)
    });
    let receipt = stored_bundle(&directory.join("receipt-F2.snapshot"), || {
        build_bundle(
            manifest(&records, &full, expected, Mode::ReceiptOnly),
            &full,
            expected,
            base,
        )
    });
    if encrypted {
        finish_grants(
            directory, helper, expected, &short, &full, &nf1, &nf2, &only, &receipt, base,
        );
        return;
    }
    let mut reports = vec![];
    for (name, bundle, history, height) in [
        ("nf-F1", &nf1, &short, 2),
        ("nf-F2", &nf2, &full, 3),
        ("only-F2", &only, &full, 3),
        ("receipt-F2", &receipt, &full, 3),
    ] {
        let bytes = bundle.encode().unwrap();
        let m = bundle.manifest.digest().unwrap();
        let challenge = (bundle.manifest.mode != Mode::ReceiptOnly).then_some(base);
        let checked = snapshot::verify(
            &bytes,
            m,
            bundle.manifest.mode,
            challenge,
            history,
            expected,
        )
        .unwrap();
        assert_accounting(&checked, height - 1, bundle.manifest.mode);
        let out = run_cli(
            directory,
            helper,
            expected,
            height,
            &directory.join(format!("{name}.snapshot")),
            m,
            bundle.manifest.mode,
            challenge,
        );
        assert!(
            out.status.success(),
            "standalone {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["status"], "AUTHENTICATED_SNAPSHOT");
        assert_eq!(report["public_cec_fee_total"], "7");
        assert_eq!(report["assets"].as_array().unwrap().len(), 2);
        immutable_public_report(
            &directory.join(format!("verified-{name}.json")),
            &out.stdout,
        );
        reports.push(report);
    }
    let mut refusals = Vec::new();
    let mut refuse =
        |name: &str, bytes: &[u8], m: Id, mode: Mode, challenge: Option<Id>, height| {
            let path = directory.join(format!("refusal-{name}.snapshot"));
            if path.exists() {
                assert!(fs::read(&path).unwrap() == bytes);
            } else {
                write(&path, bytes);
            }
            let error = snapshot::verify(
                bytes,
                m,
                mode,
                challenge,
                if height == 2 { &short } else { &full },
                expected,
            )
            .err()
            .expect("invalid snapshot must refuse");
            if name.starts_with("receipt-wrong-") && !name.ends_with("expected-M") {
                assert_eq!(
                    error,
                    snapshot::Error::Scope,
                    "scope must reach authenticated receipt boundary"
                );
            }
            if name.starts_with("strip-proofs") {
                assert_eq!(error, snapshot::Error::Mode);
            }
            if name == "row-removed-new-M-old-proofs"
                || name == "manifest-substitution-new-M-old-proofs"
            {
                assert!(
                    matches!(error, snapshot::Error::Control(_)),
                    "new M must reach derived proof binding"
                );
            }
            assert_refusal(
                run_cli(
                    directory, helper, expected, height, &path, m, mode, challenge,
                ),
                name,
            );
            refusals.push(name.to_owned());
        };
    let m2 = nf2.manifest.digest().unwrap();
    let bytes2 = nf2.encode().unwrap();
    refuse(
        "wrong-expected-inventory",
        &bytes2,
        [99; 32],
        Mode::Nullifier,
        Some(base),
        3,
    );
    // Recomputed independent M deliberately avoids masking the intended binding refusal.
    let mut removed = nf2.clone();
    removed.manifest.rows.remove(3);
    removed.attachments.remove(3);
    refuse(
        "row-removed-new-M-old-proofs",
        &removed.encode().unwrap(),
        removed.manifest.digest().unwrap(),
        Mode::Nullifier,
        Some(base),
        3,
    );
    let mut substituted = nf2.clone();
    substituted.manifest.rows[3].disclosure = SelectedOutputDisclosureV1::decode(&Zeroizing::new(
        fs::read(directory.join("other-record.disclosure")).unwrap(),
    ))
    .unwrap();
    substituted
        .manifest
        .rows
        .sort_by_key(|row| (row.disclosure.transaction, row.disclosure.output_index));
    refuse(
        "manifest-substitution-new-M-old-proofs",
        &substituted.encode().unwrap(),
        substituted.manifest.digest().unwrap(),
        Mode::Nullifier,
        Some(base),
        3,
    );
    let mut stripped = receipt.clone();
    refuse(
        "strip-proofs-relabel-receipt-required-NF",
        &stripped.encode().unwrap(),
        stripped.manifest.digest().unwrap(),
        Mode::Nullifier,
        Some(base),
        3,
    );
    refuse(
        "strip-proofs-relabel-receipt-required-control",
        &stripped.encode().unwrap(),
        stripped.manifest.digest().unwrap(),
        Mode::ControlOnly,
        Some(base),
        3,
    );
    let mut wrong = nf2.clone();
    wrong.attachments[1] = only.attachments[1].clone();
    refuse(
        "wrong-mode-one-row",
        &untrusted_bundle(&wrong),
        m2,
        Mode::Nullifier,
        Some(base),
        3,
    );
    let mut corrupt = nf2.clone();
    let last = corrupt.attachments[2].len() - 1;
    corrupt.attachments[2][last] ^= 1;
    refuse(
        "corrupt-one-proof",
        &corrupt.encode().unwrap(),
        m2,
        Mode::Nullifier,
        Some(base),
        3,
    );
    let mut missing = bytes2.clone();
    let truncated_len = missing.len() - 10;
    missing.truncate(truncated_len);
    refuse(
        "missing-one-proof",
        &missing,
        m2,
        Mode::Nullifier,
        Some(base),
        3,
    );
    let ordinary_path = directory.join("ordinary-base-challenge.control");
    let ordinary = if ordinary_path.exists() {
        control::Attachment::decode(&Zeroizing::new(fs::read(&ordinary_path).unwrap())).unwrap()
    } else {
        let proof = control::prove(
            &records[0],
            &receipt_binding(
                &verify_receipt(&records[0].encode().unwrap(), &full, expected).unwrap(),
            ),
            control::Mode::Nullifier,
            base,
            Zeroizing::new(field(11)),
        )
        .unwrap();
        write(&ordinary_path, &proof.encode().unwrap());
        proof
    };
    let mut unbound = nf2.clone();
    unbound.attachments[0] = ordinary.encode().unwrap();
    refuse(
        "ordinary-base-challenge-proof",
        &unbound.encode().unwrap(),
        m2,
        Mode::Nullifier,
        Some(base),
        3,
    );
    refuse(
        "wrong-base-challenge",
        &bytes2,
        m2,
        Mode::Nullifier,
        Some([82; 32]),
        3,
    );
    let mut other_cut = nf2.clone();
    other_cut.attachments[0] = nf1.attachments[0].clone();
    refuse(
        "one-proof-other-cut",
        &other_cut.encode().unwrap(),
        m2,
        Mode::Nullifier,
        Some(base),
        3,
    );
    for label in ["state", "anchor"] {
        let mut wrong = nf2.clone();
        if label == "state" {
            wrong.manifest.cut_state_hash[0] ^= 1;
        } else {
            wrong.manifest.anchor_block_hash[0] ^= 1;
        }
        refuse(
            &format!("wrong-cut-{label}"),
            &wrong.encode().unwrap(),
            wrong.manifest.digest().unwrap(),
            Mode::Nullifier,
            Some(base),
            3,
        );
    }
    let mut scope = receipt.clone();
    scope.manifest.assets = vec![NATIVE];
    refuse(
        "receipt-wrong-asset-new-M",
        &scope.encode().unwrap(),
        scope.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    scope = receipt.clone();
    scope.manifest.creation_start = 2;
    scope.manifest.creation_end = 2;
    refuse(
        "receipt-wrong-creation-range-new-M",
        &scope.encode().unwrap(),
        scope.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    scope = receipt.clone();
    scope.manifest.assets[1][31] ^= 0x80;
    refuse(
        "receipt-wrong-full-asset-id-new-M",
        &scope.encode().unwrap(),
        scope.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    refuse(
        "receipt-wrong-expected-M",
        &receipt.encode().unwrap(),
        [98; 32],
        Mode::ReceiptOnly,
        None,
        3,
    );
    // Raw replacements retain strict framing and force the canonical decoder boundary.
    let receipt_bytes = receipt.encode().unwrap();
    let row0 = records[0].encode().unwrap();
    let row1 = records[1].encode().unwrap();
    let offset0 = receipt_bytes
        .windows(row0.len())
        .position(|w| w == &row0[..])
        .unwrap();
    let offset1 = receipt_bytes
        .windows(row1.len())
        .position(|w| w == &row1[..])
        .unwrap();
    let mut reordered = receipt_bytes.clone();
    reordered[offset0..offset0 + row0.len()].copy_from_slice(&row1);
    reordered[offset1..offset1 + row1.len()].copy_from_slice(&row0);
    refuse(
        "noncanonical-row-order",
        &reordered,
        receipt.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    let mut duplicate = receipt_bytes.clone();
    duplicate[offset1..offset1 + row0.len()].copy_from_slice(&row0);
    refuse(
        "resolved-output-alias-duplicate",
        &duplicate,
        receipt.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    let mut tail = receipt_bytes.clone();
    tail.push(0);
    refuse(
        "trailing-extension",
        &tail,
        receipt.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    let mut unknown_coverage = receipt_bytes.clone();
    unknown_coverage[12 + 9] = 2;
    refuse(
        "unsupported-required-coverage",
        &unknown_coverage,
        receipt.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    let too_big = Zeroizing::new(vec![0u8; snapshot::MAX_BUNDLE_BYTES + 1]);
    refuse(
        "oversized-bundle",
        &too_big,
        receipt.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        3,
    );
    // Reject impossible coverage at typed construction before any proof work.
    stripped.manifest.coverage = Coverage::OwnerAssertedSnapshot;
    assert!(
        stripped.encode().is_err(),
        "receipt-only cannot assert owner-authenticated completeness"
    );
    let mut too_many = receipt.manifest.clone();
    too_many.rows.push(too_many.rows[0].clone());
    assert!(too_many.encode().is_err());
    write(&directory.join("result.json"), &serde_json::to_vec(&json!({
        "schema":"cec-view-s05-focused-history-v1", "status":"PASS", "fixture_scope":"fresh offline signed two-asset monetary history and independent snapshot processes; no live owner or services",
        "profile":"DposS06Local", "epoch_blocks":5, "native_headers":3,"monetary_proofs":2,"genesis_owner_proofs":4,
        "creation_height":1,"spend_height":2,"successor_height":3,"creation_range":[1,1],"selected_rows":4,"selected_assets":2,
        "selected_cec_output_total":"993","selected_token_output_total":"500","f1_cec_unspent":"993","f2_cec_unspent":"893",
        "token_unspent":"500","unique_creation_cec_fee":"7","native_funded_fees":"14",
        "nam_profile":hex::encode(expected.ledger().descriptor().profile_id()),"control_profile":hex::encode(control::profile_identity().unwrap()),
        "lock_sha256":hex::encode(sha(include_bytes!("../../../Cargo.lock"))),"observer_sha256":hex::encode(sha(&fs::read(helper).unwrap())),
        "verifier_sha256":hex::encode(sha(&fs::read(env!("CARGO_BIN_EXE_cec-disclosure")).unwrap())),"engine_genesis_sha256":hex::encode(expected.engine_sha256()),
        "descriptor_id":hex::encode(cec_ledger::descriptor_digest(expected.ledger().descriptor().bytes())),"genesis_artifact":hex::encode(expected.ledger().descriptor().nam_genesis().artifact_identity()),
        "r2_fresh_proof_checks":short.work().proof_checks,"r3_fresh_proof_checks":full.work().proof_checks,
        "standalone_results":reports.len(),"standalone_refusals":refusals,"typed_coverage_and_row_limit_refused":true
    })).unwrap());
    println!(
        "PASS: genuine signed fast5 H1 two-asset self-payment/H2 spend/H3 successor; four independent snapshot modes/cuts and {} refusals",
        refusals.len()
    );
}

// All grant cases share the one freshly authenticated S06 prefix. This is a
// delivery/verification composition fixture, not a protected-owner journey.
fn finish_grants(
    directory: &Path,
    helper: &Path,
    expected: &ApplicationGenesis,
    short: &VerifiedReplay,
    full: &VerifiedReplay,
    nf1: &Bundle,
    nf2: &Bundle,
    only: &Bundle,
    receipt: &Bundle,
    base: Id,
) {
    let grants = directory.join("grants");
    let keys = directory.join("audit-keys");
    private_dir(&grants);
    private_dir(&keys);
    let mut reports = vec![];
    for (name, bundle, history, height) in [
        ("nf-F1", nf1, short, 2),
        ("nf-F2", nf2, full, 3),
        ("only-F2", only, full, 3),
        ("receipt-F2", receipt, full, 3),
    ] {
        let bytes = bundle.encode().unwrap();
        let m = bundle.manifest.digest().unwrap();
        let challenge = (bundle.manifest.mode != Mode::ReceiptOnly).then_some(base);
        let checked = snapshot::verify(
            &bytes,
            m,
            bundle.manifest.mode,
            challenge,
            history,
            expected,
        )
        .unwrap();
        assert_accounting(&checked, height - 1, bundle.manifest.mode);
        let (grant_path, key_path) = stored_grant(&grants, &keys, name, &bytes, false);
        let key_bytes = grant::read_audit_key(&key_path).unwrap();
        assert!(
            grant::decrypt_snapshot(&fs::read(&grant_path).unwrap(), &key_bytes).unwrap() == bytes
        );
        let out = run_snapshot_cli(
            directory,
            helper,
            expected,
            height,
            &grant_path,
            Some(&key_path),
            m,
            bundle.manifest.mode,
            challenge,
        );
        assert!(
            out.status.success(),
            "standalone grant {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["status"], "AUTHENTICATED_SNAPSHOT");
        assert_eq!(report["plaintext"], false);
        assert_eq!(report["input_format"], "CECVAG01");
        assert_eq!(
            report["input_encryption"]["status"],
            "AUTHENTICATED_AGE_ENVELOPE"
        );
        assert_eq!(
            report["input_encryption"]["sender_authorship"],
            "NOT_ESTABLISHED"
        );
        assert_eq!(
            report["input_encryption"]["recipient_exclusivity"],
            "NOT_CERTIFIED"
        );
        assert_eq!(report["report_contains_sensitive_plaintext"], true);
        assert_eq!(report["public_cec_fee_total"], "7");
        assert_eq!(report["rows"].as_array().unwrap().len(), 4);
        assert_eq!(report["assets"].as_array().unwrap().len(), 2);
        assert_eq!(report["cut_height"], (height - 1).to_string());
        assert_eq!(report["anchor_height"], height.to_string());
        assert_eq!(report["creation_start"], "1");
        assert_eq!(report["creation_end"], "1");
        assert_eq!(report["verified_coverage"], "SelectedRecords");
        assert_eq!(
            report["coverage"],
            if bundle.manifest.coverage == Coverage::OwnerAssertedSnapshot {
                "OwnerAssertedSnapshot"
            } else {
                "SelectedRecords"
            }
        );
        for total in report["assets"].as_array().unwrap() {
            let (output, spent) = if total["asset_id"] == hex::encode(NATIVE) {
                (993, if height == 3 { 100 } else { 0 })
            } else {
                assert_eq!(total["asset_id"], hex::encode([19; 32]));
                (500, 0)
            };
            assert_eq!(total["selected_output_total"], output.to_string());
            if bundle.manifest.mode == Mode::Nullifier {
                assert_eq!(
                    total["selected_unspent_at_cut"],
                    (output - spent).to_string()
                );
                assert_eq!(total["selected_spent_by_cut"], spent.to_string());
                assert_eq!(report["spent_totals_status"], "CHECKED_AT_CUT");
            } else {
                assert!(total["selected_unspent_at_cut"].is_null());
                assert!(total["selected_spent_by_cut"].is_null());
                assert_eq!(report["spent_totals_status"], "NOT_CHECKED");
            }
        }
        write(
            &directory.join(format!("verified-grant-{name}.json")),
            &out.stdout,
        );
        reports.push(report);
    }
    // Random ciphertexts alone would not prove new keys: compare both secret
    // identity lines and derived public recipients without printing either.
    let bytes = nf2.encode().unwrap();
    let first = grant::encrypt_snapshot(&bytes).unwrap();
    let second = grant::encrypt_snapshot(&bytes).unwrap();
    assert!(first.audit_key != second.audit_key);
    assert!(first.ciphertext != second.ciphertext);
    let public = |key: &[u8]| {
        std::str::from_utf8(&key[..key.len() - 1])
            .unwrap()
            .parse::<age::x25519::Identity>()
            .unwrap()
            .to_public()
            .to_string()
    };
    assert!(public(&first.audit_key) != public(&second.audit_key));
    assert!(grant::decrypt_snapshot(&first.ciphertext, &first.audit_key).unwrap() == bytes);
    assert!(grant::decrypt_snapshot(&second.ciphertext, &second.audit_key).unwrap() == bytes);
    assert!(grant::decrypt_snapshot(&first.ciphertext, &second.audit_key).is_err());
    assert!(grant::decrypt_snapshot(&second.ciphertext, &first.audit_key).is_err());
    // The standalone viewer also refuses a wrong private key before history.
    let wrong_key_path = keys.join("wrong-key.txt");
    write(&wrong_key_path, &second.audit_key);
    assert_refusal(
        run_snapshot_cli(
            directory,
            helper,
            expected,
            3,
            &grants.join("nf-F2.grant"),
            Some(&wrong_key_path),
            nf2.manifest.digest().unwrap(),
            Mode::Nullifier,
            Some(base),
        ),
        "wrong-disclosure-key",
    );

    let mut refusals = vec!["wrong-disclosure-key".to_owned()];
    let mut refuse = |name: &str,
                      bytes: &[u8],
                      m: Id,
                      mode: Mode,
                      challenge: Option<Id>,
                      malformed: bool,
                      expected_error: Option<snapshot::Error>| {
        if let Some(wanted) = expected_error {
            let actual = snapshot::verify(bytes, m, mode, challenge, full, expected)
                .err()
                .expect("invalid snapshot");
            assert_eq!(
                actual, wanted,
                "{name}: must reach selected verification boundary"
            );
        }
        let (grant_path, key_path) = stored_grant(&grants, &keys, name, bytes, malformed);
        let grant_bytes = fs::read(&grant_path).unwrap();
        let key = grant::read_audit_key(&key_path).unwrap();
        if !malformed {
            assert!(
                grant::decrypt_snapshot(&grant_bytes, &key)
                    .unwrap()
                    .as_slice()
                    == bytes
            );
        }
        assert_refusal(
            run_snapshot_cli(
                directory,
                helper,
                expected,
                3,
                &grant_path,
                Some(&key_path),
                m,
                mode,
                challenge,
            ),
            name,
        );
        refusals.push(name.to_owned());
    };
    let m = nf2.manifest.digest().unwrap();
    refuse(
        "wrong-independent-M",
        &bytes,
        [99; 32],
        Mode::Nullifier,
        Some(base),
        false,
        Some(snapshot::Error::ExpectedManifest),
    );
    refuse(
        "wrong-independent-mode",
        &bytes,
        m,
        Mode::ControlOnly,
        Some(base),
        false,
        Some(snapshot::Error::Mode),
    );
    refuse(
        "wrong-independent-challenge",
        &bytes,
        m,
        Mode::Nullifier,
        Some([82; 32]),
        false,
        None,
    );
    let mut corrupt = nf2.clone();
    let last = corrupt.attachments[2].len() - 1;
    corrupt.attachments[2][last] ^= 1;
    let corrupt_bytes = corrupt.encode().unwrap();
    assert!(matches!(
        snapshot::verify(
            &corrupt_bytes,
            m,
            Mode::Nullifier,
            Some(base),
            full,
            expected
        ),
        Err(snapshot::Error::Control(_))
    ));
    refuse(
        "corrupt-required-proof",
        &corrupt_bytes,
        m,
        Mode::Nullifier,
        Some(base),
        false,
        None,
    );
    let receipt_bytes = receipt.encode().unwrap();
    let receipt_m = receipt.manifest.digest().unwrap();
    let mut asset = receipt.clone();
    asset.manifest.assets = vec![NATIVE];
    refuse(
        "receipt-asset-scope-new-M",
        &asset.encode().unwrap(),
        asset.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        false,
        Some(snapshot::Error::Scope),
    );
    let mut window = receipt.clone();
    window.manifest.creation_start = 2;
    window.manifest.creation_end = 2;
    refuse(
        "receipt-window-scope-new-M",
        &window.encode().unwrap(),
        window.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        false,
        Some(snapshot::Error::Scope),
    );
    let mut network = receipt.clone();
    network.manifest.context.network[0] ^= 1;
    refuse(
        "receipt-network-context-new-M",
        &network.encode().unwrap(),
        network.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        false,
        Some(snapshot::Error::Context),
    );
    let mut extra_asset = receipt.clone();
    extra_asset.manifest.assets.push([20; 32]);
    refuse(
        "extra-approved-asset",
        &extra_asset.encode().unwrap(),
        receipt_m,
        Mode::ReceiptOnly,
        None,
        false,
        Some(snapshot::Error::ExpectedManifest),
    );
    // Compare a three-row approval against a coherent fourth real row, keeping
    // the independent approved M. The cap must not mask inventory checking.
    let mut subset = receipt.clone();
    subset.manifest.rows.pop();
    refuse(
        "extra-approved-record",
        &receipt_bytes,
        subset.manifest.digest().unwrap(),
        Mode::ReceiptOnly,
        None,
        false,
        Some(snapshot::Error::ExpectedManifest),
    );
    let mut malformed = receipt_bytes.clone();
    malformed[0] ^= 1;
    refuse(
        "authenticated-malformed-bundle",
        &malformed,
        receipt_m,
        Mode::ReceiptOnly,
        None,
        true,
        None,
    );
    drop(refuse);
    write(&directory.join("result.json"), &serde_json::to_vec(&json!({
        "schema":"cec-view-s06-focused-history-v1","status":"PASS",
        "fixture_scope":"fresh offline signed two-asset monetary history and independent grant processes; controlled fixture, no live owner or services",
        "profile":"DposS06Local","epoch_blocks":5,"native_headers":3,"monetary_proofs":2,"genesis_owner_proofs":4,
        "creation_height":1,"spend_height":2,"successor_height":3,"creation_range":[1,1],"selected_rows":4,"selected_assets":2,
        "selected_cec_output_total":"993","selected_token_output_total":"500","f1_cec_unspent":"993","f2_cec_unspent":"893",
        "token_unspent":"500","unique_creation_cec_fee":"7","native_funded_fees":"14",
        "nam_profile":hex::encode(expected.ledger().descriptor().profile_id()),"control_profile":hex::encode(control::profile_identity().unwrap()),
        "lock_sha256":hex::encode(sha(include_bytes!("../../../Cargo.lock"))),"observer_sha256":hex::encode(sha(&fs::read(helper).unwrap())),
        "verifier_sha256":hex::encode(sha(&fs::read(env!("CARGO_BIN_EXE_cec-disclosure")).unwrap())),"engine_genesis_sha256":hex::encode(expected.engine_sha256()),
        "descriptor_id":hex::encode(cec_ledger::descriptor_digest(expected.ledger().descriptor().bytes())),"genesis_artifact":hex::encode(expected.ledger().descriptor().nam_genesis().artifact_identity()),
        "r2_fresh_proof_checks":short.work().proof_checks,"r3_fresh_proof_checks":full.work().proof_checks,
        "standalone_results":reports.len(),"standalone_refusals":refusals,
        "fresh_identity_recipient_and_ciphertext_distinct":true,"both_matching_keys_exact_recovery":true,"both_crossed_keys_refused":true,
        "standalone_environment":"cleared; PATH LANG RAYON_NUM_THREADS only; no owner socket, wallet, seed or recovery credential"
    })).unwrap());
    println!(
        "PASS: fresh signed fast5 H1/H2/H3; four independent encrypted modes/cuts, key isolation and {} composition refusals",
        refusals.len()
    );
}

fn stored_grant(
    grants: &Path,
    keys: &Path,
    name: &str,
    bytes: &[u8],
    malformed: bool,
) -> (PathBuf, PathBuf) {
    use age::secrecy::ExposeSecret;
    let (ciphertext, key) = if malformed {
        // Test-only bypass: valid age authentication over intentionally invalid
        // inner S05 bytes must still refuse. No production unverified API.
        let identity = age::x25519::Identity::generate();
        let mut payload = Zeroizing::new(b"CECVAG01".to_vec());
        payload.extend(u32::try_from(bytes.len()).unwrap().to_le_bytes());
        payload.extend_from_slice(bytes);
        let mut ciphertext = b"CECVAG01".to_vec();
        ciphertext.extend(age::encrypt(&identity.to_public(), &payload).unwrap());
        let serialized = identity.to_string();
        let mut key = Zeroizing::new(Vec::with_capacity(serialized.expose_secret().len() + 1));
        key.extend_from_slice(serialized.expose_secret().as_bytes());
        key.push(b'\n');
        (ciphertext, key)
    } else {
        let encrypted = grant::encrypt_snapshot(bytes).unwrap();
        (encrypted.ciphertext, encrypted.audit_key)
    };
    let grant_path = grants.join(format!("{name}.grant"));
    let key_path = keys.join(format!("{name}.txt"));
    write(&grant_path, &ciphertext);
    write(&key_path, &key);
    assert_eq!(
        fs::metadata(&grant_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    (grant_path, key_path)
}
