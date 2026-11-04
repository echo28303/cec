//! Bounded current-state measurements. All engine inputs are synthetic component
//! data; these timings establish neither native finality nor storage durability of
//! the guarded writer's external head transaction.
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{
    BlockContext, InitializationTrust, Ledger,
    page_store::{self, Budget, Change, Coverage, PageStore},
    paged_state::PagedLedger,
};
use cec_nam::{
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis, Trust},
    note::{self, FieldBytes, Opening},
    operation::Candidate,
    proof::{Artifacts, Prover, SpendWitness, TransferKind},
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
fn field(n: u64) -> FieldBytes {
    let mut b = [0; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    FieldBytes::new(b).unwrap()
}
fn output(amount: u64) -> Opening {
    Opening::new(
        note::NATIVE,
        amount,
        FieldBytes::from_field(note::owner(field(7).field()).unwrap()),
    )
    .unwrap()
}
fn block() -> BlockContext {
    BlockContext {
        height: 1,
        time: None,
        engine_hash: Some([91; 32]),
    }
}
struct Fixture {
    artifacts: Arc<Artifacts>,
    prover: Prover,
    genesis: Genesis,
    bytes: Vec<u8>,
    descriptor: Vec<u8>,
    trust: InitializationTrust,
}
impl Fixture {
    fn new() -> Self {
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let prover = Prover::new(artifacts.clone()).unwrap();
        let policy = ResourcePolicy {
            weights: ResourceUsage::from_terms([1; 7]),
            max_public_bytes: 1048576,
            max_work: 2000000,
        };
        let bootstrap = Bootstrap {
            network: [9; 32],
            native_precision: 0,
            admission_key: SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes(),
        }
        .encode()
        .unwrap();
        let native = NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let registry = supply::encode_registry(&native, &[]).unwrap();
        let allocations = (0..1024)
            .map(|i| Allocation {
                asset: note::NATIVE,
                ordinal: i,
                amount: if i == 0 {
                    1000
                } else if i == 1023 {
                    supply::GENESIS_CEC as u64 - 2022
                } else {
                    1
                },
                owner: output(1).owner,
            })
            .collect::<Vec<_>>();
        let allocations = supply::encode_allocations(&allocations).unwrap();
        let config = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        };
        let bytes = genesis::build(&config, artifacts.identity(), policy.id().unwrap()).unwrap();
        let anchor = Trust {
            artifact: genesis::artifact_identity(&bytes),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        let genesis = Genesis::authenticate(&bytes, &anchor).unwrap();
        let roster=(0..4u8).map(|i|json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+5;32]).verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes([i+21;32]).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
        let descriptor=cj::encode(&json!({"schema_version":"cec-network-nam-v1","genesis_artifact":hex::encode(anchor.artifact),"profile_id":hex::encode(artifacts.identity()),"roster":roster,"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}})).unwrap();
        let trust = InitializationTrust {
            genesis: anchor,
            descriptor: cec_ledger::descriptor_digest(&descriptor),
        };
        Self {
            artifacts,
            prover,
            genesis,
            bytes,
            descriptor,
            trust,
        }
    }
    fn ledger(&self, crypto: &NativeCrypto) -> Ledger {
        Ledger::initialize_nam(
            crypto,
            self.artifacts.clone(),
            &self.descriptor,
            &self.bytes,
            &self.trust,
        )
        .unwrap()
    }
    fn spends(&self, ledger: &Ledger, positions: &[usize]) -> Vec<SpendWitness> {
        positions
            .iter()
            .map(|&i| {
                SpendWitness::new(
                    self.genesis.opening(i).unwrap(),
                    field(7).field(),
                    ledger.tree().nam_witness(i as u64).unwrap(),
                )
                .unwrap()
            })
            .collect()
    }
}
fn entry(ledger: &Ledger, bytes: &[u8]) -> (Vec<u8>, Vec<Certificate>) {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let certificates = [Phase::Reserve, Phase::Publish].map(|phase| {
        let votes = (0..3u8)
            .map(|i| Vote {
                phase,
                tx,
                signer: u32::from(i),
                signature: SigningKey::from_bytes(&[i + 1; 32])
                    .sign(&ledger.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .unwrap()
    });
    let receipt = Receipt::encode_selected(
        bytes,
        &certificates[0],
        &certificates[1],
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    (framed, certificates.to_vec())
}
fn key(i: u64) -> Vec<u8> {
    let mut key = vec![0; 32];
    key[..8].copy_from_slice(&i.to_be_bytes());
    key
}
fn measure_index(directory: &Path, ledger: &Ledger) -> Value {
    let context = page_store::Context {
        network: ledger.context().network,
        config: ledger.context().config,
        genesis: ledger.genesis_hash(),
        profile: ledger.context().profile,
    };
    let mut store = PageStore::open(
        directory,
        [99; 32],
        context,
        "fee-calibration-spends",
        Coverage::Sparse,
    )
    .unwrap();
    let changes = (0..1024)
        .map(|i| Change::Put(key(i), vec![42; 32]))
        .collect::<Vec<_>>();
    let root = store
        .apply(
            &store.empty_root(),
            &changes,
            Budget {
                changes: 1024,
                ..Default::default()
            },
        )
        .unwrap();
    let mut warm = vec![];
    let mut cold = vec![];
    let mut writes = vec![];
    for i in 0..3 {
        let started = Instant::now();
        for j in 0..1000 {
            assert!(store.get(&root, &key(j % 1024)).unwrap().is_some());
        }
        warm.push(started.elapsed().as_nanos() / 1000);
        let started = Instant::now();
        for j in 0..100 {
            store.clear_cache();
            assert!(store.get(&root, &key(j % 1024)).unwrap().is_some());
        }
        cold.push(started.elapsed().as_nanos() / 100);
        let started = Instant::now();
        let changed = store
            .apply(
                &root,
                &[Change::Put(key(1024 + i), vec![43; 32])],
                Budget::default(),
            )
            .unwrap();
        writes.push(started.elapsed().as_nanos());
        assert_eq!(changed.count(), 1025);
    }
    json!({"rows":1024,"warm_query_ns_per_sample":warm,"warm_samples_per_window":1000,"cold_query_ns_per_sample":cold,"cold_samples_per_window":100,"single_nullifier_index_insert_ns":writes,"scope":"actual current PageStore on synthetic public index rows; immutable objects fsynced, head transaction excluded"})
}
#[test]
#[ignore = "bounded genuine proof/state calibration in release"]
fn measured_current_state_and_compositions() {
    let directory = std::env::var_os("CEC_FEE_STATE_DIRECTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("cec-fee-state-{}", std::process::id()))
        });
    std::fs::create_dir(&directory).unwrap();
    let started = Instant::now();
    let fixture = Fixture::new();
    let initialization_ns = started.elapsed().as_nanos();
    let crypto = NativeCrypto::new();
    let baseline = fixture.ledger(&crypto);
    let index = measure_index(&directory.join("index"), &baseline);
    let mut compositions = vec![];
    for (name, positions, outputs) in [
        ("one_input_one_output", vec![0], vec![output(999)]),
        ("three_inputs_one_output", vec![0, 1, 2], vec![output(1001)]),
        (
            "one_input_six_outputs",
            vec![0],
            vec![
                output(100),
                output(100),
                output(100),
                output(100),
                output(100),
                output(499),
            ],
        ),
    ] {
        let started = Instant::now();
        let bytes = fixture
            .prover
            .build(
                fixture.genesis.context(),
                TransferKind::Payment,
                fixture.spends(&baseline, &positions),
                &outputs,
                1,
            )
            .unwrap();
        let prove_ns = started.elapsed().as_nanos();
        std::fs::write(directory.join(format!("{name}.bin")), &bytes).unwrap();
        let (framed, certificates) = entry(&baseline, &bytes);
        let started = Instant::now();
        for certificate in &certificates {
            for _ in 0..100 {
                certificate
                    .verify(&baseline.context(), baseline.descriptor().roster())
                    .unwrap();
            }
        }
        let certificate_ns = started.elapsed().as_nanos() / 200;
        // Warm immutable proof verification only. All current state/certificate checks
        // remain inside the later prepare samples; no timer is subtracted or summed.
        baseline.verify_payment(&crypto, &bytes).unwrap();
        let mut memory_prepare = vec![];
        let mut memory_activate = vec![];
        let mut paged_prepare = vec![];
        let mut paged_activate = vec![];
        let mut append_ns = vec![];
        for sample in 0..3 {
            let mut memory = baseline.clone();
            let started = Instant::now();
            let prepared = memory
                .prepare_with_context(&crypto, block(), &[framed.clone()])
                .unwrap();
            memory_prepare.push(started.elapsed().as_nanos());
            let started = Instant::now();
            memory.activate(&prepared).unwrap();
            memory_activate.push(started.elapsed().as_nanos());
            let path = directory.join(format!("{name}-paged-{sample}"));
            let mut paged = PagedLedger::import_genesis(&path, &baseline).unwrap();
            let started = Instant::now();
            let prepared = paged
                .prepare_with_context(&crypto, block(), &[framed.clone()])
                .unwrap();
            paged_prepare.push(started.elapsed().as_nanos());
            let started = Instant::now();
            paged.activate(&prepared).unwrap();
            paged_activate.push(started.elapsed().as_nanos());
            assert_eq!(memory.state_hash(), paged.state_hash());
            let mut tree = baseline.tree().clone();
            let cms = outputs
                .iter()
                .map(|o| o.commitment().unwrap().bytes())
                .collect::<Vec<_>>();
            let started = Instant::now();
            tree.append(&cms).unwrap();
            append_ns.push(started.elapsed().as_nanos() / cms.len() as u128);
        }
        let usage =
            cec_nam::fees::candidate_resources(&Candidate::decode(&bytes).unwrap()).unwrap();
        compositions.push(json!({"name":name,"usage":usage.terms(),"prove_ns":prove_ns,"certificate_verify_ns_per_certificate":certificate_ns,"certificate_samples":200,"certificate_signatures_each":3,"memory_prepare_ns":memory_prepare,"memory_activate_ns":memory_activate,"paged_prepare_ns":paged_prepare,"paged_activate_ns":paged_activate,"tree_append_ns_per_output":append_ns,"note":"proof cache warm; prepare includes live checks, certificate verification, state fold/tree and (paged) immutable publication; timers are disjoint observations, not nested additive prices"}));
    }
    let result = json!({"scope":"component data; synthetic block engine input; no native activation or guarded durable head claim","artifacts":hex::encode(fixture.artifacts.identity()),"genesis_commitments":1024,"initialization_including_artifact_setup_ns":initialization_ns,"index":index,"compositions":compositions,"storage":directory});
    println!("{}", serde_json::to_string(&result).unwrap());
    if let Ok(path) = std::env::var("CEC_FEE_STATE_MEASUREMENTS") {
        std::fs::write(path, serde_json::to_vec_pretty(&result).unwrap()).unwrap();
    }
}

#[test]
#[ignore = "bounded genuine uncached signature calibration"]
fn measured_uncached_certificate_signatures() {
    use cec_core::{certificate::Roster, wire::Context};
    let keys = (0..4u8)
        .map(|i| {
            SigningKey::from_bytes(&[i + 1; 32])
                .verifying_key()
                .to_bytes()
        })
        .collect::<Vec<_>>();
    let context = Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    };
    let tx = [4; 32];
    let votes = (0..3u8)
        .map(|i| Vote {
            phase: Phase::Reserve,
            tx,
            signer: u32::from(i),
            signature: SigningKey::from_bytes(&[i + 1; 32])
                .sign(&context.statement(Phase::Reserve, tx))
                .to_bytes(),
        })
        .collect::<Vec<_>>();
    let certificate = Certificate::collect(
        &context,
        &Roster::from_keys(&keys).unwrap(),
        Phase::Reserve,
        tx,
        &votes,
    )
    .unwrap();
    let mut samples = vec![];
    let mut strict_samples = vec![];
    for _ in 0..3 {
        let mut elapsed = 0;
        let mut strict = 0;
        for _ in 0..100 {
            // This fresh roster owns an empty cache. Key parsing/setup is outside
            // the certificate timer; cryptographic checks are verified by counter.
            let roster = Roster::from_keys(&keys).unwrap();
            let started = Instant::now();
            certificate.verify(&context, &roster).unwrap();
            elapsed += started.elapsed().as_nanos();
            let metrics = roster.verification_metrics();
            assert_eq!(metrics["strict_signature_calls"].as_u64().unwrap(), 3);
            strict += metrics["strict_signature_ns"].as_u64().unwrap() as u128;
        }
        samples.push(elapsed / 100);
        strict_samples.push(strict / 300);
    }
    let result = json!({"scope":"genuine synthetic certificate, fresh per-sample roster cache; key parse excluded", "signatures_per_certificate":3,"windows":3,"samples_per_window":100,"uncached_certificate_ns":samples,"strict_signature_ns":strict_samples});
    println!("{}", result);
    if let Ok(path) = std::env::var("CEC_FEE_CERTIFICATE_MEASUREMENTS") {
        std::fs::write(path, serde_json::to_vec_pretty(&result).unwrap()).unwrap();
    }
}
