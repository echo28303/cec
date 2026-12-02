//! Genuine isolated S03 host: protected native originals, real PNDR services,
//! signatures, proofs and signed native checkpoints. No mock financial owner.
#[path = "send_financial/api.rs"]
mod api;
#[path = "send_financial/batch_fixture.rs"]
mod batch_fixture;
#[path = "send_financial/fee_fixture.rs"]
mod fee_fixture;
#[path = "send_financial/home_assets_fixture.rs"]
mod home_assets_fixture;
#[path = "send_financial/logical_activity_fixture.rs"]
mod logical_activity_fixture;
#[path = "send_financial/integrated_protection.rs"]
mod integrated_protection;
#[path = "send_financial/protection_repair_fixture.rs"]
mod protection_repair_fixture;
#[allow(dead_code)]
#[path = "support/nam_genesis.rs"]
mod nam_genesis;
#[path = "send_financial/reply_loss.rs"]
mod reply_loss;
#[path = "send_financial/service_routing_fixture.rs"]
mod service_routing_fixture;

use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::pndr_wallet_gui_s25_binding::InitialActionProfile;
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::{
    fees::{ResourcePolicy, ResourceUsage},
    genesis,
    note::{FieldBytes, NATIVE},
    proof::Artifacts,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use cec_wallet::{
    native_network::{
        AccountRoute, InstalledNetwork, NativeNetwork, NetworkConfiguration, NetworkKind,
        ReleaseDefault,
    },
    native_session::{NativeWallet, Session},
    native_setup::{NativeSetup, ProtectionChoice, SetupIntent},
    pndr_owner_setup::{CreateWallet, SetupEnvironment},
    pndr_owner_runtime::s22_funding::{
        S22_SELECTION_SCHEMA as S22_SELECTION, S23_SELECTION_SCHEMA as S23_SELECTION,
        validate_s25_selection_qualification,
    },
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, Protection},
    s03_financial_fixture::{Fixture, Role, Services, Workers},
    wallet_accounts::{AccountBinding, AccountContext},
    wallet_recovery_package::portable::random_package_id,
};
use cec_wallet_catalog::BackendReference;
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Id = [u8; 32];
const SLOT: [u8; 16] = [0x33; 16];
const PASSWORD: &[u8] = b"S03 disposable local monetary test custody";
static GUI_PAYMENT_PASSWORD: OnceLock<Vec<u8>> = OnceLock::new();
static GUI_S18_INITIAL_ACTION_SECONDS: OnceLock<u64> = OnceLock::new();
static GUI_S25_INITIAL_ACTION_PROFILE: OnceLock<InitialActionProfile> = OnceLock::new();
static INSTALLED_PAYER_ACTION_SECONDS: OnceLock<u64> = OnceLock::new();
static INSTALLED_PEER_PASSWORD: OnceLock<zeroize::Zeroizing<Vec<u8>>> = OnceLock::new();
static INSTALLED_PEER_SELECTION: OnceLock<Id> = OnceLock::new();
const S20_SHORT_INITIAL_ACTION_SECONDS: u64 = 1_800;
const S21_SELECTION: &str = "cec-wallet-gui-s21-open-expiry-selection-v1";
const S25_SELECTION: &str = "cec-wallet-gui-s25-installed-recovery-selection-v1";
fn random() -> Id {
    random_package_id().unwrap()
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: SLOT,
        password: fixture_password(),
    }
}
fn fixture_password() -> &'static [u8] {
    if let Some(password) = INSTALLED_PEER_PASSWORD.get() {
        return password.as_slice();
    }
    GUI_PAYMENT_PASSWORD.get().map(Vec::as_slice).unwrap_or(PASSWORD)
}

fn installed_password_from_stdin() -> zeroize::Zeroizing<Vec<u8>> {
    use std::io::Read;

    let mut password = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().lock().take(1026).read_until(b'\n', &mut password).unwrap();
    if password.last() == Some(&b'\n') {
        password.pop();
    }
    assert!((1..=1024).contains(&password.len()), "expected one private password input line");
    password
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn mkdir(p: &Path) {
    fs::DirBuilder::new().mode(0o700).create(p).unwrap()
}
fn put(p: &Path, b: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .unwrap();
    f.write_all(b).unwrap();
    f.sync_all().unwrap()
}
fn sha(p: &Path) -> Id {
    Sha256::digest(fs::read(p).unwrap()).into()
}
fn checked_pin(p: &cec_wallet::pndr_owner_runtime::PinnedFile) {
    assert_eq!(hex::encode(sha(&p.path)), p.sha256_hex);
    assert_eq!(p.path.canonicalize().unwrap(), p.path)
}
fn role(index: usize) -> Role {
    [Role::Payer, Role::Recipient, Role::Onward][index]
}
static FIXTURE: OnceLock<Fixture> = OnceLock::new();
fn fixture() -> Fixture {
    *FIXTURE.get().unwrap_or(&Fixture::S03)
}
fn root() -> &'static Path {
    fixture().root()
}
struct Driver {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    root: PathBuf,
    stdout: fs::File,
    sequence: u32,
}
impl Driver {
    fn new(binary: &Path, root: &Path, diagnostics: &Path) -> Self {
        // The Go fixture authenticates an empty signed-root before init. Keep
        // every host duty and diagnostic outside that separately owned root.
        assert!(fs::read_dir(root).unwrap().next().is_none());
        mkdir(diagnostics);
        let mut child = Command::new(binary)
            .args([
                "-test.run",
                "^TestS07SignedEvidenceFixture$",
                "-test.v=true",
                "-test.timeout=0",
            ])
            .env("CEC_S07_SIGNED_ROOT", root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(diagnostics.join("driver-stderr"))
                    .unwrap(),
            )
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            root: diagnostics.into(),
            stdout: fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(diagnostics.join("driver-stdout"))
                .unwrap(),
            sequence: 0,
        }
    }
    fn resume(binary: &Path, native: &Path) -> (Self, Value) {
        let duties = root().join("signing-duties");
        assert!(duties.join("003-response.json").exists());
        assert!(!duties.join("004-request.json").exists());
        let log = |name: &str| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(duties.join(name))
                .unwrap()
        };
        let mut child = Command::new(binary)
            .args([
                "-test.run",
                "^TestS07SignedEvidenceFixture$",
                "-test.v=true",
                "-test.timeout=0",
            ])
            .env("CEC_S07_SIGNED_ROOT", native)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log("driver-resume-stderr"))
            .spawn()
            .unwrap();
        let stdout = log("driver-resume-stdout");
        let mut driver = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            root: duties,
            stdout,
            sequence: 4,
        };
        let manifest: Value =
            serde_json::from_slice(&fs::read(root().join("local-authorization.json")).unwrap())
                .unwrap();
        let pin: Value =
            serde_json::from_slice(&fs::read(native.join("independent-pin-3.json")).unwrap())
                .unwrap();
        let response=driver.call(json!({"op":"resume_w16_w20_s03_h3","purpose":"same-approved-original-run12","genesis_sha256":manifest["engine_genesis_sha256_hex"],"tip_block_hash_hex":pin["header_hash"],"initialization_request_sha256":hex::encode(sha(&root().join("initialization-request.json")))}));
        assert_eq!(response["height"], 3);
        (driver, response)
    }
    fn call(&mut self, request: Value) -> Value {
        put(
            &self.root.join(format!("{:03}-request.json", self.sequence)),
            &serde_json::to_vec(&request).unwrap(),
        );
        serde_json::to_writer(&mut self.input, &request).unwrap();
        self.input.write_all(b"\n").unwrap();
        self.input.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(
                self.output.read_line(&mut line).unwrap() > 0,
                "signed fixture stopped"
            );
            assert!(line.len() <= 131072);
            if let Some(raw) = line.strip_prefix("S07:") {
                let response: Value = serde_json::from_str(raw).unwrap();
                put(
                    &self
                        .root
                        .join(format!("{:03}-response.json", self.sequence)),
                    &serde_json::to_vec(&response).unwrap(),
                );
                self.sequence += 1;
                return response;
            }
            self.stdout.write_all(line.as_bytes()).unwrap();
            self.stdout.flush().unwrap();
        }
    }
    fn finish(&mut self) {
        assert_eq!(self.call(json!({"op":"finish"}))["op"], "finish");
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Chain {
    driver: Driver,
    genesis: Arc<ApplicationGenesis>,
    engine: PathBuf,
    blocks: PathBuf,
    height: u64,
    identities: Vec<cec_store::ProvisionedIdentity>,
    next_header_time: Option<(u64, u32)>,
    source_owners: [Id; 3],
}
fn genesis(owners: [Id; 3], helper: &Path, signed: &Path) -> Chain {
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let admission = SigningKey::from_bytes(&random()).verifying_key().to_bytes();
    let bootstrap = Bootstrap {
        network: random(),
        native_precision: 0,
        admission_key: admission,
    }
    .encode()
    .unwrap();
    let (tokens, allocations) = if !matches!(fixture(), Fixture::S03 | Fixture::W21ProtectionRepair) {
        batch_fixture::allocations(owners, admission)
    } else {
        let mut allocations = owners
            .iter()
            .enumerate()
            .map(|(index, owner)| Allocation {
                asset: NATIVE,
                ordinal: index as u32,
                amount: 1000,
                owner: FieldBytes::new(*owner).unwrap(),
            })
            .collect::<Vec<_>>();
        allocations.push(Allocation {
            asset: NATIVE,
            ordinal: 3,
            amount: u64::try_from(supply::GENESIS_CEC).unwrap() - 3000,
            owner: FieldBytes::new(cec_wallet::nam_owner_from_seed(&random()).unwrap()).unwrap(),
        });
        (Vec::new(), allocations)
    };
    let registry = supply::encode_registry(
        &NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        },
        &tokens,
    )
    .unwrap();
    let allocations = supply::encode_allocations(&allocations).unwrap();
    let bytes = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let gt = genesis::Trust {
        artifact: genesis::artifact_identity(&bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let identities = api::provision(&root().join("api"));
    let native: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let roster = native.iter().zip(&identities).map(|(key, identity)| json!({"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":hex::encode(key.verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes(random()).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let descriptor=cec_core::cj::encode(&json!({"schema_version":"cec-network-nam-v1","genesis_artifact":hex::encode(gt.artifact),"profile_id":hex::encode(artifacts.identity()),"roster":roster,"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}})).unwrap();
    let trust = InitializationTrust {
        genesis: gt,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let profile = root().join("profile");
    mkdir(&profile);
    put(&profile.join("initialization-trust.json"),&serde_json::to_vec(&json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(trust.genesis.artifact),"proof":hex::encode(trust.genesis.proof),"policy":hex::encode(trust.genesis.policy),"descriptor":hex::encode(trust.descriptor)})).unwrap());
    put(
        &profile.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        &profile.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        &profile.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        &bytes,
        &trust,
    )
    .unwrap();
    let state = EngineAppState {
        network_descriptor: descriptor,
        nam_genesis: bytes,
        config_hash: ledger.context().config,
    };
    // Select the real fixture clock once, before genesis is produced. H1 must
    // equal that immutable genesis time; never retrofit a later timestamp.
    let initial_time = now() - 12;
    let init = json!({"op":"init","initial_seconds":initial_time,"initial_nanos":123,"chain_id":state.chain_id(),"app_state_hex":hex::encode(state.encode().unwrap()),"app_hash_hex":hex::encode(ledger.state_hash()),"validators":native.iter().map(|k|json!({"seed_hex":hex::encode(k.to_bytes()),"power":10})).collect::<Vec<_>>()});
    // Exact private signing duty is retained before invoking the actual signer.
    put(
        &root().join("initialization-request.json"),
        &serde_json::to_vec(&init).unwrap(),
    );
    let native_root = root().join("native");
    mkdir(&native_root);
    let mut driver = Driver::new(signed, &native_root, &root().join("signing-duties"));
    let initialized = driver.call(init);
    let engine = native_root.join("engine-genesis.json");
    let blocks = native_root.join("blocks");
    assert!(
        Command::new(signed)
            .args([
                "-test.run",
                "^TestW16W20S03NativeConfigs$",
                "-test.v=true",
                "-test.timeout=60s"
            ])
            .env("CEC_W16_W20_S03_CONFIG_ROOT", root())
            .status()
            .unwrap()
            .success()
    );
    let configurations: Vec<Value> =
        serde_json::from_slice(&fs::read(root().join("native-configs.json")).unwrap()).unwrap();
    assert_eq!(configurations.len(), 4);
    let nodes=roster.iter().zip(configurations).enumerate().map(|(index,(member,configuration))|{
        let base=39400+index*5;
        let config=PathBuf::from(configuration["config_path"].as_str().unwrap());
        assert_eq!(hex::encode(sha(&config)),configuration["config_sha256"]);
        json!({"cec_public_key_hex":member["cec_public_key_hex"],"comet_public_key_hex":member["comet_public_key_hex"],"transport_peer_id":member["transport_peer_id"],"engine_node_id":configuration["node_id"],"api_address":format!("127.0.0.1:{}",if index==0{29402}else{base}),"abci_address":format!("127.0.0.1:{}",base+1),"engine_rpc":format!("127.0.0.1:{}",base+2),"engine_p2p_address":format!("127.0.0.1:{}",base+3),"transport_address":format!("/ip4/127.0.0.1/tcp/{}",base+4),"engine_config_path":config,"engine_config_sha256_hex":configuration["config_sha256"]})
    }).collect::<Vec<_>>();
    let engine_sha: Id = hex::decode(initialized["genesis_sha256"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let manifest=cec_core::cj::encode(&json!({"schema_version":"cec-nam-local-network-authorization-v1","run_id":hex::encode(&random()[..16]),"network_id_hex":hex::encode(ledger.context().network),"config_hash_hex":hex::encode(ledger.context().config),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),"engine_genesis_sha256_hex":hex::encode(engine_sha),"proof_profile_id_hex":hex::encode(artifacts.identity()),"genesis_artifact_hex":hex::encode(trust.genesis.artifact),"resource_policy_id_hex":hex::encode(policy.id().unwrap()),"descriptor_id_hex":hex::encode(trust.descriptor),"nodes":nodes})).unwrap();
    put(&root().join("local-authorization.json"), &manifest);
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            engine_sha,
            ledger.context().config,
            artifacts,
            &trust,
            &manifest,
        )
        .unwrap(),
    );
    assert!(genesis.ledger().descriptor().network_admission_allowed());
    let time = initial_time + 12;
    driver.call(json!({"op":"block","height":1,"header_app_hash_hex":hex::encode(ledger.state_hash()),"entries_hex":[],"evidence_case":"none","time_seconds":time-12,"time_nanos":123}));
    let replay = VerifiedReplay::replay(&genesis, helper, &engine, &blocks, 1).unwrap();
    assert_eq!(replay.ledger().height(), 1);
    if fixture() != Fixture::S03 {
        eprintln!("S05_SIGNED_FIXED_NAM_READY height=1");
    }
    let second=driver.call(json!({"op":"block","height":2,"header_app_hash_hex":hex::encode(replay.ledger().state_hash()),"entries_hex":[],"evidence_case":"none","time_seconds":time,"time_nanos":123}));
    let replay = VerifiedReplay::replay(&genesis, helper, &engine, &blocks, 2).unwrap();
    assert_eq!(replay.ledger().height(), 2);
    if fixture() != Fixture::S03 {
        eprintln!("S05_SIGNED_FIXED_NAM_READY height=2");
    }
    put(&root().join("initial-checkpoints.json"),&serde_json::to_vec(&json!({"height":2,"native_tip":hex::encode(replay.native_tip()),"state":hex::encode(replay.ledger().state_hash()),"signed_response":second,"exception":"specialized genuine signed NAM checkpoint fixture has no staking epochs; no epoch claim"})).unwrap());
    Chain {
        driver,
        genesis,
        engine,
        blocks,
        height: 2,
        identities,
        next_header_time: Some((
            second["next_header_time_seconds"].as_u64().unwrap(),
            second["next_header_time_nanos"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
        )),
        source_owners: owners,
    }
}
struct Owner {
    setup: NativeSetup,
    wallet: NativeWallet,
    session: Session,
    account: AccountRoute,
    request: CreateWallet,
    network: NativeNetwork,
    vault: Id,
    binding: AccountBinding,
}
fn configuration(context: AccountContext) -> NetworkConfiguration {
    let mut installed = vec![InstalledNetwork {
        id: [0x33; 32],
        label: match fixture() {
            Fixture::W21ProtectionRepair => "Disposable S04 signed NAM fixture",
            Fixture::W21ManagedBalance | Fixture::W21ManagedBalanceR2 => {
                "Disposable S16 signed managed balance fixture"
            }
            Fixture::GuiS02 | Fixture::GuiS02R2 | Fixture::GuiS02R3 => {
                "Disposable S02 payment network"
            }
            Fixture::GuiS03R1 => "Disposable S03 incoming payment network",
            Fixture::GuiS04R1 => "Disposable S04 signed request network",
            Fixture::GuiS05R1 => "Disposable S05 batch payment network",
            Fixture::GuiS05R2 => "Disposable S05 R2 batch payment network",
            Fixture::GuiS05R3 => "Disposable S05 R3 guided split network",
            Fixture::GuiS07R1 => "Disposable S07 repeat and composition network",
            Fixture::GuiS07R2 => "Disposable S07 R2 repeat and composition network",
            Fixture::GuiS07R3 => "Disposable S07 R3 composition network",
            _ => "S03 isolated signed monetary fixture",
        }
        .into(),
        context,
        kind: NetworkKind::Testnet,
        enabled: true,
        release_qualified: true,
    }];
    if fixture().is_repeat_fixture() {
        let mut alternate = context;
        alternate.configuration[0] ^= 0x80;
        installed.push(InstalledNetwork {
            id: [0x37; 32],
            label: "S13 other disposable network selection".into(),
            context: alternate,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        });
    } else if fixture() == Fixture::W21ProtectionRepair {
        let mut alternate = context;
        alternate.network[0] ^= 0x80;
        installed.push(InstalledNetwork {
            id: protection_repair_fixture::ALTERNATE_VIEW,
            label: "Other disposable account context".into(),
            context: alternate,
            kind: NetworkKind::Testnet,
            enabled: true,
            release_qualified: true,
        });
    }
    NetworkConfiguration::new(
        installed,
        ReleaseDefault::PublicTestnet {
            testnet: [0x33; 32],
        },
    )
    .unwrap()
}
fn installed_provider_horizon(root: &Path) {
    use cec_core::{
        pndr_publication::Capacity,
        pndr_s28_grant::verify_local_endpoint_files,
    };

    // Authenticate retained funding without opening live services.
    let capacity = Capacity::DposI5LocalV1.identity();
    let p = verify_local_endpoint_files(&root.join("p/c.sock"), capacity)
        .expect("authenticate p provider funding");
    let q = verify_local_endpoint_files(&root.join("q/c.sock"), capacity)
        .expect("authenticate q provider funding");
    assert_eq!(
        p.origin, q.origin,
        "p and q provider funding origins differ"
    );
    println!(
        "{}",
        json!({
            "schema": "cec-wallet-gui-s20-provider-horizon-v1",
            "capacity_id_hex": hex::encode(capacity),
            "origin": p.origin,
            "min_max_funded_until": p.max_funded_until.min(q.max_funded_until),
            "p": {"max_funded_until": p.max_funded_until, "prepaid": p.prepaid},
            "q": {"max_funded_until": q.max_funded_until, "prepaid": q.prepaid},
        })
    );
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let first = args.next().expect("private selected worker JSON");
    if first == "--gui-s20-provider-horizon" {
        assert!(args.next().is_none(), "unexpected provider horizon argument");
        return installed_provider_horizon(Fixture::GuiS18.root());
    }
    let config = PathBuf::from(first);
    let selected_bytes = fs::read(&config).unwrap();
    let selected: Value = serde_json::from_slice(&selected_bytes).unwrap();
    let kind = [
        Fixture::S05Atomic,
        Fixture::S05Split,
        Fixture::S05AtomicRepair,
        Fixture::S05SplitRepair,
        Fixture::S06FeesR1,
        Fixture::S06FeesR2,
        Fixture::S06FeesR3,
        Fixture::S06FeesR4,
        Fixture::S06FeesR5,
        Fixture::S07LifecycleR1,
        Fixture::S07LifecycleR2,
        Fixture::S07LifecycleR3,
        Fixture::S08DirectR1,
        Fixture::S08DirectR2,
        Fixture::W21Repeat,
        Fixture::W21RepeatR2,
        Fixture::W21RepeatR3,
        Fixture::W21ManagedBalance,
        Fixture::W21ManagedBalanceR2,
        Fixture::GuiS02,
        Fixture::GuiS02R2,
        Fixture::GuiS02R3,
        Fixture::GuiS03R1,
        Fixture::GuiS04R1,
        Fixture::GuiS05R1,
        Fixture::GuiS05R2,
        Fixture::GuiS05R3,
        Fixture::GuiS07R1,
        Fixture::GuiS07R2,
        Fixture::GuiS07R3,
        Fixture::GuiS18,
        Fixture::GuiS25,
        Fixture::InstalledWallet,
        Fixture::W21ProtectionRepair,
    ]
    .into_iter()
    .find(|kind| selected["fixture"].as_str() == kind.root().to_str())
    .unwrap_or(Fixture::S03);
    assert_eq!(
        selected["qualification"]["schema"] == S25_SELECTION,
        kind == Fixture::GuiS25,
        "S25 requires its exact fixture root and purpose"
    );
    assert_eq!(
        selected["schema"].as_str() == Fixture::InstalledWallet.gui_payment_selection_schema(),
        kind == Fixture::InstalledWallet,
        "installed wallet requires its exact logical root and selection schema"
    );
    FIXTURE.set(kind).unwrap();
    let workers: Workers = serde_json::from_value(selected["workers"].clone()).unwrap();
    let phase = std::env::args().skip(2).collect::<Vec<_>>();
    if let Some(schema) = kind.gui_payment_selection_schema() {
        assert_eq!(config, root().join("selection.json"));
        assert_eq!(selected["schema"], schema);
        let funded_seconds = selected.get("funded_seconds").map_or(1_800, |value| {
            value.as_u64().expect("invalid GUI fixture funded term")
        });
        assert_eq!(funded_seconds, kind.gui_payment_funded_seconds().unwrap());
        let qualification = &selected["qualification"];
        let short_action = qualification.get("initial_action_seconds");
        if kind == Fixture::InstalledWallet {
            let initial_seconds = selected["initial_action_seconds"].as_u64().unwrap();
            let successor_seconds = selected["successor_seconds"].as_u64().unwrap();
            assert!(initial_seconds > 0 && successor_seconds > 0);
            assert_eq!(selected["amounts"], json!({
                "funding_atoms": 50,
                "funding_fee_atoms": 1,
                "onward_atoms": 10,
                "onward_fee_atoms": 1,
                "onward_change_atoms": 39,
            }));
            GUI_S18_INITIAL_ACTION_SECONDS.set(initial_seconds).unwrap();
            INSTALLED_PAYER_ACTION_SECONDS.set(funded_seconds).unwrap();
            INSTALLED_PEER_SELECTION.set(Sha256::digest(&selected_bytes).into()).unwrap();
        } else if kind == Fixture::GuiS25 {
            let profile = validate_s25_selection_qualification(qualification)
                .expect("sealed S25 action profile");
            assert!(GUI_S25_INITIAL_ACTION_PROFILE.set(profile).is_ok());
        } else if let Some(seconds) = short_action {
            assert_eq!(kind, Fixture::GuiS18);
            assert_eq!(seconds.as_u64(), Some(S20_SHORT_INITIAL_ACTION_SECONDS));
            let (backing_prefix, first_run) = match qualification["schema"].as_str() {
                Some("cec-wallet-gui-s20-renewal-selection-v1") => ("gui-s20-r1-", 3),
                Some(S21_SELECTION) => ("gui-s21-r1-", 1),
                Some(S22_SELECTION) => {
                    assert_eq!(qualification["payer_action_seconds"], 3600);
                    ("gui-s22-r1-", 1)
                }
                Some(S23_SELECTION) => {
                    assert_eq!(qualification["payer_action_seconds"], 3600);
                    ("gui-s23-r1-", 1)
                }
                _ => panic!("expected a purpose-bound short installation term"),
            };
            assert_eq!(
                qualification["archive_verifier"]["schema"],
                "cec-wallet-gui-s20-fresh-archive-verifier-selection-v1"
            );
            assert_eq!(
                selected["installation_schema"],
                "cec-isolated-linux-managed-installation-v2"
            );
            let backing = Path::new(qualification["backing"].as_str().unwrap());
            assert!(
                backing.is_absolute()
                    && backing
                        .parent()
                        .and_then(Path::file_name)
                        .is_some_and(|name| name == ".local")
            );
            let suffix = backing
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .strip_prefix(backing_prefix)
                .unwrap();
            assert!(
                suffix.len() == 2
                    && suffix.bytes().all(|byte| byte.is_ascii_digit())
                    && suffix.parse::<u8>().unwrap() >= first_run
            );
        }
        if kind == Fixture::GuiS18 {
            // The top-level value selects the historical helper grammar.
            // Only the purpose-bound fresh selection can shorten the action term.
            GUI_S18_INITIAL_ACTION_SECONDS
                .set(short_action.map_or(funded_seconds, |_| S20_SHORT_INITIAL_ACTION_SECONDS))
                .unwrap();
        }
        let installation_read_only = kind == Fixture::InstalledWallet && matches!(
            phase.get(1).map(String::as_str),
            Some("installed-reproject-owner" | "installed-accounting" | "gui-s18-audit"
                | "installed-audit-empty" | "installed-audit-empty-owner" | "installed-provider-horizon")
        );
        let uses_peer_password = !installation_read_only && !(kind == Fixture::GuiS18
            && matches!(
                phase.get(1).map(String::as_str),
                Some("gui-s18-audit" | "gui-s18-installed-audit"
                    | "gui-s18-installed-predispatch-audit" | "gui-s18-installed-outbox-audit"
                    | "gui-s20-installed-retained-attempt" | "gui-s21-installed-expiry-audit"
                    | "gui-s22-installed-receipt-audit" | "gui-s23-installed-receipt-audit")
            )) && !(kind == Fixture::GuiS25
            && matches!(
                phase.get(1).map(String::as_str),
                Some(
                    "gui-s25-audit" | "gui-s25-source-audit" | "gui-s25-source-catalog"
                        | "gui-s25-create-recovered-trust" | "gui-s25-recovered-audit" | "gui-s25-preflight-recovery"
                )
            ));
        if uses_peer_password && kind == Fixture::InstalledWallet {
            assert!(INSTALLED_PEER_PASSWORD.set(installed_password_from_stdin()).is_ok());
        } else if uses_peer_password {
            let path = root().join("password");
            if phase == ["--phase", "identity"] {
                put(&path, hex::encode(random()).as_bytes());
            }
            let password = fs::read(path).unwrap();
            assert_eq!(password.len(), 64);
            assert!(password.iter().all(u8::is_ascii_hexdigit));
            GUI_PAYMENT_PASSWORD.set(password).unwrap();
        }
    }
    let protection_repair = kind == Fixture::W21ProtectionRepair;
    let resume_protection = phase == ["--phase", "w21-protection-resume-v6"];
    let integrated_protection = phase == ["--phase", "w21-integrated-protection"];
    let stage_protection = phase == ["--phase", "w21-stage-protection-observation"];
    let audit_protection = matches!(
        phase.as_slice(),
        [flag, action] if flag == "--phase" && matches!(
            action.as_str(), "w21-protection-audit-before" | "w21-protection-audit-after"
        )
    );
    let protection_services = phase == ["--phase", "w21-protection-services"];
    if stage_protection || audit_protection || protection_services {
        assert!(protection_repair);
        assert_eq!(selected["schema"], "cec-wallet-gui-s17-protection-setup-v1");
        if !protection_services {
            GUI_PAYMENT_PASSWORD
                .set(protection_repair_fixture::s17_password(&config))
                .unwrap();
        }
    }
    assert_eq!(
        protection_repair,
        integrated_protection
            || resume_protection
            || stage_protection
            || audit_protection
            || protection_services
            || phase == ["--phase", "w21-protection-repair"]
    );
    if matches!(
        phase.as_slice(),
        [flag, name] if flag == "--phase" && home_assets_fixture::accepts_phase(name)
    ) {
        assert_eq!(kind, Fixture::W21RepeatR3);
        home_assets_fixture::check_disposable_root();
        return fee_fixture::run(&workers);
    }
    if phase == ["--phase", "w21-service-routing"] {
        return service_routing_fixture::run(&selected, &workers);
    }
    if phase.len() == 2
        && phase[0] == "--phase"
        && matches!(
            phase[1].as_str(),
            "w21-activity"
                | "w21-activity-cold"
                | "w21-activity-head-refusal"
                | "w21-history-export"
        )
    {
        return logical_activity_fixture::run(&config, &selected, &workers, &phase[1]);
    }
    for pin in [
        &workers.archive,
        &workers.verifier,
        &workers.envelope,
        &workers.provider,
        &workers.coordinator,
        &workers.contact,
        &workers.seal,
    ] {
        checked_pin(pin)
    }
    if kind.is_dpos_financial_fixture() {
        fee_fixture::run(&workers);
        return;
    }
    let helper = PathBuf::from(selected["history_helper"]["path"].as_str().unwrap());
    let signed = PathBuf::from(selected["signed_fixture"]["path"].as_str().unwrap());
    assert_eq!(
        hex::encode(sha(&helper)),
        selected["history_helper"]["sha256_hex"]
    );
    assert_eq!(
        hex::encode(sha(&signed)),
        selected["signed_fixture"]["sha256_hex"]
    );
    if integrated_protection {
        return integrated_protection::run(&config, &selected, &workers, &helper);
    }
    if resume_protection {
        return protection_repair_fixture::resume_v6(&config, &selected, &workers, &helper);
    }
    if audit_protection {
        return protection_repair_fixture::audit_s17(
            &config,
            &selected,
            &workers,
            &helper,
            phase[1] == "w21-protection-audit-after",
        );
    }
    if protection_services {
        return protection_repair_fixture::serve_s17(&workers);
    }
    if kind == Fixture::S05AtomicRepair && phase == ["--phase", "reconcile"] {
        batch_fixture::reconcile(&config, &selected, &workers, &helper);
        return;
    }
    if kind != Fixture::S03 && phase == ["--phase", "cold"] {
        batch_fixture::cold(&selected, &workers, &helper);
        return;
    }
    if phase == ["--phase", "inspect-original"] {
        inspect_original(&selected, &workers, &helper);
        return;
    }
    assert!(
        kind == Fixture::S03 || protection_repair || phase.is_empty() || phase == ["--phase", "full"],
        "S05 uses one fresh journey and independent same-custody observation"
    );
    if phase == ["--phase", "readback"] {
        readback(&selected, &workers, &helper);
        return;
    }
    if phase == ["--phase", "resume"] {
        resume(&config, &selected, &workers, &helper, &signed);
        return;
    }
    if phase == ["--phase", "cold"] {
        cold(&config, &selected, &workers, &helper);
        return;
    }
    assert!(
        protection_repair || phase.is_empty() || phase == ["--phase", "full"],
        "only selected full or same-original cold phase"
    );
    let public_engine_genesis = if protection_repair {
        let path = protection_repair_fixture::public_engine_genesis_path(&config, &selected);
        protection_repair_fixture::validate_root();
        Some(path)
    } else {
        None
    };
    assert!(
        !root().join("initialization-request.json").exists(),
        "fresh explicit selection only; never reset original"
    );
    for name in ["p", "q", "r"] {
        mkdir(&root().join("w").join(name));
    }
    mkdir(&root().join("custody"));
    let mut setups = Vec::new();
    let mut custodies = Vec::new();
    let mut owners_public = Vec::new();
    let mut vaults = Vec::new();
    for index in 0..3 {
        let directory = root().join("custody").join(role(index).name());
        let vault = random();
        let intent = SetupIntent::create(
            random(),
            vault,
            random(),
            random(),
            &directory,
            "S03 owned isolated monetary fixture",
            ProtectionChoice::Password { slot: SLOT },
        )
        .unwrap();
        let mut setup = NativeSetup::begin(
            &root().join(format!("setup-{}", role(index).name())),
            intent,
        )
        .unwrap();
        let custody = setup
            .create_root(
                Protection::Password {
                    slot: SLOT,
                    password: fixture_password(),
                },
                credential(),
            )
            .unwrap();
        owners_public.push(setup.public_owner(&custody).unwrap());
        vaults.push(vault);
        setups.push(setup);
        custodies.push(custody);
    }
    let mut chain = genesis(owners_public.try_into().unwrap(), &helper, &signed);
    if let Some(path) = public_engine_genesis {
        protection_repair_fixture::retain_public_engine_genesis(&mut chain, path);
    }
    let engine = chain.engine.clone();
    let blocks = chain.blocks.clone();
    let env = SetupEnvironment {
        genesis: chain.genesis.clone(),
        history_helper: &helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let context = AccountContext::from_setup(&env);
    let mut owners = Vec::new();
    let mut handles = Vec::new();
    for (index, (mut setup, mut custody)) in setups.into_iter().zip(custodies).enumerate() {
        let binding = AccountBinding {
            backend: BackendReference {
                opaque_id: random(),
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        };
        let directory = root().join("custody").join(role(index).name());
        let request = CreateWallet {
            command_id: random()[..16].try_into().unwrap(),
            directory: directory.join("account"),
            transport: TransportMode::Off,
        };
        put(&root().join(format!("owner-{}.json",role(index).name())),&serde_json::to_vec(&json!({"vault":vaults[index],"command_id":request.command_id,"backend":binding.backend,"source_owners":chain.source_owners})).unwrap());
        let _status = setup
            .initialize(&mut custody, credential(), &binding, &request, &env)
            .unwrap();
        setup
            .enroll(&mut custody, credential(), &binding, &request, &env)
            .unwrap();
        let mut network =
            NativeNetwork::open(&mut custody, credential(), configuration(context)).unwrap();
        // Initial network-view persistence advances custody. Authenticate the
        // account only after that save so its CURRENT guard is fresh.
        let account = AccountRoute::authenticate(&custody, &binding).unwrap();
        drop(custody);
        let (wallet, session) = NativeWallet::begin_open(&directory, vaults[index])
            .unwrap()
            .open(credential(), &binding, &request, &env)
            .unwrap();
        network.attach_native(&wallet, &session).unwrap();
        handles.push(
            wallet
                .fixture_prepare_services(&session, fixture(), role(index), &env)
                .unwrap(),
        );
        owners.push(Owner {
            setup,
            wallet,
            session,
            account,
            request,
            network,
            vault: vaults[index],
            binding,
        });
    }
    // No provider is opened until every original has actual independent custody.
    let origin = now();
    put(&root().join("clock"), &origin.to_be_bytes());
    put(&root().join("funding-origin"), &origin.to_be_bytes());
    let services = Services::start(
        handles.try_into().ok().unwrap(),
        &workers,
        Instant::now() + Duration::from_secs(300),
    )
    .unwrap();
    let clock = WallClock::start();
    let required_until = origin + 1800;
    let protection_order = if matches!(kind, Fixture::S03 | Fixture::W21ProtectionRepair) {
        [0, 1, 2]
    } else {
        [1, 2, 0]
    };
    for index in protection_order {
        let owner = &mut owners[index];
        if index == 0 && !matches!(kind, Fixture::S03 | Fixture::W21ProtectionRepair) {
            batch_fixture::save_draft(owner, &env, &workers);
        }
        let settings = owner
            .wallet
            .fixture_service_settings(
                &owner.session,
                fixture(),
                role(index),
                &workers,
                required_until,
            )
            .unwrap();
        let history = owner
            .wallet
            .fixture_retain_history(
                &owner.session,
                fixture(),
                role(index),
                &env,
                &workers,
                chain.source_owners,
            )
            .unwrap();
        let enrollment = owner
            .setup
            .protect(
                &owner.wallet,
                &owner.session,
                &owner.request,
                &env,
                settings,
                history,
            )
            .unwrap();
        let saved = owner.request.directory.join("saved");
        mkdir(&saved);
        owner
            .setup
            .save_recovery(
                &owner.wallet,
                &owner.session,
                &enrollment,
                &saved.join("original-kit.cec"),
                &saved.join("original-card.cec"),
            )
            .unwrap();
        let status = owner
            .wallet
            .fixture_protection_status(&owner.session, fixture(), role(index), &enrollment)
            .unwrap();
        assert!(status.service_protection_verified);
        assert!(matches!(
            status.state,
            cec_wallet::pndr_owner_setup::SetupState::ReadyToReceive
        ));
        let policies = owner
            .wallet
            .fixture_signed_policies(&owner.session, fixture(), role(index))
            .unwrap();
        put(
            &root().join(format!("{}-receive.public", role(index).name())),
            &policies[0],
        );
        put(
            &root().join(format!("{}-change.public", role(index).name())),
            &policies[1],
        );
        owner
            .wallet
            .fixture_retain_runtime_writer(&owner.session, fixture(), role(index))
            .unwrap();
        put(&root().join(format!("{}-protected.json",role(index).name())),&serde_json::to_vec(&json!({"role":role(index).name(),"genuine_protected_enrollment":true,"saved_original_kit_checked":true,"receive_policy_sha256":hex::encode(Sha256::digest(&policies[0])),"change_policy_sha256":hex::encode(Sha256::digest(&policies[1]))})).unwrap());
        eprintln!("S03_REAL_PROTECTION_COMPLETE role={}", role(index).name());
    }
    let payer = &mut owners[0];
    if protection_repair {
        protection_repair_fixture::run(
            &mut chain,
            payer,
            &env,
            &workers,
            required_until,
            stage_protection.then_some(&config),
        );
    } else if kind != Fixture::S03 {
        batch_fixture::run(&mut chain, payer, &env, &workers, &config, required_until);
    } else {
        native_financial(&mut chain, payer, &env, &workers, &config, required_until);
    }
    for owner in owners {
        owner.wallet.close().unwrap();
    }
    services.stop().unwrap();
    drop(clock);
    if !protection_repair {
        chain.driver.finish();
    }
}
fn pin(path: &Path) -> cec_wallet::pndr_owner_runtime::PinnedFile {
    cec_wallet::pndr_owner_runtime::PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(sha(path)),
    }
}
fn settings_value(s: &cec_wallet::pndr_owner_runtime::ServiceSettings) -> Value {
    let recipients = s
        .recipients
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                json!({"enrollment":v.enrollment,"key_cipher":v.key_cipher}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    json!({"archive_codec":s.archive_codec,"current_local_plan":s.current_local_plan,"endpoint_root":s.endpoint_root,"enrollment":s.enrollment,"receive_enrollment":s.receive_enrollment,"writer_context":s.writer_context,"original":s.original,"recovery_backend":s.recovery_backend,"replacement_bootstrap":s.replacement_bootstrap,"clock":s.clock,"recipients":recipients,"sender_key_cipher":s.sender_key_cipher,"discovery_original":s.discovery_original,"discovery_key_cipher":s.discovery_key_cipher,"archive_worker":s.archive_worker,"archive_verifier":s.archive_verifier,"envelope_worker":s.envelope_worker,"provider_worker":s.provider_worker,"current_discovery_worker":s.current_discovery_worker,"required_until":s.required_until})
}
fn runtime_config(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    required_until: u64,
    target: impl Into<Option<u64>>,
) -> cec_wallet::pndr_owner_runtime::OwnerRuntimeConfig {
    runtime_config_for_role(
        owner,
        env,
        workers,
        required_until,
        target.into(),
        Role::Payer,
    )
}

fn runtime_config_for_role(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    required_until: u64,
    target: Option<u64>,
    role: Role,
) -> cec_wallet::pndr_owner_runtime::OwnerRuntimeConfig {
    let mut settings = owner
        .wallet
        .fixture_service_settings(&owner.session, fixture(), role, workers, required_until)
        .unwrap();
    if fixture() != Fixture::InstalledWallet {
        settings.writer_context = owner
            .wallet
            .fixture_retain_runtime_writer(&owner.session, fixture(), role)
            .unwrap();
    }
    runtime_config_with_settings(owner, env, workers, target, role, &settings)
}

fn runtime_config_with_settings(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    target: Option<u64>,
    role: Role,
    settings: &cec_wallet::pndr_owner_runtime::ServiceSettings,
) -> cec_wallet::pndr_owner_runtime::OwnerRuntimeConfig {
    let context = owner.binding.context;
    let policies = owner
        .wallet
        .fixture_signed_policies(&owner.session, fixture(), role)
        .unwrap();
    let receive_only = if fixture().is_gui_s05() || fixture().is_gui_s07()
        || matches!(
            fixture(),
            Fixture::GuiS03R1 | Fixture::GuiS04R1 | Fixture::GuiS18 | Fixture::GuiS25
                | Fixture::InstalledWallet
        )
    {
        let permit = env
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .unwrap();
        let binding = &permit.manifest()["pndr_binding"];
        assert_eq!(
            cec_core::pndr_dpos_s06_binding::gui_runtime_role_root(&binding["schema_version"]),
            Some(fixture().root()),
        );
        match binding["runtime_roles"][role.name()].as_str() {
            Some("ordinary") => false,
            Some("receive_only") => true,
            _ => panic!("missing admitted desktop runtime role"),
        }
    } else {
        false
    };
    let own_root = hex::encode(&policies[0][11..43]);
    let change_root = hex::encode(&policies[1][11..43]);
    let (profile, authorization, api_address) = if fixture().is_dpos_financial_fixture() {
        let permit = env
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .unwrap();
        (
            root().join("native/profile"),
            root().join("native/pndr-local-authorization.json"),
            permit.manifest()["nodes"][0]["api_address"]
                .as_str()
                .unwrap(),
        )
    } else {
        (
            root().join("profile"),
            root().join("local-authorization.json"),
            "127.0.0.1:29402",
        )
    };
    serde_json::from_value(json!({"schema":cec_wallet::pndr_owner_runtime::SCHEMA,"owner_root":owner.request.directory,"wallet_directory":owner.request.directory.join("wallet"),"restored_indexed_directory":null,"keyring_directory":owner.request.directory.join("keyring"),"socket":owner.request.directory.join("actor.sock"),"open_mode":"published","receive_only":receive_only,"expected":{"network_hex":hex::encode(context.network),"config_hex":hex::encode(context.configuration),"profile_hex":hex::encode(context.profile),"genesis_hex":hex::encode(context.genesis)},"own_contact_root_hex":own_root,"own_change_root_hex":change_root,"engine_genesis":pin(env.engine_genesis),"profile_directory":profile,"history_helper":pin(env.history_helper),"history_blocks":env.history_blocks,"public_pages":owner.request.directory.join("public-pages"),"contact_history_worker":workers.contact,"seal_worker":workers.seal,"escrow_worker":null,"services":settings_value(settings),"release":{"mode":"local","authorization":pin(&authorization),"api_address":api_address,"maximum_response_bytes":1048576,"timeout_ms":30000},"requests":null,"startup_timeout_seconds":300,"proof_timeout_seconds":1800,"seal_timeout_ms":120000,"history_target":target})).unwrap()
}
fn trust(
    owner: &Owner,
    env: &SetupEnvironment<'_>,
    height: u64,
    mode: cec_abci::client_trust::GuardMode,
) {
    use cec_wallet::native_session::NativeTrustInput;
    let path = root().join(format!("native/independent-pin-{height}.json"));
    let input = NativeTrustInput::new(
        sha(&path),
        "S03 independently held original signer response and matching pinned native genesis".into(),
        path,
        env.history_helper.into(),
        env.engine_genesis.into(),
        env.history_blocks.into(),
        owner.request.directory.join("native-chain-guard"),
        mode,
    )
    .unwrap();
    owner
        .wallet
        .provision_chain_trust(
            &owner.session,
            env.genesis.clone(),
            &input,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
}
fn save_pin(chain: &Chain, height: u64, response: &Value) {
    let ledger = chain.genesis.ledger();
    put(&root().join(format!("native/independent-pin-{height}.json")),&serde_json::to_vec(&json!({"schema":"cec-s07-independent-header-pin-v1","chain_id":ledger.chain_id(),"engine_genesis_sha256":hex::encode(chain.genesis.engine_sha256()),"cec_genesis_hash":hex::encode(ledger.genesis_hash()),"descriptor":hex::encode(chain.genesis.initialization_trust().descriptor),"config_hash":hex::encode(ledger.context().config),"local_profile":hex::encode(ledger.context().profile),"header_height":height,"header_hash":response["block_hash_hex"]})).unwrap());
}
fn signed_checkpoint(
    chain: &Chain,
    helper: &Path,
    replay: VerifiedReplay,
) -> api::SignedCheckpoint {
    let height = replay.ledger().height();
    api::SignedCheckpoint::verify(
        &chain.genesis,
        replay,
        helper,
        &chain.engine,
        &chain.blocks,
        fs::read(chain.blocks.join(format!("block-{height}.json"))).unwrap(),
        fs::read(chain.blocks.join(format!("commit-{height}.json"))).unwrap(),
    )
}
fn sign_block(chain: &mut Chain, application: Id, entries: &[Vec<u8>]) -> Value {
    let height = chain.height + 1;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let (seconds, nanos) = chain
        .next_header_time
        .unwrap_or((timestamp.as_secs(), timestamp.subsec_nanos()));
    let response=chain.driver.call(json!({"op":"block","height":height,"header_app_hash_hex":hex::encode(application),"entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),"evidence_case":"none","time_seconds":seconds,"time_nanos":nanos}));
    if chain.next_header_time.is_some() {
        chain.next_header_time = Some((
            response["next_header_time_seconds"].as_u64().unwrap(),
            response["next_header_time_nanos"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
        ));
    }
    assert_eq!(response["height"], height);
    chain.height = height;
    response
}
fn import_policy(
    owner: &Owner,
    client: &cec_wallet::runtime_client::RuntimeClient,
    policy: &[u8],
    label: &str,
) {
    use cec_wallet::{
        pndr_api::{Command, Response},
        runtime_ipc::TypedRuntimeCommand,
    };
    let root_hex = hex::encode(&policy[11..43]);
    let history_b64 = vec![cec_api::encode(policy)];
    let preview = client
        .contact_payment(Command::PreviewContact {
            root_hex: root_hex.clone(),
            label: label.into(),
            history_b64: history_b64.clone(),
        })
        .unwrap();
    let Response::ContactPreview { review, .. } = preview else {
        panic!("actual owner did not return a contact review");
    };
    assert_eq!(review.root_hex, root_hex);
    let acceptance_id_hex = hex::encode(random());
    let retained = client
        .retain(TypedRuntimeCommand::ContactPayment {
            operation: Command::AcceptContact {
                acceptance_id_hex: acceptance_id_hex.clone(),
                review: review.clone(),
                label: label.into(),
                history_b64,
            },
        })
        .unwrap();
    let preview = owner
        .wallet
        .preview_command(&owner.session, retained.command())
        .unwrap();
    let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
    let response = client.deliver_once_authorized(&retained, &grant).unwrap();
    assert!(
        response.error_code.is_none(),
        "contact acceptance {}",
        serde_json::to_string(&(response.status, response.error_code)).unwrap()
    );
    assert!(matches!(
        response.status,
        cec_wallet::runtime_ipc::ResponseStatus::Observed
    ));
    assert!(
        matches!(response.contact_payment, Some(Response::ContactAccepted { acceptance_id_hex: accepted, review: actual }) if accepted == acceptance_id_hex && actual == review)
    );
}
fn initial_api(chain: &mut Chain, env: &SetupEnvironment<'_>) -> Arc<Mutex<api::FinancialApi>> {
    // Initialize the genuine durable writers at the same authenticated H2 cut.
    let mut api = api::FinancialApi::create(
        &root().join("api"),
        chain.genesis.clone(),
        std::mem::take(&mut chain.identities),
    );
    let replay1 = VerifiedReplay::replay(
        &chain.genesis,
        env.history_helper,
        &chain.engine,
        &chain.blocks,
        1,
    )
    .unwrap();
    api.commit_signed(&[], signed_checkpoint(chain, env.history_helper, replay1));
    let replay2 = VerifiedReplay::replay(
        &chain.genesis,
        env.history_helper,
        &chain.engine,
        &chain.blocks,
        2,
    )
    .unwrap();
    let third = sign_block(chain, replay2.ledger().state_hash(), &[]);
    save_pin(chain, 3, &third);
    put(&root().join("nam-trust-selection.json"),&serde_json::to_vec(&json!({"profile":root().join("profile"),"engine":chain.engine,"blocks":chain.blocks,"helper":env.history_helper,"authorization":root().join("local-authorization.json"),"pin":root().join("native/independent-pin-3.json")})).unwrap());
    api.commit_signed(&[], signed_checkpoint(chain, env.history_helper, replay2));
    assert_eq!(api.ledger().height(), 2);
    Arc::new(Mutex::new(api))
}
fn native_financial(
    chain: &mut Chain,
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    workers: &Workers,
    selection: &Path,
    required_until: u64,
) {
    use cec_wallet::{
        native_network::{DraftFields, DraftRow},
        native_network_input::SignedInput,
        native_send_planning::SendChoices,
        pndr_api::{FinancialState, PaymentLeg},
        runtime_client::RuntimeClient,
        send_plan_policy::{DeadlineChoice, FeeChoice},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    let api = initial_api(chain, env);
    let server = api::ApiServer::start("127.0.0.1:29402".parse().unwrap(), api.clone());
    let receiving = fs::read(root().join("q-receive.public")).unwrap();
    let sender = fs::read(root().join("p-change.public")).unwrap();
    let root_hex = hex::encode(&receiving[11..43]);
    let draft = random();
    let revision = random();
    owner
        .network
        .edit_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            draft,
            None,
            revision,
            DraftFields {
                rows: vec![DraftRow {
                    input: receiving.clone(),
                    payment: PaymentLeg {
                        root_hex: root_hex.clone(),
                        asset_hex: hex::encode(NATIVE),
                        amount: 17,
                    },
                }],
                memo: "S03 recipient-visible message".into(),
                private_note: "S03 installation-private note must never leave the draft".into(),
                request_id: None,
                fee: 1,
            },
        )
        .unwrap();
    assert!(
        owner
            .wallet
            .current_chain_observation(&owner.session)
            .is_err()
    );
    trust(owner, env, 3, cec_abci::client_trust::GuardMode::Create);
    let config = runtime_config(owner, env, workers, required_until, 4);
    owner
        .wallet
        .start(
            &owner.session,
            config,
            Instant::now() + Duration::from_secs(1800),
        )
        .unwrap();
    let state = owner.request.directory.join("runtime-client");
    mkdir(&state);
    let proxy = owner.request.directory.join("client.sock");
    let loss = reply_loss::ReplyLoss::start(
        &proxy,
        &owner.request.directory.join("actor.sock"),
        &root().join("lost-real-confirm-reply.json"),
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(&owner.session, &proxy, &state)
            .unwrap(),
    );
    // The published protected store is owned by the managed runtime. Exact
    // recipient acceptance must use that same current PNDR authority.
    import_policy(owner, &client, &sender, "S03 own enrolled change policy");
    import_policy(
        owner,
        &client,
        &receiving,
        "S03 independent protected recipient",
    );
    let before = client.ordinary_balances().unwrap();
    let before_asset = before
        .assets
        .iter()
        .find(|row| row.asset == NATIVE)
        .unwrap();
    assert_eq!(before_asset.ordinary_held.to_string(), "1000");
    let delivery = cec_crypto::pndr_nd1::Context::new(
        owner.binding.context.network,
        owner.binding.context.configuration,
        owner.binding.context.profile,
        owner.binding.context.genesis,
        cec_crypto::pndr_nd1::Purpose::Delivery,
        1,
        1,
    )
    .unwrap();
    let contact =
        cec_crypto::pndr_contacts::ContactPublicKey::parse(receiving[11..43].try_into().unwrap())
            .unwrap();
    let inputs = [SignedInput::Receiving {
        bytes: &receiving,
        intended_contact: contact,
        expected_delivery: &delivery,
    }];
    let choices = SendChoices {
        maximum: false,
        fee: FeeChoice::Custom { atoms: "1".into() },
        deadline: DeadlineChoice::NoExpiration,
    };
    let plan = owner
        .network
        .plan_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            draft,
            revision,
            &inputs,
            choices,
        )
        .unwrap();
    let mut review = owner
        .network
        .review_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            plan,
            &inputs,
        )
        .unwrap();
    // Genuine changed protected terms retire this displayed approval before
    // any durable original, reservation, proof or API submission exists.
    owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &mut review,
            &inputs,
            |view| {
                let text = view.render_text();
                assert!(!text.contains("installation-private note"));
                put(&root().join("refused-stale-review.txt"), text.as_bytes());
                put(
                    &root().join("refused-stale-review.json"),
                    &serde_json::to_vec(view).unwrap(),
                );
            },
        )
        .unwrap();
    let prior = owner
        .network
        .draft(&owner.network.token().unwrap(), &owner.account, draft)
        .unwrap();
    let mut changed = prior.fields.clone();
    changed.fee = 2;
    let changed_revision = random();
    owner
        .network
        .edit_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            draft,
            Some(revision),
            changed_revision,
            changed,
        )
        .unwrap();
    let refusal = owner
        .network
        .approve_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            review,
            &inputs,
        )
        .unwrap_err();
    assert!(!refusal.retention_may_have_completed && refusal.retained_original.is_none());
    assert_eq!(api.lock().unwrap().submit_requests, 0);
    put(&root().join("changed-terms-refusal.json"),&serde_json::to_vec(&json!({"status":"REFUSED_STALE_PROTECTED_DRAFT","retained_original":false,"financial_submissions":0,"original_id":refusal.original_id})).unwrap());
    let revision = random();
    owner
        .network
        .edit_draft(
            &owner.network.token().unwrap(),
            &owner.account,
            draft,
            Some(changed_revision),
            revision,
            prior.fields,
        )
        .unwrap();
    let plan = owner
        .network
        .plan_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            draft,
            revision,
            &inputs,
            SendChoices {
                maximum: false,
                fee: FeeChoice::Custom { atoms: "1".into() },
                deadline: DeadlineChoice::NoExpiration,
            },
        )
        .unwrap();
    let mut review = owner
        .network
        .review_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            plan,
            &inputs,
        )
        .unwrap();
    let original_id = review.original_id().to_owned();
    put(&root().join("selected-financial-original.json"),&serde_json::to_vec(&json!({"original_id":original_id,"draft":draft,"revision":revision,"api_height_before":2,"amount":"17","fee":"1","total_debit":"18"})).unwrap());
    owner
        .network
        .publish_send_review(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            &mut review,
            &inputs,
            |view| {
                let bytes = serde_json::to_vec(view).unwrap();
                assert!(!String::from_utf8_lossy(&bytes).contains("installation-private note"));
                let text = view.render_text();
                assert!(!text.contains("installation-private note"));
                put(&root().join("exact-native-review.txt"), text.as_bytes());
                println!("{text}");
                put(&root().join("exact-native-review.json"), &bytes)
            },
        )
        .unwrap();
    let approved = owner
        .network
        .approve_send(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            review,
            &inputs,
        )
        .unwrap();
    let request_sha = approved.original().request_sha256_hex().to_owned();
    put(
        &root().join("approved-original.json"),
        &serde_json::to_vec(&json!({"original_id":original_id,"request_sha256":request_sha}))
            .unwrap(),
    );
    let dispatch = approved.deliver_once(&client);
    let response = dispatch.result.unwrap();
    put(&root().join("original-uncertainty.json"), &serde_json::to_vec(&json!({"response":response,"proxy_accepted_reply_dropped":loss.dropped.load(Ordering::Acquire),"scope":"actual authorized same-original financial delivery; no absent socket"})).unwrap());
    assert!(matches!(
        response.status,
        cec_wallet::runtime_ipc::ResponseStatus::Unknown
    ));
    let original = dispatch.original;
    // A second explicit click on these retained bytes must not redeliver.
    let retained = original.load_original().unwrap();
    let duplicate_preview = owner
        .wallet
        .preview_command(&owner.session, retained.command())
        .unwrap();
    let duplicate_grant = owner
        .wallet
        .approve(&owner.session, &duplicate_preview)
        .unwrap();
    assert!(original.deliver_once_authorized(&duplicate_grant).is_err());
    settle_original(
        chain,
        owner,
        env,
        &api,
        &client,
        &original,
        serde_json::to_value(&before).unwrap(),
        false,
    );
    drop(client);
    drop(loss);
    let report = owner.wallet.lock().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 1);
    assert_eq!(report.unfinished_workers, 0);
    put(
        &root().join("primary-actor-report.json"),
        &serde_json::to_vec(&report).unwrap(),
    );
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .arg(selection)
            .arg("--phase")
            .arg("cold")
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(api.lock().unwrap().submit_requests, 1);
    drop(server);
}
fn settle_original(
    chain: &mut Chain,
    owner: &mut Owner,
    env: &SetupEnvironment<'_>,
    api: &Arc<Mutex<api::FinancialApi>>,
    client: &Arc<cec_wallet::runtime_client::RuntimeClient>,
    original: &cec_wallet::runtime_client::OriginalCommandRoute,
    before: Value,
    resumed: bool,
) {
    use cec_wallet::pndr_api::FinancialState;
    let original_id = original.local_request_id();
    let request_sha = original.request_sha256_hex();
    let started = Instant::now();
    let entries = loop {
        let entries = api.lock().unwrap().pending_entries();
        if !entries.is_empty() {
            break entries;
        }
        assert!(
            started.elapsed() < Duration::from_secs(900),
            "no genuine packet progress for15minutes; retain original and diagnose"
        );
        let _ = original.query_original();
        std::thread::sleep(Duration::from_millis(200))
    };
    assert_eq!(entries.len(), 1);
    if !resumed {
        assert_eq!(api.lock().unwrap().submit_requests, 1);
    }
    let replay3 = VerifiedReplay::replay(
        &chain.genesis,
        env.history_helper,
        &chain.engine,
        &chain.blocks,
        3,
    )
    .unwrap();
    sign_block(chain, replay3.ledger().state_hash(), &entries);
    api.lock()
        .unwrap()
        .commit_signed(&[], signed_checkpoint(chain, env.history_helper, replay3));
    let replay4 = VerifiedReplay::replay(
        &chain.genesis,
        env.history_helper,
        &chain.engine,
        &chain.blocks,
        4,
    )
    .unwrap();
    let fourth_state = replay4.ledger().state_hash();
    let fifth = sign_block(chain, fourth_state, &[]);
    save_pin(chain, 5, &fifth);
    api.lock().unwrap().commit_signed(
        &entries,
        signed_checkpoint(chain, env.history_helper, replay4),
    );
    assert_eq!(api.lock().unwrap().ledger().height(), 4);
    assert_eq!(api.lock().unwrap().ledger().collected_fees(), 1);
    // Sync is an explicit nonfinancial native action. It queues behind the
    // original release in the sole actor, imports the authenticated H4 history
    // under the still-valid H2 grant, then native trust advances to signed H5.
    // A requested target never means verified/current until this real intake.
    let sync = client.sync().unwrap();
    let sync_preview = owner
        .wallet
        .preview_command(&owner.session, sync.command())
        .unwrap();
    let sync_grant = owner.wallet.approve(&owner.session, &sync_preview).unwrap();
    let sync_response = client.deliver_once_authorized(&sync, &sync_grant).unwrap();
    assert!(matches!(
        sync_response.status,
        cec_wallet::runtime_ipc::ResponseStatus::Accepted
            | cec_wallet::runtime_ipc::ResponseStatus::Unknown
    ));
    let syncing = Instant::now();
    loop {
        if let Ok(status) = client.status_details() {
            if status.verified_height == 4 && status.private_scan_height == 4 {
                break;
            }
        }
        assert!(
            syncing.elapsed() < Duration::from_secs(900),
            "authenticated original history intake stalled; keep original"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    owner
        .wallet
        .renew_chain_trust(
            &owner.session,
            &chain.engine,
            &chain.blocks,
            5,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
    let finished = Instant::now();
    let final_response = loop {
        let response = original.query_original().unwrap();
        if matches!(response.contact_payment.as_ref(),Some(cec_wallet::pndr_api::Response::Operation{operation}) if operation.financial==FinancialState::VerifiedFinal)
        {
            break response;
        }
        assert!(
            finished.elapsed() < Duration::from_secs(900),
            "original checkpoint confirmation stalled; retain original and diagnose"
        );
        std::thread::sleep(Duration::from_millis(200))
    };
    let after = client.ordinary_balances().unwrap();
    let row = after.assets.iter().find(|row| row.asset == NATIVE).unwrap();
    assert_eq!(row.ordinary_held.to_string(), "982");
    assert_eq!(row.reserved_inputs.to_string(), "0");
    assert_eq!(original.request_sha256_hex(), request_sha);
    if !resumed {
        assert_eq!(api.lock().unwrap().submit_requests, 1);
    }
    put(&root().join("financial-final.json"),&serde_json::to_vec(&json!({"original_id":original_id,"request_sha256":request_sha,"response":final_response,"before":before,"after":after,"accepted_packet_count":1,"submit_requests_current_process":api.lock().unwrap().submit_requests,"same_original_resumed":resumed,"actual_collected_cec_fee":"1","principal":"17","sender_change":"982","signed_finality_height":4,"independent_follow_on_header":5})).unwrap());
    assert_eq!(api.lock().unwrap().retained_packet_count(), 1);
}
struct WallClock {
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl WallClock {
    fn start() -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                let temporary = root().join("clock-next");
                put(&temporary, &now().to_be_bytes());
                fs::rename(temporary, root().join("clock")).unwrap();
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for WallClock {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(t) = self.thread.take() {
            t.join().unwrap()
        }
    }
}
fn open_retained_owner(env: &SetupEnvironment<'_>) -> Owner {
    open_retained_role(env, Role::Payer)
}

fn open_retained_role(env: &SetupEnvironment<'_>, role: Role) -> Owner {
    open_retained_role_with_configuration(env, role, configuration)
}

fn open_retained_role_with_configuration(
    env: &SetupEnvironment<'_>,
    role: Role,
    configuration: impl FnOnce(AccountContext) -> NetworkConfiguration,
) -> Owner {
    open_retained_role_inner(env, role, configuration, false)
}

fn open_retained_role_inner(
    env: &SetupEnvironment<'_>,
    role: Role,
    configuration: impl FnOnce(AccountContext) -> NetworkConfiguration,
    acquire_setup: bool,
) -> Owner {
    use cec_wallet::protected_setup::ProtectedSetup;
    let selection: Value = serde_json::from_slice(
        &fs::read(root().join(format!("owner-{}.json", role.name()))).unwrap(),
    )
    .unwrap();
    let vault: Id = serde_json::from_value(selection["vault"].clone()).unwrap();
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: serde_json::from_value(selection["backend"].clone()).unwrap(),
        context,
    };
    let directory = root().join("custody").join(role.name());
    let request = CreateWallet {
        command_id: serde_json::from_value(selection["command_id"].clone()).unwrap(),
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let mut custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let mut setup = NativeSetup::open(&root().join(format!("setup-{}", role.name()))).unwrap();
    if acquire_setup {
        setup.acquire_custody(&mut custody, credential()).unwrap();
    }
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    let mut network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(context),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let owner = Owner {
        setup,
        wallet,
        session,
        account,
        request,
        network,
        vault,
        binding,
    };
    owner
}
fn inspect_original(selected: &Value, workers: &Workers, helper: &Path) {
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let id = |key: &str| -> Id {
        hex::decode(manifest[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let engine = root().join("native/engine-genesis.json");
    let blocks = root().join("native/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let owner = open_retained_owner(&env);
    let batch = fixture() != Fixture::S03;
    let file = if batch {
        "s05-part-0-approved.json"
    } else {
        "approved-original.json"
    };
    let approved: Value = serde_json::from_slice(&fs::read(root().join(file)).unwrap()).unwrap();
    let original_id = approved["original_id"].as_str().unwrap();
    let state = owner.request.directory.join("runtime-client");
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &owner.request.directory.join("client.sock"),
                &state,
            )
            .unwrap(),
    );
    let route = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            original_id,
        )
        .unwrap();
    assert_eq!(
        route.request_sha256_hex(),
        approved["request_sha256"].as_str().unwrap()
    );
    let retained = route.load_original().unwrap();
    let transport: Value =
        serde_json::to_value(client.recorded_response(&retained).unwrap()).unwrap();
    let original = hex::decode(original_id).unwrap().try_into().unwrap();
    let disposition = owner
        .wallet
        .fixture_guarded_original_disposition(&owner.session, fixture(), Role::Payer, original)
        .unwrap();
    let checkpoints = (1..=2)
        .map(|height| {
            let replay =
                VerifiedReplay::replay(&genesis, helper, &engine, &blocks, height).unwrap();
            api::SignedCheckpoint::verify(
                &genesis,
                replay,
                helper,
                &engine,
                &blocks,
                fs::read(blocks.join(format!("block-{height}.json"))).unwrap(),
                fs::read(blocks.join(format!("commit-{height}.json"))).unwrap(),
            )
        })
        .collect();
    let api = api::FinancialApi::open(&root().join("api"), genesis, checkpoints);
    let ledger = api.ledger();
    let review: Value = serde_json::from_slice(
        &fs::read(root().join(if batch {
            "s05-part-0-review.json"
        } else {
            "exact-native-review.json"
        }))
        .unwrap(),
    )
    .unwrap();
    let quote_valid_until = if batch {
        &review[1]["quote_valid_until"]
    } else {
        &review["quote_valid_until"]
    };
    let result = json!({"source_head":selected["source_head"],"scope":"authenticated guarded retained wallet and complete locked writer journals; no current service authority or monetary callbacks","guarded_original":disposition,"transport":transport,"writer_height":ledger.height(),"writer_collected_fees":ledger.collected_fees().to_string(),"retained_packet_count":api.retained_packet_count(),"pending_complete_packet_count":api.pending_entries().len(),"original_quote_valid_until":quote_valid_until,"original_required_until":u64::from_be_bytes(fs::read(root().join("funding-origin")).unwrap().try_into().unwrap())+1800,"actual_observed_wall_seconds":now()});
    put(
        &root().join("guarded-original-inspection-01.json"),
        &serde_json::to_vec(&result).unwrap(),
    );
    let status = &result["transport"]["status"];
    let error = &result["transport"]["error_code"];
    println!(
        "guarded observation writer_height={} packets={} transport_status={} transport_error={}",
        ledger.height(),
        api.retained_packet_count(),
        status,
        error
    );
    owner.wallet.close().unwrap();
}
fn readback(selected: &Value, workers: &Workers, helper: &Path) {
    use cec_wallet::{
        pndr_api::{FinancialState, Response},
        runtime_ipc::ResponseStatus,
    };
    let version = selected["selection_version"].as_str().unwrap();
    assert!(!version.is_empty() && version.len() <= 64);
    assert!(
        version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    );
    let observations = root().join(format!("readback-{version}"));
    mkdir(&observations);
    let approved: Value =
        serde_json::from_slice(&fs::read(root().join("approved-original.json")).unwrap()).unwrap();
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let id = |key: &str| -> Id {
        hex::decode(manifest[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let engine = root().join("native/engine-genesis.json");
    let blocks = root().join("native/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let required_until = origin + 1800;
    let deadline = Instant::now() + Duration::from_secs(600); // New observation budget, no financial continuation.
    let server_pin = serde_json::from_value(selected["coordinator_server"].clone()).unwrap();
    let services = Services::resume_with_server(workers, &server_pin, deadline).unwrap();
    let clock = WallClock::start();
    let mut owner = open_retained_owner(&env);
    let local_id = hex::decode(approved["original_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let disposition = owner
        .wallet
        .fixture_guarded_original_disposition(&owner.session, fixture(), Role::Payer, local_id)
        .unwrap();
    put(
        &observations.join("cold-guarded-before-readback.json"),
        &serde_json::to_vec(&disposition).unwrap(),
    );
    let checkpoints = (1..=4)
        .map(|height| {
            let replay =
                VerifiedReplay::replay(&genesis, helper, &engine, &blocks, height).unwrap();
            api::SignedCheckpoint::verify(
                &genesis,
                replay,
                helper,
                &engine,
                &blocks,
                fs::read(blocks.join(format!("block-{height}.json"))).unwrap(),
                fs::read(blocks.join(format!("commit-{height}.json"))).unwrap(),
            )
        })
        .collect();
    let mut state = api::FinancialApi::open(&root().join("api"), genesis.clone(), checkpoints);
    assert_eq!(state.ledger().height(), 4);
    assert_eq!(state.ledger().collected_fees(), 1);
    assert_eq!(state.retained_packet_count(), 1);
    state.observe_only();
    let api = Arc::new(Mutex::new(state));
    let server = api::ApiServer::start("127.0.0.1:29402".parse().unwrap(), api.clone());
    let initial_anchor = match disposition.retained_public_height {
        2 => 3,
        4 => 5,
        _ => panic!("unexpected authenticated retained cut"),
    };
    trust(
        &owner,
        &env,
        initial_anchor,
        cec_abci::client_trust::GuardMode::Open,
    );
    let config = runtime_config(&owner, &env, workers, required_until, 4);
    let reconciled = owner
        .wallet
        .fixture_reconcile_original_history(
            &owner.session,
            Fixture::S03,
            &owner.request,
            &env,
            &config.services,
            local_id,
            deadline,
        )
        .unwrap();
    put(&observations.join("cold-history-reconciliation.json"),
        &serde_json::to_vec(&json!({"verified_height":reconciled,"original_id":approved["original_id"],"scope":"existing signed history and exact retained outbox only; no provider discovery or new payment"})).unwrap());
    if initial_anchor == 3 {
        owner
            .wallet
            .renew_chain_trust(&owner.session, &engine, &blocks, 5, deadline)
            .unwrap();
    }
    owner
        .wallet
        .start(&owner.session, config, deadline)
        .unwrap();
    let proxy = owner.request.directory.join("client.sock");
    let loss = reply_loss::ReplyLoss::start(
        &proxy,
        &owner.request.directory.join("actor.sock"),
        &observations.join("readback-unexpected-confirm.json"),
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &proxy,
                &owner.request.directory.join("runtime-client"),
            )
            .unwrap(),
    );
    let original = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            approved["original_id"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        original.request_sha256_hex(),
        approved["request_sha256"].as_str().unwrap()
    );
    let retained = original.load_original().unwrap();
    let historical = client.recorded_response(&retained).unwrap().unwrap();
    assert!(matches!(historical.status, ResponseStatus::Unknown));
    let started = Instant::now();
    let response = loop {
        if let Ok(response) = original.query_original() {
            if matches!(&response.contact_payment,Some(Response::Operation{operation}) if operation.financial==FinancialState::VerifiedFinal)
            {
                break response;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "original final query stalled"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    let balances = client.ordinary_balances().unwrap();
    let native = balances.assets.iter().find(|a| a.asset == NATIVE).unwrap();
    assert_eq!(native.ordinary_held.to_string(), "982");
    assert_eq!(native.reserved_inputs.to_string(), "0");
    assert!(!loss.dropped.load(std::sync::atomic::Ordering::Acquire));
    let (fees, packets, submits, blocked) = {
        let state = api.lock().unwrap();
        (
            state.ledger().collected_fees(),
            state.retained_packet_count(),
            state.submit_requests,
            state.blocked_submissions,
        )
    };
    assert_eq!(submits, 0);
    assert_eq!(blocked, 0);
    put(&observations.join("cold-original-readback.json"),&serde_json::to_vec(&json!({"source_process":std::process::id(),"original_id":original.local_request_id(),"request_sha256":original.request_sha256_hex(),"response":response,"historical_transport":historical,"balances":balances,"financial_dispatches":0,"source_head":selected["source_head"],"retained_packet_count":packets,"actual_collected_cec_fee":fees.to_string(),"current_http_submits":submits,"blocked_submissions":blocked,"original_required_until":required_until,"actual_read_wall_time":now()})).unwrap());
    drop(original);
    drop(client);
    drop(loss);
    let report = owner.wallet.close().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.unfinished_workers, 0);
    put(
        &observations.join("cold-actor-report.json"),
        &serde_json::to_vec(&report).unwrap(),
    );
    drop(server);
    services.stop().unwrap();
    drop(clock);
}
fn resume(config: &Path, selected: &Value, workers: &Workers, helper: &Path, signed: &Path) {
    use cec_wallet::{
        pndr_api::{Command as ContactCommand, FinancialState, Response},
        runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    };
    let approved: Value =
        serde_json::from_slice(&fs::read(root().join("approved-original.json")).unwrap()).unwrap();
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let id = |key: &str| -> Id {
        hex::decode(manifest[key].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let engine = root().join("native/engine-genesis.json");
    let blocks = root().join("native/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis: genesis.clone(),
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let required_until = origin.checked_add(1800).unwrap();
    let remaining = required_until
        .checked_sub(now())
        .expect("original coverage expired; no renewal");
    let deadline = Instant::now() + Duration::from_secs(remaining);
    let services = match selected.get("coordinator_server") {
        Some(pin) => Services::resume_with_server(
            workers,
            &serde_json::from_value(pin.clone()).unwrap(),
            deadline,
        )
        .unwrap(),
        None => Services::resume(workers, deadline).unwrap(),
    };
    let clock = WallClock::start();
    let mut owner = open_retained_owner(&env);
    trust(&owner, &env, 3, cec_abci::client_trust::GuardMode::Open);
    let (driver, response) = Driver::resume(signed, &root().join("native"));
    let owners: Value =
        serde_json::from_slice(&fs::read(root().join("owner-p.json")).unwrap()).unwrap();
    let mut chain = Chain {
        driver,
        genesis: genesis.clone(),
        engine: engine.clone(),
        blocks: blocks.clone(),
        height: 3,
        identities: Vec::new(),
        source_owners: serde_json::from_value(owners["source_owners"].clone()).unwrap(),
        next_header_time: Some((
            response["next_header_time_seconds"].as_u64().unwrap(),
            response["next_header_time_nanos"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
        )),
    };
    let checkpoints = (1..=2)
        .map(|height| {
            let replay =
                VerifiedReplay::replay(&genesis, helper, &engine, &blocks, height).unwrap();
            signed_checkpoint(&chain, helper, replay)
        })
        .collect();
    let api = Arc::new(Mutex::new(api::FinancialApi::open(
        &root().join("api"),
        genesis,
        checkpoints,
    )));
    assert_eq!(api.lock().unwrap().ledger().height(), 2);
    let server = api::ApiServer::start("127.0.0.1:29402".parse().unwrap(), api.clone());
    owner
        .wallet
        .start(
            &owner.session,
            runtime_config(&owner, &env, workers, required_until, 4),
            deadline,
        )
        .unwrap();
    let proxy = owner.request.directory.join("client.sock");
    let loss = reply_loss::ReplyLoss::start(
        &proxy,
        &owner.request.directory.join("actor.sock"),
        &root().join("resume-unexpected-confirm-reply.json"),
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &proxy,
                &owner.request.directory.join("runtime-client"),
            )
            .unwrap(),
    );
    let original = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            approved["original_id"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        original.request_sha256_hex(),
        approved["request_sha256"].as_str().unwrap()
    );
    let retained = original.load_original().unwrap();
    let recorded = client
        .recorded_response(&retained)
        .unwrap()
        .expect("retained original attempt");
    put(
        &root().join("resume-original-transport.json"),
        &serde_json::to_vec(&recorded).unwrap(),
    );
    assert!(matches!(recorded.status, ResponseStatus::Unknown));
    let before = client.ordinary_balances().unwrap();
    let query = original.query_original().unwrap();
    put(
        &root().join("resume-original-query-before.json"),
        &serde_json::to_vec(&query).unwrap(),
    );
    assert!(
        matches!(query.contact_payment, Some(Response::Operation { .. })),
        "same original must exist; no replacement"
    );
    let duplicate_preview = owner
        .wallet
        .preview_command(&owner.session, retained.command())
        .unwrap();
    let duplicate_grant = owner
        .wallet
        .approve(&owner.session, &duplicate_preview)
        .unwrap();
    assert!(original.deliver_once_authorized(&duplicate_grant).is_err());
    let continuation = client
        .retain(TypedRuntimeCommand::ContactPayment {
            operation: ContactCommand::Continue {
                command_id: approved["original_id"].as_str().unwrap().into(),
            },
        })
        .unwrap();
    let preview = owner
        .wallet
        .preview_command(&owner.session, continuation.command())
        .unwrap();
    let grant = owner.wallet.approve(&owner.session, &preview).unwrap();
    let response = client
        .deliver_once_authorized(&continuation, &grant)
        .unwrap();
    put(
        &root().join("resume-original-continuation.json"),
        &serde_json::to_vec(&response).unwrap(),
    );
    assert!(
        matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown
        ),
        "same original continuation {}",
        serde_json::to_string(&response.error_code).unwrap()
    );
    settle_original(
        &mut chain,
        &mut owner,
        &env,
        &api,
        &client,
        &original,
        serde_json::to_value(before).unwrap(),
        true,
    );
    assert!(!loss.dropped.load(std::sync::atomic::Ordering::Acquire));
    drop(original);
    drop(client);
    drop(loss);
    let report = owner.wallet.lock().unwrap().unwrap();
    assert!(report.proof_jobs_started <= 1);
    assert_eq!(report.unfinished_workers, 0);
    put(
        &root().join("resumed-actor-report.json"),
        &serde_json::to_vec(&report).unwrap(),
    );
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .arg(config)
            .arg("--phase")
            .arg("cold")
            .status()
            .unwrap()
            .success()
    );
    owner.wallet.close().unwrap();
    drop(server);
    services.stop().unwrap();
    drop(clock);
    chain.driver.finish();
    let (http_submits, packet_count) = {
        let state = api.lock().unwrap();
        (state.submit_requests, state.retained_packet_count())
    };
    put(&root().join("same-original-resume-complete.json"),&serde_json::to_vec(&json!({"source":selected["source_head"],"same_original":approved,"original_required_until":required_until,"current_http_submits":http_submits,"retained_packet_count":packet_count})).unwrap());
}
fn cold(config: &Path, selected: &Value, workers: &Workers, helper: &Path) {
    use cec_wallet::pndr_api::{FinancialState, Response};
    use cec_wallet::protected_setup::ProtectedSetup;
    let selection: Value =
        serde_json::from_slice(&fs::read(root().join("owner-p.json")).unwrap()).unwrap();
    let approved: Value =
        serde_json::from_slice(&fs::read(root().join("approved-original.json")).unwrap()).unwrap();
    let authorization = fs::read(root().join("local-authorization.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&authorization).unwrap();
    let profile = cec_abci::cli::NamProfileFiles::load(&root().join("profile")).unwrap();
    let id = |name: &str| -> Id {
        hex::decode(manifest[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let engine = root().join("native/engine-genesis.json");
    let blocks = root().join("native/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_nam_local(
            helper,
            &engine,
            id("engine_genesis_sha256_hex"),
            id("config_hash_hex"),
            profile.artifacts(),
            profile.trust(),
            &authorization,
        )
        .unwrap(),
    );
    let env = SetupEnvironment {
        genesis,
        history_helper: helper,
        engine_genesis: &engine,
        history_blocks: &blocks,
        original_height: 2,
        archive_worker: ArchiveWorkerPin {
            path: workers.archive.path.clone(),
            sha256: hex::decode(&workers.archive.sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        },
    };
    let vault: Id = serde_json::from_value(selection["vault"].clone()).unwrap();
    let context = AccountContext::from_setup(&env);
    let binding = AccountBinding {
        backend: serde_json::from_value(selection["backend"].clone()).unwrap(),
        context,
    };
    let directory = root().join("custody/p");
    let request = CreateWallet {
        command_id: serde_json::from_value(selection["command_id"].clone()).unwrap(),
        directory: directory.join("account"),
        transport: TransportMode::Off,
    };
    let custody = ProtectedSetup::open(&directory, vault, credential()).unwrap();
    let account = AccountRoute::authenticate(&custody, &binding).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open(credential(), &binding, &request, &env)
        .unwrap();
    let mut network = NativeNetwork::open_saved(
        &directory,
        vault,
        credential(),
        configuration(context),
        None,
    )
    .unwrap();
    network.attach_native(&wallet, &session).unwrap();
    let mut owner = Owner {
        setup: NativeSetup::open(&root().join("setup-p")).unwrap(),
        wallet,
        session,
        account,
        request,
        network,
        vault,
        binding,
    };
    trust(&owner, &env, 5, cec_abci::client_trust::GuardMode::Open);
    let origin = u64::from_be_bytes(
        fs::read(root().join("funding-origin"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let actor = runtime_config(&owner, &env, workers, origin + 1800, 4);
    owner
        .wallet
        .start(
            &owner.session,
            actor,
            Instant::now() + Duration::from_secs(300),
        )
        .unwrap();
    let proxy = owner.request.directory.join("client.sock");
    let loss = reply_loss::ReplyLoss::start(
        &proxy,
        &owner.request.directory.join("actor.sock"),
        &root().join("cold-unexpected-confirm-reply.json"),
    );
    let client = Arc::new(
        owner
            .wallet
            .runtime_client(
                &owner.session,
                &proxy,
                &owner.request.directory.join("runtime-client"),
            )
            .unwrap(),
    );
    let original = owner
        .network
        .open_original_with_client(
            &owner.wallet,
            &owner.session,
            &owner.account,
            &client,
            approved["original_id"].as_str().unwrap(),
        )
        .unwrap();
    assert_eq!(
        original.request_sha256_hex(),
        approved["request_sha256"].as_str().unwrap()
    );
    let retained = original.load_original().unwrap();
    assert_eq!(retained.request_sha256_hex(), original.request_sha256_hex());
    let transport = client.recorded_response(&retained).unwrap().unwrap();
    assert!(matches!(
        transport.status,
        cec_wallet::runtime_ipc::ResponseStatus::Unknown
    ));
    let response = original.query_original().unwrap();
    assert!(
        matches!(response.contact_payment.as_ref(),Some(Response::Operation{operation})if operation.financial==FinancialState::VerifiedFinal)
    );
    let balances = client.ordinary_balances().unwrap();
    let native = balances.assets.iter().find(|a| a.asset == NATIVE).unwrap();
    assert_eq!(native.ordinary_held.to_string(), "982");
    assert_eq!(native.reserved_inputs.to_string(), "0");
    assert!(!loss.dropped.load(std::sync::atomic::Ordering::Acquire));
    put(&root().join("cold-original-readback.json"),&serde_json::to_vec(&json!({"source_process":std::process::id(),"original_id":original.local_request_id(),"request_sha256":original.request_sha256_hex(),"response":response,"historical_transport":transport,"balances":balances,"financial_dispatches":0,"selection_path":config,"source_head":selected["source_head"]})).unwrap());
    drop(original);
    drop(client);
    drop(loss);
    let report = owner.wallet.close().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.unfinished_workers, 0);
    put(
        &root().join("cold-actor-report.json"),
        &serde_json::to_vec(&report).unwrap(),
    );
}
