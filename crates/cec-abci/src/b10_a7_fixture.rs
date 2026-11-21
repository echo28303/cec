//! Genesis assembly for a selected A7 loopback run. Native possession results
//! come from the provisioned Go Guard. This fixture has no native private key
//! reader, block producer, live service, or financial vote path.

use crate::{
    b07_service_tests::b64,
    cli::{NamProfileFiles, PUBLIC_NATIVE_WAIT},
    genesis::{ApplicationGenesis, EngineAppState},
    s07_native_tests::config,
};
use cec_core::{
    dpos_s01_candidate as s01, dpos_s02_candidate as s02,
    dpos_synthetic_candidate::SyntheticCandidate,
    handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition},
    pndr_dpos_b10_a7_binding as a7, pndr_dpos_b10_a8_binding as a8,
    pndr_dpos_b10_p6_binding as integrated,
};
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::{
    Id,
    dpos::admin::{ControlAction, ControlRequest},
    fees::{ResourcePolicy, ResourceUsage},
    genesis,
    genesis_partition::{self as gp, AllocationClass, AllocationKey, Role, TRILLION},
    note::{self, FieldBytes, NATIVE},
    operation::{AdmissionPolicy, Body, Candidate, Kind},
    proof::Artifacts,
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterResourceLimits};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

const NETWORK_SCHEMA: &str = "cec-b10-a7-native-loopback-v1";
const PUBLIC_SCHEMA: &str = "cec-b10-a7-live-fixture-public-v1";
const SELECTION_SCHEMA: &str = "cec-b10-a7-selection-v1";
const POP_SCHEMA: &str = "cec-dpos-b10-a7-genesis-pop-v1";
const POP_RESULT_SCHEMA: &str = "cec-dpos-b10-a7-genesis-pop-result-v1";
const MINIMUM: u64 = 1;
const S02_PAYER_FUNDS: u64 = 300;
const S02_TARGET_FUNDS: u64 = 100;
const S02_PROTECTED_NOTES: [(u32, &str); 2] = [(7, "fee-protected-0"), (8, "fee-protected-1")];
const S04_FUNDING_SCHEMA: &str = "cec-dpos-s04-workload-funding-v1";
const S04_LOAD_ATOMS: u64 = 1_000;
const TRUST_SECONDS: u64 = 5 * 86_400;
const EVIDENCE_SECONDS: u64 = 6 * 86_400;
const UNBONDING_SECONDS: u64 = 7 * 86_400;

#[path = "b10_a8_fixture.rs"]
mod membership;

fn fixture_namespace(root: &Path) -> &str {
    root.parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .expect("checked isolated run namespace")
}

fn synthetic_candidate(root: &Path) -> Option<SyntheticCandidate> {
    match fixture_namespace(root) {
        s01::ROOT_NAMESPACE => Some(SyntheticCandidate::S01),
        s02::ROOT_NAMESPACE => Some(SyntheticCandidate::S02),
        _ => None,
    }
}

fn is_s01(root: &Path) -> bool {
    synthetic_candidate(root) == Some(SyntheticCandidate::S01)
}

fn is_s02(root: &Path) -> bool {
    synthetic_candidate(root) == Some(SyntheticCandidate::S02)
}

fn is_membership(root: &Path) -> bool {
    synthetic_candidate(root).is_some() || fixture_namespace(root) == a8::ROOT_NAMESPACE
}

fn descriptor_schema(root: &Path) -> &'static str {
    if is_s02(root) {
        s02::DESCRIPTOR_SCHEMA
    } else if is_s01(root) {
        s01::DESCRIPTOR_SCHEMA
    } else if is_membership(root) {
        a8::DESCRIPTOR_SCHEMA
    } else {
        a7::DESCRIPTOR_SCHEMA
    }
}

fn authorization_schema(root: &Path) -> &'static str {
    if let Some(candidate) = synthetic_candidate(root) {
        candidate.authorization_schema()
    } else if is_membership(root) {
        a8::AUTHORIZATION_SCHEMA
    } else {
        a7::AUTHORIZATION_SCHEMA
    }
}

fn profile(root: &Path) -> Id {
    if let Some(candidate) = synthetic_candidate(root) {
        candidate.profile()
    } else if is_membership(root) {
        a8::profile()
    } else {
        a7::profile()
    }
}

fn role_home(root: &Path, index: usize) -> PathBuf {
    if is_membership(root) {
        root.join(a8::role_home(index).expect("selected A8 role"))
    } else {
        root.join(format!("v{index}"))
    }
}

fn genesis_pop_schema(root: &Path) -> (&'static str, &'static str) {
    if is_s02(root) {
        (
            "cec-dpos-s02-genesis-pop-v1",
            "cec-dpos-s02-genesis-pop-result-v1",
        )
    } else if is_s01(root) {
        (
            "cec-dpos-s01-genesis-pop-v1",
            "cec-dpos-s01-genesis-pop-result-v1",
        )
    } else if is_membership(root) {
        (
            "cec-dpos-b10-a8-genesis-pop-v1",
            "cec-dpos-b10-a8-genesis-pop-result-v1",
        )
    } else {
        (POP_SCHEMA, POP_RESULT_SCHEMA)
    }
}

fn genesis_pop_request(root: &Path, context: Id, registration: &gp::Registration) -> Value {
    let mut value = request(context, registration);
    value["schema"] = json!(genesis_pop_schema(root).0);
    value
}

fn checked_file(path: &Path, maximum: usize) -> Vec<u8> {
    read_selected_file(path, maximum, true)
}

fn read_selected_file(path: &Path, maximum: usize, private: bool) -> Vec<u8> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .unwrap();
    let metadata = file.metadata().unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    if private {
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    } else {
        assert_eq!(metadata.mode() & 0o7022, 0);
    }
    assert!(metadata.len() <= maximum as u64);
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= maximum);
    bytes
}

fn read(path: &Path) -> Value {
    serde_json::from_slice(&checked_file(path, 16 * 1024 * 1024)).unwrap()
}

fn directory(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

fn put(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

fn save(path: &Path, value: &Value) {
    put(path, &cec_core::cj::encode(value).unwrap());
}

fn fixed<const N: usize>(value: &Value) -> [u8; N] {
    let encoded = value.as_str().unwrap();
    let mut result = [0; N];
    hex::decode_to_slice(encoded, &mut result).unwrap();
    assert_eq!(encoded, hex::encode(result));
    result
}

fn random() -> Id {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    assert_ne!(bytes, [0; 32]);
    bytes
}

fn scalar() -> FieldBytes {
    let mut bytes = random();
    bytes[30..].fill(0);
    bytes[0] |= 1;
    FieldBytes::new(bytes).unwrap()
}

fn owner(secret: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(note::owner(secret.field()).unwrap())
}

fn network(root: &Path) -> Value {
    let network = read(&root.join("network.json"));
    assert_eq!(
        network["schema"],
        if is_s02(root) {
            "cec-dpos-s02-native-loopback-v1"
        } else if is_s01(root) {
            "cec-dpos-s01-native-loopback-v1"
        } else if is_membership(root) {
            "cec-b10-a8-native-loopback-v1"
        } else {
            NETWORK_SCHEMA
        }
    );
    assert_eq!(network["block_interval_ms"], a7::BLOCK_INTERVAL_MS);
    assert_eq!(network["epoch_blocks"], a7::EPOCH_BLOCKS);
    let run: [u8; 16] = fixed(&network["run_id"]);
    assert_ne!(run, [0; 16]);
    let nodes = network["nodes"].as_array().unwrap();
    assert_eq!(
        nodes.len(),
        if is_membership(root) {
            a8::ROLE_COUNT
        } else {
            a7::MEMBERS
        }
    );
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(node["index"], index);
        let consensus = fixed(&node["public_key_hex"]);
        VerifyingKey::from_bytes(&consensus).unwrap();
        assert_ne!(consensus, [0; 32]);
        assert!(
            !nodes[..index]
                .iter()
                .any(|other| other["public_key_hex"] == node["public_key_hex"])
        );
    }
    network
}

fn policy() -> ResourcePolicy {
    let [
        public_bytes,
        decode_items,
        monetary_proofs,
        auth_signatures,
        state_queries,
        nullifier_writes,
        output_appends,
    ] = integrated::RESOURCE_WEIGHTS;
    ResourcePolicy {
        weights: ResourceUsage {
            public_bytes,
            decode_items,
            monetary_proofs,
            auth_signatures,
            state_queries,
            nullifier_writes,
            output_appends,
        },
        max_public_bytes: integrated::MAX_PUBLIC_BYTES,
        max_work: integrated::MAX_WORK,
    }
}

struct GenesisPlan {
    bootstrap: Vec<u8>,
    registry: Vec<u8>,
    allocations: Vec<u8>,
    bond: FieldBytes,
    operators: [SigningKey; a7::MEMBERS],
    finalizer: SigningKey,
    plan: gp::Plan,
}

impl GenesisPlan {
    fn read(root: &Path, public: &Value, nodes: &[Value]) -> Self {
        let custody = root.join("fixture-custody");
        let read_key = |path: &Path| {
            let raw = checked_file(path, 32);
            SigningKey::from_bytes(&raw.try_into().unwrap())
        };
        let network_id = fixed(&public["network_id_hex"]);
        assert_ne!(network_id, [0; 32]);
        let owner_key = FieldBytes::new(fixed(&public["owner_key_hex"])).unwrap();
        let operators =
            std::array::from_fn(|i| read_key(&custody.join(format!("operator-{i}.key"))));
        let finalizer = read_key(&custody.join("finalizer.key"));
        let read_scalar = |name| {
            FieldBytes::new(checked_file(&custody.join(name), 32).try_into().unwrap()).unwrap()
        };
        let bond = read_scalar("bond.secret");
        let bootstrap = Bootstrap {
            network: network_id,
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
        let membership_funds = if is_membership(root) {
            membership::ENTRY_ALLOCATION
        } else {
            0
        };
        let protected_fee_funding = is_s02(root) && public["protected_fee_binding"].is_object();
        let fee_funds = if is_s02(root) {
            2 * S02_PAYER_FUNDS + S02_TARGET_FUNDS
        } else {
            0
        };
        let protected_funds = if protected_fee_funding {
            S02_PROTECTED_NOTES.len() as u64 * S02_PAYER_FUNDS
        } else {
            0
        };
        let workload = public.get("s04_funding").map_or_else(Vec::new, |funding| {
            assert!(is_s02(root));
            let (payer, target) = fee_owners(&public["fee_owners"], owner_key);
            s04_allocations(funding, [owner_key, payer, target], protected_fee_funding)
        });
        let workload_funds: u64 = workload.iter().map(|(_, note)| note.amount).sum();
        let mut allocations = vec![
            Allocation {
                asset: NATIVE,
                ordinal: 0,
                amount: 1_000,
                owner: owner_key,
            },
            Allocation {
                asset: NATIVE,
                ordinal: 1,
                amount: 150 * TRILLION
                    - 1_000
                    - membership_funds
                    - fee_funds
                    - protected_funds
                    - workload_funds,
                owner: owner(bond),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 2,
                amount: 50 * TRILLION,
                owner: owner(read_scalar("locked.secret")),
            },
        ];
        let mut classes = vec![
            AllocationClass::PublicRecipient,
            AllocationClass::PublicRecipient,
            AllocationClass::PeerLync,
        ];
        if is_membership(root) {
            allocations.push(Allocation {
                asset: NATIVE,
                ordinal: 3,
                amount: membership_funds,
                owner: owner(read_scalar("member-bond.secret")),
            });
            classes.push(AllocationClass::PublicRecipient);
        }
        if is_s02(root) {
            let (payer, target) = fee_owners(&public["fee_owners"], owner_key);
            for (ordinal, amount, owner) in [
                (4, S02_PAYER_FUNDS, payer),
                (5, S02_PAYER_FUNDS, payer),
                (6, S02_TARGET_FUNDS, target),
            ] {
                allocations.push(Allocation {
                    asset: NATIVE,
                    ordinal,
                    amount,
                    owner,
                });
                classes.push(AllocationClass::PublicRecipient);
            }
        }
        if protected_fee_funding {
            for (ordinal, _) in S02_PROTECTED_NOTES {
                allocations.push(Allocation {
                    asset: NATIVE,
                    ordinal,
                    amount: S02_PAYER_FUNDS,
                    owner: owner_key,
                });
                classes.push(AllocationClass::PublicRecipient);
            }
        }
        for (_, note) in workload {
            allocations.push(note);
            classes.push(AllocationClass::PublicRecipient);
        }
        let allocations = supply::encode_allocations(&allocations).unwrap();
        let plan = gp::Plan {
            config: gp::Config {
                network: network_id,
                campaign: [181; 32],
                rules: [182; 32],
                cutoff_policy: [183; 32],
                finalizer: finalizer.verifying_key().to_bytes(),
                protocol_self_bond_minimum: MINIMUM,
                schedule: gp::Schedule {
                    origin_height: 10,
                    interval_blocks: 172_800,
                },
                classes,
            },
            registrations: nodes
                .iter()
                .zip(&operators)
                .map(|(node, key)| {
                    let operator = key.verifying_key().to_bytes();
                    gp::SignedRegistration {
                        registration: gp::Registration {
                            pool: gp::stable_pool_id(network_id, operator),
                            operator,
                            consensus: fixed(&node["public_key_hex"]),
                            financial_owner: owner(bond),
                            initial_commission: 0,
                            commission: 0,
                            maximum_commission: 0,
                            self_bond_minimum: MINIMUM,
                            metadata: "S05-P4 synthetic pool".to_owned(),
                            sequence: 0,
                            paused: false,
                            retired: false,
                        },
                        admin_signature: [0; 64],
                        consensus_pop: [0; 64],
                    }
                })
                .collect(),
            instructions: Vec::new(),
            finalizer_signature: [0; 64],
        };
        Self {
            bootstrap,
            registry,
            allocations,
            bond,
            operators,
            finalizer,
            plan,
        }
    }

    fn config(&self) -> GenesisConfig<'_> {
        GenesisConfig {
            bootstrap: &self.bootstrap,
            registry: &self.registry,
            allocations: &self.allocations,
        }
    }
}

fn request(context: Id, r: &gp::Registration) -> Value {
    json!({
        "schema": POP_SCHEMA,
        "context_hex": hex::encode(context),
        "registration": {
            "pool_hex": hex::encode(r.pool),
            "operator_hex": hex::encode(r.operator),
            "consensus_hex": hex::encode(r.consensus),
            "financial_owner_hex": hex::encode(r.financial_owner.bytes()),
            "initial_commission": r.initial_commission,
            "commission": r.commission,
            "maximum_commission": r.maximum_commission,
            "self_bond_minimum": r.self_bond_minimum,
            "metadata": r.metadata,
            "sequence": r.sequence,
            "paused": r.paused,
            "retired": r.retired,
        }
    })
}

fn fee_owners(value: &Value, existing_owner: FieldBytes) -> (FieldBytes, FieldBytes) {
    let fields = cec_core::cj::exact_fields(
        value,
        &["fee_payer_owner_key_hex", "fee_target_owner_key_hex"],
    )
    .unwrap();
    let payer = FieldBytes::new(fixed(&fields["fee_payer_owner_key_hex"])).unwrap();
    let target = FieldBytes::new(fixed(&fields["fee_target_owner_key_hex"])).unwrap();
    assert_ne!(payer.bytes(), [0; 32]);
    assert_ne!(target.bytes(), [0; 32]);
    assert!(payer != target && payer != existing_owner && target != existing_owner);
    (payer, target)
}

fn s04_allocations(
    value: &Value,
    existing_owners: [FieldBytes; 3],
    protected_fee_funding: bool,
) -> Vec<(String, Allocation)> {
    let fields = cec_core::cj::exact_fields(
        value,
        &[
            "schema",
            "load_owner_key_hex",
            "load_note_count",
            "target_owner_key_hex",
            "contributor_owner_key_hex",
        ],
    )
    .unwrap();
    assert_eq!(fields["schema"], S04_FUNDING_SCHEMA);
    let load_note_count: u32 = fields["load_note_count"]
        .as_u64()
        .unwrap()
        .try_into()
        .unwrap();
    assert!((17..=256).contains(&load_note_count));
    let mut owners: std::collections::BTreeSet<_> =
        existing_owners.iter().map(|owner| owner.bytes()).collect();
    let mut new_owner = |key: &Value| {
        let bytes = fixed(key);
        assert_ne!(bytes, [0; 32]);
        assert!(owners.insert(bytes));
        FieldBytes::new(bytes).unwrap()
    };
    let load = new_owner(&fields["load_owner_key_hex"]);
    let target = new_owner(&fields["target_owner_key_hex"]);
    let contributors = fields["contributor_owner_key_hex"].as_array().unwrap();
    assert_eq!(contributors.len(), cec_core::conditional::MAX_CONTRIBUTIONS);
    let base = if protected_fee_funding {
        S02_PROTECTED_NOTES.last().unwrap().0 + 1
    } else {
        S02_PROTECTED_NOTES[0].0
    };
    let notes = std::iter::once(("fee-s04-target".into(), S02_TARGET_FUNDS, target))
        .chain(contributors.iter().enumerate().map(|(slot, key)| {
            (
                format!("fee-s04-payer-{slot}"),
                S02_PAYER_FUNDS,
                new_owner(key),
            )
        }))
        .chain(
            (0..load_note_count).map(|index| (format!("fee-load-{index}"), S04_LOAD_ATOMS, load)),
        );
    notes
        .enumerate()
        .map(|(index, (label, amount, owner))| {
            (
                label,
                Allocation {
                    asset: NATIVE,
                    ordinal: base + u32::try_from(index).unwrap(),
                    amount,
                    owner,
                },
            )
        })
        .collect()
}

fn protected_fee_binding(root: &Path, owner_key: Id) -> Option<Value> {
    let binding = root.join("pndr-binding.json");
    match fs::symlink_metadata(&binding) {
        Ok(_) => {
            let raw = checked_file(&binding, 16 * 1024);
            let value: Value = serde_json::from_slice(&raw).unwrap();
            cec_core::pndr_dpos_s02_binding::verify(&value, root, owner_key).unwrap();
            Some(value)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("opening the S02 protected owner binding: {error}"),
    }
}

fn initialize(root: &Path) {
    let network = network(root);
    let selection = selection(root);
    let owner_key = FieldBytes::new(fixed(&selection["owner_key_hex"])).unwrap();
    let network_id: Id = fixed(&selection["network_id_hex"]);
    assert_ne!(owner_key.bytes(), [0; 32]);
    assert_ne!(network_id, [0; 32]);
    let fee_owners = is_s02(root).then(|| {
        let raw = checked_file(&root.join("fee-owner-keys.json"), 1024);
        let value: Value = serde_json::from_slice(&raw).unwrap();
        fee_owners(&value, owner_key);
        value
    });
    let protected_fee_binding = is_s02(root)
        .then(|| protected_fee_binding(root, owner_key.bytes()))
        .flatten();
    let s04_funding_path = root.join("s04-funding.json");
    let s04_funding = match fs::symlink_metadata(&s04_funding_path) {
        Ok(_) => {
            assert!(is_s02(root));
            let raw = checked_file(&s04_funding_path, 4096);
            Some(serde_json::from_slice::<Value>(&raw).unwrap())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("opening S04 workload funding selection: {error}"),
    };
    let custody = root.join("fixture-custody");
    directory(&custody);
    for i in 0..a7::MEMBERS {
        put(&custody.join(format!("operator-{i}.key")), &random());
    }
    put(&custody.join("finalizer.key"), &random());
    put(&custody.join("bond.secret"), &scalar().bytes());
    put(&custody.join("locked.secret"), &scalar().bytes());
    if is_membership(root) {
        put(&custody.join("member-bond.secret"), &scalar().bytes());
    }
    if synthetic_candidate(root).is_some() {
        put(&custody.join("member-operator.key"), &random());
    }

    let nodes = network["nodes"].as_array().unwrap();
    let mut roles: Vec<Value> = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let financial = if is_membership(root) && i == a8::ROLE_COUNT - 1 {
            fixed::<32>(&roles[a8::FINANCIAL_SLOT]["financial_public_key_hex"])
        } else {
            let writer = config(root, i);
            directory(writer.identity.parent().unwrap());
            ProvisionedIdentity::provision(&writer.identity)
                .unwrap()
                .public_key()
        };
        let transport = Keypair::generate_ed25519();
        put(
            &role_home(root, i).join("transport.key"),
            &transport.to_protobuf_encoding().unwrap(),
        );
        put(
            &role_home(root, i).join("metrics.token"),
            hex::encode(random()).as_bytes(),
        );
        roles.push(json!({
            "index": i,
            "financial_public_key_hex": hex::encode(financial),
            "native_public_key_hex": node["public_key_hex"],
            "transport_peer_id": transport.public().to_peer_id().to_string()
        }));
    }
    let artifacts = Artifacts::derive().unwrap();
    let mut identities = json!({
        "network_id_hex": hex::encode(network_id),
        "owner_key_hex": hex::encode(owner_key.bytes()),
        "proof_profile_hex": hex::encode(artifacts.identity()),
        "nodes": roles,
    });
    if let Some(fee_owners) = fee_owners {
        identities["fee_owners"] = fee_owners;
    }
    if let Some(binding) = protected_fee_binding {
        identities["protected_fee_binding"] = binding;
    }
    if let Some(funding) = s04_funding {
        identities["s04_funding"] = funding;
    }
    let draft = GenesisPlan::read(root, &identities, &nodes[..a7::MEMBERS]);
    let config = draft.config();
    let allocations = AllocationState::initialize(&config, &config).unwrap();
    let context = draft
        .plan
        .registration_context(&allocations, artifacts.identity(), policy().id().unwrap())
        .unwrap();
    for (i, signed) in draft.plan.registrations.iter().enumerate() {
        save(
            &root.join(format!("genesis-pop-request-{i}.json")),
            &genesis_pop_request(root, context, &signed.registration),
        );
    }
    save(&custody.join("public.json"), &identities);
}

fn finish_genesis(root: &Path) {
    let network = network(root);
    let identities = read(&root.join("fixture-custody/public.json"));
    let nodes = network["nodes"].as_array().unwrap();
    let selected = selection(root);
    assert_eq!(identities["owner_key_hex"], selected["owner_key_hex"]);
    assert_eq!(identities["network_id_hex"], selected["network_id_hex"]);
    let mut draft = GenesisPlan::read(root, &identities, &nodes[..a7::MEMBERS]);
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let proof = artifacts.identity();
    assert_eq!(identities["proof_profile_hex"], hex::encode(proof));
    let policy = policy();
    let policy_id = policy.id().unwrap();
    let config = draft.config();
    let allocations = AllocationState::initialize(&config, &config).unwrap();
    let context = draft
        .plan
        .registration_context(&allocations, proof, policy_id)
        .unwrap();
    let original_roles = identities["nodes"].as_array().unwrap();
    for (i, signed) in draft.plan.registrations.iter_mut().enumerate() {
        let r = &signed.registration;
        assert_eq!(
            original_roles[i]["native_public_key_hex"],
            nodes[i]["public_key_hex"]
        );
        assert_eq!(
            read(&root.join(format!("genesis-pop-request-{i}.json"))),
            genesis_pop_request(root, context, r)
        );
        let result = read(&root.join(format!("genesis-pop-{i}.json")));
        assert_eq!(result["schema"], genesis_pop_schema(root).1);
        assert_eq!(result["public_key_hex"], hex::encode(r.consensus));
        assert_eq!(result["context_hex"], hex::encode(context));
        let pop = fixed(&result["signature_hex"]);
        VerifyingKey::from_bytes(&r.consensus)
            .unwrap()
            .verify_strict(
                &r.pop_message(context).unwrap(),
                &Signature::from_bytes(&pop),
            )
            .unwrap();
        signed.consensus_pop = pop;
        signed.admin_signature = draft.operators[i]
            .sign(&r.admin_message(context).unwrap())
            .to_bytes();
    }
    draft
        .plan
        .registrations
        .sort_by_key(|signed| signed.registration.pool);
    let context = draft
        .plan
        .instruction_context(&allocations, proof, policy_id)
        .unwrap();
    let instruction = gp::Instruction {
        allocation: AllocationKey {
            asset: NATIVE,
            ordinal: 1,
        },
        revision: 1,
        legs: draft
            .plan
            .registrations
            .iter()
            .map(|signed| gp::Leg {
                pool: signed.registration.pool,
                amount: if is_membership(root) {
                    membership::ORIGINAL_BOND
                } else {
                    10
                },
                role: Role::SelfBond,
            })
            .collect(),
    };
    let draft_path = root.join("fixture-custody/nam-genesis.draft");
    let genesis_bytes = match fs::symlink_metadata(&draft_path) {
        Ok(_) => checked_genesis_draft(&draft_path, &draft, &instruction, proof, policy_id),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let evidence = gp::OwnerArtifacts::derive()
                .unwrap()
                .prove(draft.bond.field(), instruction.message(context).unwrap())
                .unwrap();
            draft.plan.instructions.push(gp::SignedInstruction {
                instruction,
                evidence,
            });
            let message = draft
                .plan
                .manifest_message(&allocations, proof, policy_id)
                .unwrap();
            draft.plan.finalizer_signature = draft.finalizer.sign(&message).to_bytes();
            let bytes = genesis::build_partitioned(
                &draft.config(),
                proof,
                policy_id,
                &draft.plan.encode().unwrap(),
            )
            .unwrap();
            put(&draft_path, &bytes);
            bytes
        }
        Err(error) => panic!("opening retained A7 genesis draft: {error}"),
    };
    finish_public(root, &draft, &identities, artifacts, &genesis_bytes, policy);
}

fn checked_genesis_draft(
    path: &Path,
    draft: &GenesisPlan,
    instruction: &gp::Instruction,
    proof: Id,
    policy: Id,
) -> Vec<u8> {
    // Require the same precise PoP-bearing plan and allocation before the
    // owning Ledger initializer authenticates the retained proof and artifact.
    let bytes = checked_file(path, genesis::MAX_ARTIFACT_BYTES);
    let mut reader = cec_core::wire::Reader::new(&bytes, genesis::MAX_ARTIFACT_BYTES).unwrap();
    assert_eq!(reader.take(5).unwrap(), b"NAMI2");
    for original in [&draft.bootstrap, &draft.registry, &draft.allocations] {
        assert_eq!(
            reader.bytes(genesis::MAX_ARTIFACT_BYTES).unwrap(),
            original.as_slice()
        );
    }
    assert_eq!(reader.fixed::<32>().unwrap(), proof);
    assert_eq!(reader.fixed::<32>().unwrap(), policy);
    let plan = gp::Plan::decode(reader.bytes(genesis::MAX_ARTIFACT_BYTES).unwrap()).unwrap();
    assert!(plan.config == draft.plan.config && plan.registrations == draft.plan.registrations);
    assert_eq!(plan.instructions.len(), 1);
    assert!(plan.instructions[0].instruction == *instruction);
    bytes
}

fn finish_public(
    root: &Path,
    draft: &GenesisPlan,
    identities: &Value,
    artifacts: Arc<Artifacts>,
    genesis_bytes: &[u8],
    policy: ResourcePolicy,
) {
    let genesis_trust = genesis::Trust {
        artifact: genesis::artifact_identity(genesis_bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let roles = identities["nodes"].as_array().unwrap();
    let members = roles[..a7::MEMBERS]
        .iter()
        .map(|role| {
            json!({
                "cec_public_key_hex": role["financial_public_key_hex"],
                "comet_public_key_hex": role["native_public_key_hex"],
                "transport_peer_id": role["transport_peer_id"],
            })
        })
        .collect::<Vec<_>>();
    let member_operator = is_membership(root).then(|| membership::operator(root));
    let mut descriptor = json!({
        "schema_version": descriptor_schema(root),
        "genesis_artifact": hex::encode(genesis_trust.artifact),
        "profile_id": hex::encode(genesis_trust.proof),
        "roster": members,
        "consensus_limits": {
            "max_transaction_bytes": integrated::MAX_TRANSACTION_BYTES,
            "max_frame_bytes": integrated::MAX_FRAME_BYTES,
            "max_checkpoint_bytes": integrated::MAX_CHECKPOINT_BYTES,
            "max_checkpoint_transactions": integrated::MAX_CHECKPOINT_TRANSACTIONS
        },
        "resource_policy": { "weights": policy.weights.terms(), "max_public_bytes": policy.max_public_bytes, "max_work": policy.max_work.to_string() },
        "staking": {
            "initial_height": 1, "protocol_minimum": MINIMUM, "trust_seconds": TRUST_SECONDS,
            "evidence_seconds": EVIDENCE_SECONDS, "unbonding_seconds": UNBONDING_SECONDS,
            "local_profile_hex": hex::encode(profile(root))
        }
    });
    if let Some(candidate) = synthetic_candidate(root) {
        let entrant = &roles[a8::FINANCIAL_SLOT];
        let successor = &roles[a8::ROLE_COUNT - 1];
        descriptor[candidate.membership_field()] = json!({
            "entrant_consensus_key_hex": entrant["native_public_key_hex"],
            "financial_key_hex": entrant["financial_public_key_hex"],
            "successor_consensus_key_hex": successor["native_public_key_hex"],
            "operator_key_hex": hex::encode(member_operator.as_ref().unwrap().verifying_key().to_bytes()),
        });
    }
    let descriptor = cec_core::cj::encode(&descriptor).unwrap();
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let staking_path = root.join("fixture-genesis-retained");
    match fs::symlink_metadata(&staking_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => directory(&staking_path),
        Ok(metadata) => {
            // A descriptor refusal can leave this scratch directory before
            // opening a PageStore. Resume only that empty original.
            assert!(metadata.is_dir());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o7777, 0o700);
            assert_eq!(staking_path.canonicalize().unwrap(), staking_path);
            assert!(fs::read_dir(&staking_path).unwrap().next().is_none());
        }
        Err(error) => panic!("opening A7 genesis scratch metadata: {error}"),
    }
    let ledger = Ledger::initialize_nam_retained(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        genesis_bytes,
        &trust,
        &staking_path,
    )
    .unwrap();
    let staking = ledger.staking().unwrap();
    assert_eq!(
        ledger.descriptor().dpos_b10_a7_live_local(),
        !is_membership(root)
    );
    assert_eq!(staking.config().epoch_blocks(), a7::EPOCH_BLOCKS);
    let powers = staking.authority_at(1).unwrap();
    assert_eq!(powers.len(), a7::MEMBERS);
    assert!(
        powers
            .iter()
            .all(|power| power.power == powers[0].power && power.power > 0)
    );

    if let Some(operator) = member_operator.as_ref() {
        membership::prepare_possession(root, &ledger, roles, operator);
    } else {
        prepare_original_controls(root, &ledger, &draft.operators[0]);
    }

    let opening = ledger.descriptor().nam_genesis().opening(0).unwrap();
    assert_eq!(opening.amount, 1000);
    assert_eq!(
        opening.owner.bytes(),
        fixed::<32>(&identities["owner_key_hex"])
    );
    let membership = ledger.tree().nam_witness(0).unwrap();
    let commitment = opening.commitment().unwrap();
    assert_eq!(membership.root(commitment).bytes(), ledger.root());
    put(
        &root.join("owner-genesis.opening"),
        &opening.encode().unwrap(),
    );
    save(
        &root.join("owner-genesis-membership.json"),
        &json!({
            "position": membership.position, "root_hex": hex::encode(ledger.root()),
            "commitment_hex": hex::encode(commitment.bytes()),
            "siblings_hex": membership.siblings.iter().map(|field| hex::encode(field.bytes())).collect::<Vec<_>>()
        }),
    );

    if is_s02(root) {
        let standard = [
            (4, "fee-payer-0", S02_PAYER_FUNDS),
            (5, "fee-payer-1", S02_PAYER_FUNDS),
            (6, "fee-target", S02_TARGET_FUNDS),
        ];
        let protected = S02_PROTECTED_NOTES
            .into_iter()
            .filter(|_| identities["protected_fee_binding"].is_object())
            .map(|(ordinal, label)| (ordinal, label, S02_PAYER_FUNDS));
        for (ordinal, label, expected) in standard.into_iter().chain(protected) {
            let genesis = ledger.descriptor().nam_genesis();
            let position = genesis
                .partition()
                .liquid_allocations()
                .iter()
                .position(|allocation| allocation.ordinal == ordinal)
                .unwrap();
            let opening = genesis.opening(position).unwrap();
            let membership = ledger.tree().nam_witness(position as u64).unwrap();
            assert_eq!(opening.amount, expected);
            let commitment = opening.commitment().unwrap();
            assert_eq!(membership.root(commitment).bytes(), ledger.root());
            put(
                &root.join(format!("{label}.opening")),
                &opening.encode().unwrap(),
            );
            save(
                &root.join(format!("{label}-membership.json")),
                &json!({
                    "position": membership.position, "root_hex": hex::encode(ledger.root()),
                    "commitment_hex": hex::encode(commitment.bytes()),
                    "siblings_hex": membership.siblings.iter().map(|field| hex::encode(field.bytes())).collect::<Vec<_>>()
                }),
            );
        }
        if let Some(funding) = identities.get("s04_funding") {
            let owner_key = FieldBytes::new(fixed(&identities["owner_key_hex"])).unwrap();
            let (payer, target) = fee_owners(&identities["fee_owners"], owner_key);
            let genesis = ledger.descriptor().nam_genesis();
            for (label, expected) in s04_allocations(
                funding,
                [owner_key, payer, target],
                identities["protected_fee_binding"].is_object(),
            ) {
                let position = genesis
                    .partition()
                    .liquid_allocations()
                    .iter()
                    .position(|allocation| allocation.ordinal == expected.ordinal)
                    .unwrap();
                let opening = genesis.opening(position).unwrap();
                assert!(opening.asset == expected.asset && opening.owner == expected.owner);
                assert_eq!(opening.amount, expected.amount);
                put(
                    &root.join(format!("{label}.opening")),
                    &opening.encode().unwrap(),
                );
            }
        }
    }
    let trust_json = json!({
        "schema": "cec-nam-initialization-trust-v1",
        "genesis_artifact": hex::encode(trust.genesis.artifact),
        "proof": hex::encode(trust.genesis.proof),
        "policy": hex::encode(trust.genesis.policy),
        "descriptor": hex::encode(trust.descriptor),
    });
    let profile_dir = root.join("profile");
    directory(&profile_dir);
    put(
        &profile_dir.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        &profile_dir.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        &profile_dir.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save(&profile_dir.join("initialization-trust.json"), &trust_json);
    let controls = ledger.descriptor().retirement_context(staking);
    let app_state = EngineAppState {
        network_descriptor: descriptor,
        nam_genesis: genesis_bytes.to_vec(),
        config_hash: ledger.context().config,
    };
    save(
        &root.join("public.json"),
        &json!({
            "schema": PUBLIC_SCHEMA,
            "profile": hex::encode(profile(root)),
            "block_interval_ms": a7::BLOCK_INTERVAL_MS,
            "epoch_blocks": a7::EPOCH_BLOCKS,
            "chain_id": ledger.chain_id(),
            "config_hash_hex": hex::encode(ledger.context().config),
            "app_hash_hex": hex::encode(ledger.state_hash()),
            "app_state": serde_json::from_slice::<Value>(&app_state.encode().unwrap()).unwrap(),
            "trust": {"artifact": trust_json["genesis_artifact"], "proof": trust_json["proof"],
                "policy": trust_json["policy"], "descriptor": trust_json["descriptor"]},
            "owner_key_hex": identities["owner_key_hex"],
            "nam_context_hex": hex::encode(ledger.descriptor().nam_context().identity()),
            "state_binding_hex": hex::encode(controls.state_binding),
            "powers": powers.iter().map(|p|json!({"pool_hex": hex::encode(p.pool), "consensus_hex": hex::encode(p.consensus), "power": p.power})).collect::<Vec<_>>(),
            "nodes": roles[..a7::MEMBERS].iter().map(|role| {
                let r = draft.plan.registrations.iter().find(|signed| hex::encode(signed.registration.consensus) == role["native_public_key_hex"]).unwrap();
                let mut row = role.clone();
                row["pool_hex"] = json!(hex::encode(r.registration.pool));
                row["operator_hex"] = json!(hex::encode(r.registration.operator));
                row
            }).collect::<Vec<_>>(),
            "permit_context": {
                "network_id_hex": identities["network_id_hex"],
                "genesis_hash_hex": hex::encode(ledger.genesis_hash()),
                "proof_profile_id_hex": hex::encode(ledger.descriptor().profile_id()),
                "genesis_artifact_hex": trust_json["genesis_artifact"],
                "resource_policy_id_hex": trust_json["policy"],
                "descriptor_id_hex": trust_json["descriptor"],
            }
        }),
    );
}

fn selection(root: &Path) -> Value {
    let selected = read(&root.join("selection.json"));
    let fields = cec_core::cj::exact_fields(
        &selected,
        &[
            "schema",
            "source_commit",
            "support_commit",
            "build_id",
            "network_id_hex",
            "owner_key_hex",
            "execution",
            "native_artifacts",
        ],
    )
    .unwrap();
    assert_eq!(
        fields["schema"],
        if is_s02(root) {
            "cec-dpos-s02-selection-v1"
        } else if is_s01(root) {
            "cec-dpos-s01-selection-v1"
        } else if is_membership(root) {
            "cec-b10-a8-selection-v1"
        } else {
            SELECTION_SCHEMA
        }
    );
    for name in ["source_commit", "support_commit"] {
        assert_ne!(fixed::<20>(&fields[name]), [0; 20]);
    }
    assert_ne!(fixed::<32>(&fields["build_id"]), [0; 32]);
    for name in ["network_id_hex", "owner_key_hex"] {
        assert_ne!(fixed::<32>(&fields[name]), [0; 32]);
    }
    let artifacts = cec_core::cj::exact_fields(
        &fields["native_artifacts"],
        &[
            "engine_sha256_hex",
            "guard_sha256_hex",
            "observer_sha256_hex",
            "node_sha256_hex",
        ],
    )
    .unwrap();
    for digest in artifacts.values() {
        assert_ne!(fixed::<32>(digest), [0; 32]);
    }
    let execution_fields: &[&str] = if synthetic_candidate(root).is_some() {
        &["min_free_bytes", "min_free_inodes"]
    } else {
        &[
            "not_before_unix",
            "expires_unix",
            "max_native_height",
            "max_fresh_work",
            "min_free_bytes",
            "min_free_inodes",
        ]
    };
    let execution = cec_core::cj::exact_fields(&fields["execution"], execution_fields).unwrap();
    assert!(
        execution
            .values()
            .all(|value| value.as_u64().is_some_and(|n| n > 0))
    );
    if synthetic_candidate(root).is_none() {
        assert!(
            execution["not_before_unix"].as_u64().unwrap()
                < execution["expires_unix"].as_u64().unwrap()
        );
    }
    selected
}

fn zero_fee_control(
    nam: &cec_nam::operation::Context,
    request: &ControlRequest,
    operator: &SigningKey,
) -> Candidate {
    let mut candidate = Candidate {
        body: Body {
            context: nam.clone(),
            root: FieldBytes::new([0; 32]).unwrap(),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            admission: AdmissionPolicy::NoExpiration,
            kind: Kind::DposAdmin {
                statement: request.encode().unwrap(),
            },
        },
        proof: vec![],
        signature: None,
    };
    candidate.signature = Some(
        operator
            .sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    candidate
}

fn prepare_original_controls(root: &Path, ledger: &Ledger, operator: &SigningKey) {
    let staking = ledger.staking().unwrap();
    let context = ledger.descriptor().retirement_context(staking);
    let nam = ledger.descriptor().nam_context();
    let pool = gp::stable_pool_id(context.network, operator.verifying_key().to_bytes());
    let original = staking.registration(pool).unwrap();
    let path = root.join("controls");
    directory(&path);
    let mut rows = Vec::new();
    for (name, sequence, action) in [
        ("pause", 1, ControlAction::Pause),
        ("return", 2, ControlAction::Return),
    ] {
        let request = ControlRequest {
            context,
            nam_context: nam.identity(),
            pool,
            request_id: random(),
            sequence,
            action,
        };
        let candidate = zero_fee_control(nam, &request, operator);
        request
            .verify_candidate(&candidate, context, Some(original), sequence)
            .unwrap();
        let bytes = candidate.encode().unwrap();
        put(&path.join(format!("{name}.candidate")), &bytes);
        rows.push(json!({ "name": name, "sequence": sequence,
            "pool_hex": hex::encode(pool), "identity_hex": hex::encode(candidate.identity().unwrap()),
            "sha256_hex": hex::encode(Sha256::digest(&bytes))
        }));
    }
    save(
        &path.join("public.json"),
        &json!({ "schema": "cec-b10-a7-control-fixtures-v1", "controls": rows }),
    );
}

fn endpoint(value: &Value) -> String {
    let raw = value.as_str().unwrap();
    let endpoint: SocketAddr = raw.parse().unwrap();
    assert!(endpoint.ip().is_loopback() && endpoint.port() != 0);
    assert_eq!(raw, endpoint.to_string());
    raw.to_owned()
}

fn check_engine_cadence(bytes: &[u8]) {
    let mut section = "";
    let mut cadence = std::collections::BTreeMap::new();
    for line in std::str::from_utf8(bytes).unwrap().lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
        {
            if matches!(section, "[consensus]" | "[storage]") {
                assert!(
                    cadence
                        .insert((section, key.trim()), value.trim())
                        .is_none()
                );
            }
        }
    }
    let interval = format!(r#""{}ms""#, a7::BLOCK_INTERVAL_MS);
    assert_eq!(
        cadence.get(&("[consensus]", "timeout_commit")),
        Some(&interval.as_str())
    );
    assert_eq!(
        cadence.get(&("[consensus]", "skip_timeout_commit")),
        Some(&"false")
    );
    assert_eq!(
        cadence.get(&("[consensus]", "create_empty_blocks")),
        Some(&"true")
    );
    assert_eq!(
        cadence.get(&("[consensus]", "create_empty_blocks_interval")),
        Some(&interval.as_str())
    );
    assert_eq!(
        cadence.get(&("[storage]", "discard_abci_responses")),
        Some(&"false")
    );
}

fn prepare_config(root: &Path) {
    let network = network(root);
    let selected = selection(root);
    let public = read(&root.join("public.json"));
    assert_eq!(public["schema"], PUBLIC_SCHEMA);
    assert_eq!(public["profile"], hex::encode(profile(root)));
    assert_eq!(public["epoch_blocks"], a7::EPOCH_BLOCKS);
    assert_eq!(public["block_interval_ms"], a7::BLOCK_INTERVAL_MS);
    assert_eq!(public["owner_key_hex"], selected["owner_key_hex"]);
    assert_eq!(
        public["permit_context"]["network_id_hex"],
        selected["network_id_hex"]
    );

    let genesis_bytes = checked_file(&root.join("engine-genesis.json"), 1024 * 1024);
    let genesis: Value = serde_json::from_slice(&genesis_bytes).unwrap();
    let genesis_sha = hex::encode(Sha256::digest(&genesis_bytes));
    assert_eq!(genesis["app_state"], public["app_state"]);
    let app_hash = genesis["app_hash"].as_str().unwrap();
    assert_eq!(app_hash.to_ascii_lowercase(), public["app_hash_hex"]);
    assert_eq!(genesis["chain_id"], public["chain_id"]);
    assert_eq!(genesis["initial_height"], "1");
    assert_eq!(
        genesis["consensus_params"]["evidence"]["max_age_duration"],
        (EVIDENCE_SECONDS * 1_000_000_000).to_string()
    );
    let engine_powers = genesis["validators"].as_array().unwrap();
    assert_eq!(engine_powers.len(), a7::MEMBERS);

    let mut addresses = std::collections::BTreeSet::<String>::new();
    let nodes = network["nodes"].as_array().unwrap();
    let identities = read(&root.join("fixture-custody/public.json"));
    let local_nodes = nodes.iter().enumerate().map(|(i,n)| {
        let role = &identities["nodes"][i];
        assert_eq!(role["native_public_key_hex"], n["public_key_hex"]);
        let home = role_home(root, i).join("engine/config");
        let actual = read_selected_file(&home.join("genesis.json"), 1024 * 1024, false);
        assert_eq!(actual, genesis_bytes);
        let engine_config = home.join("config.toml");
        let config_bytes = read_selected_file(&engine_config, 1024 * 1024, false);
        check_engine_cadence(&config_bytes);
        let rpc = endpoint(&json!(n["rpc"].as_str().unwrap().strip_prefix("http://").unwrap()));
        let (abci, api, p2p, financial) = (endpoint(&n["abci"]), endpoint(&n["api"]), endpoint(&n["p2p"]), endpoint(&n["financial"]));
        for address in [&rpc, &abci, &api, &p2p, &financial] {
            assert!(addresses.insert(address.clone()));
        }
        let transport_port = financial.strip_prefix("127.0.0.1:").unwrap();
        let native = engine_powers.iter().find(|row| row["pub_key"] == n["pub_key"]);
        if i < a7::MEMBERS {
            let power = public["powers"].as_array().unwrap().iter().find(|row| row["consensus_hex"] == n["public_key_hex"]).unwrap();
            let native = native.unwrap();
            assert_eq!(native["power"], power["power"].as_u64().unwrap().to_string());
            let key: Id = fixed(&n["public_key_hex"]);
            let expected_address = hex::encode_upper(&Sha256::digest(key)[..20]);
            assert_eq!(native["address"], expected_address);
        } else {
            assert!(native.is_none());
        }
        json!({
            "cec_public_key_hex": role["financial_public_key_hex"], "comet_public_key_hex": role["native_public_key_hex"],
            "transport_peer_id": role["transport_peer_id"], "engine_node_id": n["node_id"],
            "api_address":api, "abci_address":abci, "engine_rpc":rpc, "engine_p2p_address":p2p,
            "transport_address":format!("/ip4/127.0.0.1/tcp/{transport_port}"),
            "engine_config_path":engine_config, "engine_config_sha256_hex":hex::encode(Sha256::digest(config_bytes)),
        })
    }).collect::<Vec<_>>();
    let mut permit = public["permit_context"].clone();
    permit["schema_version"] = json!(authorization_schema(root));
    permit["capability"] = json!(a7::CAPABILITY);
    permit["run_id"] = network["run_id"].clone();
    permit["run_root"] = json!(root);
    permit["source_commit"] = selected["source_commit"].clone();
    permit["owner_root"] = json!(root.join("owner/account"));
    permit["owner_key_hex"] = public["owner_key_hex"].clone();
    permit["execution"] = selected["execution"].clone();
    permit["native_artifacts"] = selected["native_artifacts"].clone();
    permit["config_hash_hex"] = public["config_hash_hex"].clone();
    permit["engine_genesis_sha256_hex"] = json!(genesis_sha);
    permit["local_profile_hex"] = public["profile"].clone();
    permit["nodes"] = json!(local_nodes);
    if is_s02(root)
        && let Some(binding) = identities.get("protected_fee_binding")
    {
        cec_core::pndr_dpos_s02_binding::verify(binding, root, fixed(&permit["owner_key_hex"]))
            .unwrap();
        permit["pndr_binding"] = binding.clone();
    }
    save(&root.join("authorization.json"), &permit);

    let routes = local_nodes
        .iter()
        .map(|node| {
            json!({
                "peer_id": node["transport_peer_id"], "address": node["transport_address"],
            })
        })
        .collect::<Vec<_>>();
    for (i, node) in local_nodes.iter().enumerate() {
        let writer_slot = if is_membership(root) {
            i.min(a8::FINANCIAL_SLOT)
        } else {
            i
        };
        let writer = config(root, writer_slot);
        let home = role_home(root, i);
        let sources = local_nodes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != i)
            .map(|(_, peer)| {
                json!({
                    "node_id": peer["engine_node_id"], "rpc": peer["engine_rpc"],
                })
            })
            .collect::<Vec<_>>();
        save(
            &home.join("node.json"),
            &json!({
                "schema": "cec-node-config-v1",
                "pndr_local_authorization": root.join("authorization.json"),
                "engine_genesis":home.join("engine/config/genesis.json"),
                "engine_genesis_sha256_hex":genesis_sha, "config_hash_hex":public["config_hash_hex"],
                "native_observer":root.join("bin/helper"), "profile_dir":root.join("profile"),
                "database":writer.database, "identity":writer.identity, "transport_key":home.join("transport.key"),
                "metrics_token":home.join("metrics.token"), "abci_address": node["abci_address"],
                "api_address":node["api_address"], "engine_rpc":node["engine_rpc"], "engine_node_id":node["engine_node_id"],
                "anchor_sync":{"run_id":network["run_id"], "guard_directory":home.join("guard"), "sources":sources},
                "routes":routes, "verification_workers":1, "proof_threads":1, "collector_workers":1,
                // The fixed transport derives both its connection and shared
                // inbound/outbound request budgets from max_pending. Budget
                // two per selected identity so a retained lookup cannot occupy
                // the only connections to the current financial committee.
                "max_pending":2 * local_nodes.len(), "max_per_peer":2, "request_timeout_ms":30_000,
                "minimum_free_disk_bytes":selected["execution"]["min_free_bytes"],
            }),
        );
    }
}

fn checked_launch_genesis(root: &Path) -> ApplicationGenesis {
    let public = read(&root.join("public.json"));
    assert_eq!(public["schema"], PUBLIC_SCHEMA);
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let authorization = checked_file(&root.join("authorization.json"), 1024 * 1024);
    let permit: Value = serde_json::from_slice(&authorization).unwrap();
    let engine_rpc = format!(
        "http://{}",
        permit["nodes"][0]["engine_rpc"].as_str().unwrap()
    );
    let load = if is_s02(root) {
        ApplicationGenesis::load_dpos_s02_candidate_with_cancel
    } else if is_s01(root) {
        ApplicationGenesis::load_dpos_s01_candidate_with_cancel
    } else if is_membership(root) {
        ApplicationGenesis::load_dpos_b10_a8_live_local_with_cancel
    } else {
        ApplicationGenesis::load_dpos_b10_a7_live_local_with_cancel
    };
    let genesis = load(
        &root.join("bin/helper"),
        &root.join("v0/engine/config/genesis.json"),
        &engine_rpc,
        fixed(&permit["engine_genesis_sha256_hex"]),
        fixed(&permit["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
        &authorization,
        root,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + PUBLIC_NATIVE_WAIT,
    )
    .unwrap();
    assert_eq!(genesis.ledger().height(), 0);
    assert_eq!(
        genesis.ledger().state_hash(),
        fixed(&public["app_hash_hex"])
    );
    genesis
}

fn init_writers(root: &Path) {
    let genesis = checked_launch_genesis(root);
    let ledger = genesis.ledger();
    let resources = WriterResourceLimits {
        proof_workers: 1,
        queued_verifications: 2,
        ..Default::default()
    };
    let identities = ledger
        .descriptor()
        .members()
        .iter()
        .enumerate()
        .map(|(i, member)| {
            let config = config(root, i);
            assert!(!config.database.exists());
            let identity = ProvisionedIdentity::open_unbound(&config.identity).unwrap();
            assert_eq!(identity.public_key(), member.cec_public_key);
            (config, identity)
        })
        .collect::<Vec<_>>();
    for (config, identity) in identities {
        let writer =
            DurableWriter::create_nam_with_limits(config, identity, ledger.clone(), resources)
                .unwrap();
        let head = writer.committed_head().unwrap();
        assert_eq!(head.height, 0);
        assert_eq!(head.state_hash, ledger.state_hash());
        assert!(writer.pending_votes().unwrap().is_empty());
    }
    save(
        &root.join("initialized-writers.json"),
        &json!({
            "schema": "cec-b10-a7-genesis-writers-v1",
            "height": 0, "writer_count": a7::MEMBERS, "native_blocks": 0, "pending_financial_votes": 0,
            "app_hash_hex": hex::encode(ledger.state_hash()),
        }),
    );
}

// These constructors prepare candidate bytes only. Fifth-writer admission
// remains a separate authenticated enrollment and handover.
fn fifth_pop(root: &Path) {
    let selected = read(&root.join("fifth-native.json"));
    assert_eq!(selected["schema"], "cec-b10-a7-fifth-native-v1");
    let consensus: Id = fixed(&selected["public_key_hex"]);
    let financial_owner = FieldBytes::new(fixed(&selected["financial_owner_hex"])).unwrap();
    let genesis = checked_launch_genesis(root);
    let ledger = genesis.ledger();
    assert!(
        ledger.descriptor().members().iter().all(
            |member| member.comet_public_key != consensus && member.cec_public_key != consensus
        )
    );
    let operator = SigningKey::from_bytes(&random());
    let operator_key = operator.verifying_key().to_bytes();
    let nam = ledger.descriptor().nam_context();
    let context = ledger
        .descriptor()
        .retirement_context(ledger.staking().unwrap());
    let pool = gp::stable_pool_id(context.network, operator_key);
    let registration = gp::Registration {
        pool,
        operator: operator_key,
        consensus,
        financial_owner,
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: MINIMUM,
        metadata: "A7 isolated fifth pool".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let pending = ControlRequest {
        context,
        nam_context: nam.identity(),
        pool,
        request_id: random(),
        sequence: 1,
        action: ControlAction::Register {
            registration: registration.clone(),
            consensus_pop: [0; 64],
        },
    };
    let bytes = pending.encode().unwrap();
    put(
        &root.join("fixture-custody/fifth-operator.key"),
        &operator.to_bytes(),
    );
    put(&root.join("fixture-custody/fifth-register.request"), &bytes);
    let mut pop = request(nam.identity(), &registration);
    pop["schema"] = json!("cec-dpos-b03-live-key-possession-v1");
    pop["continuity_hex"] = json!(hex::encode(&bytes[..bytes.len() - 64]));
    save(&root.join("controls/fifth-pop-request.json"), &pop);
}

fn fifth_controls(root: &Path) {
    let genesis = checked_launch_genesis(root);
    let ledger = genesis.ledger();
    let nam = ledger.descriptor().nam_context();
    let context = ledger
        .descriptor()
        .retirement_context(ledger.staking().unwrap());
    let operator = SigningKey::from_bytes(
        &checked_file(&root.join("fixture-custody/fifth-operator.key"), 32)
            .try_into()
            .unwrap(),
    );
    let mut register = ControlRequest::decode(&checked_file(
        &root.join("fixture-custody/fifth-register.request"),
        4096,
    ))
    .unwrap();
    assert_eq!(register.context, context);
    assert_eq!(register.nam_context, nam.identity());
    let message = register.registration_pop_message().unwrap();
    let registration = match &mut register.action {
        ControlAction::Register {
            registration,
            consensus_pop,
        } => {
            let result = read(&root.join("controls/fifth-pop-result.json"));
            assert_eq!(
                result["schema"],
                "cec-dpos-b03-live-key-possession-result-v1"
            );
            assert_eq!(result["context_hex"], hex::encode(nam.identity()));
            assert_eq!(
                result["public_key_hex"],
                hex::encode(registration.consensus)
            );
            assert_eq!(operator.verifying_key().to_bytes(), registration.operator);
            let pop = fixed(&result["signature_hex"]);
            VerifyingKey::from_bytes(&registration.consensus)
                .unwrap()
                .verify_strict(&message, &Signature::from_bytes(&pop))
                .unwrap();
            *consensus_pop = pop;
            registration.clone()
        }
        _ => panic!("expected exact fifth registration"),
    };
    let identity = config(root, a7::MEMBERS).identity;
    directory(identity.parent().unwrap());
    let identity = ProvisionedIdentity::provision(&identity).unwrap();
    let mut enroll = ControlRequest {
        context,
        nam_context: nam.identity(),
        pool: register.pool,
        request_id: random(),
        sequence: 2,
        action: ControlAction::FinancialEnroll {
            financial_key: identity.public_key(),
            possession: [0; 64],
        },
    };
    let proof = identity.prove_financial_enrollment(&enroll).unwrap();
    if let ControlAction::FinancialEnroll { possession, .. } = &mut enroll.action {
        *possession = proof;
    }
    let mut rows = Vec::new();
    for (name, request, origin) in [
        ("register", register, None),
        ("enroll", enroll, Some(&registration)),
    ] {
        let candidate = zero_fee_control(nam, &request, &operator);
        request
            .verify_candidate(&candidate, context, origin, request.sequence)
            .unwrap();
        let bytes = candidate.encode().unwrap();
        put(
            &root.join(format!("controls/fifth-{name}.candidate")),
            &bytes,
        );
        rows.push(
            json!({ "name": name, "identity_hex": hex::encode(candidate.identity().unwrap()),
            "sha256_hex": hex::encode(Sha256::digest(&bytes)) }),
        );
    }
    save(
        &root.join("controls/fifth-public.json"),
        &json!({
            "schema": "cec-b10-a7-fifth-controls-v1",
            "pool_hex": hex::encode(registration.pool),
            "operator_hex": hex::encode(registration.operator),
            "native_public_key_hex":hex::encode(registration.consensus),
            "financial_public_key_hex":hex::encode(identity.public_key()),
            "controls":rows,
        }),
    );
}

fn reply(path: &Path, limit: usize) -> Value {
    let value: Value = serde_json::from_slice(&checked_file(path, limit)).unwrap();
    if value.get("ok").is_none() {
        value
    } else {
        assert_eq!(value["ok"], true);
        value["data"].clone()
    }
}

fn compose_handover(root: &Path, phase: &str) {
    let path = PathBuf::from(std::env::var_os("CEC_B10_A7_HANDOVER").unwrap());
    assert_eq!(path.canonicalize().unwrap(), path);
    assert_eq!(path.parent(), Some(root.join("collections").as_path()));
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o7777, 0o700);

    let permit = read(&root.join("authorization.json"));
    assert_eq!(permit["schema_version"], authorization_schema(root));
    assert_eq!(permit["local_profile_hex"], hex::encode(profile(root)));
    assert_eq!(permit["run_root"], root.to_str().unwrap());
    let capacity = Capacity::DposB03Local;
    let view = reply(&path.join("transition.json"), 64 * 1024);
    let raw = b64(&view["transition_b64"], capacity.max_transition_bytes());
    let transition = Transition::decode_with_capacity(&raw, capacity).unwrap();
    assert_eq!(transition.encode_with_capacity(capacity).unwrap(), raw);
    assert_eq!(transition.context.network, fixed(&permit["network_id_hex"]));
    assert_eq!(transition.context.config, fixed(&permit["config_hash_hex"]));
    assert_eq!(
        transition.context.profile,
        fixed(&permit["proof_profile_id_hex"])
    );
    let id = hex::encode(transition.id_with_capacity(capacity).unwrap());
    assert_eq!(view["transition_id_hex"], id);
    assert_eq!(
        view["old_authority_hex"],
        hex::encode(transition.old.tag.encode())
    );
    assert_eq!(
        view["target_authority_hex"],
        hex::encode(transition.target.tag.encode())
    );

    // Stable positions are original financial keys. The old signers supply
    // reports and the separately selected target signers acknowledge.
    let expected = permit["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .take(if is_membership(root) {
            a8::FINANCIAL_SLOT + 1
        } else {
            a7::MEMBERS
        })
        .map(|node| fixed::<32>(&node["cec_public_key_hex"]))
        .collect::<Vec<_>>();
    for snapshot in [&transition.old, &transition.target] {
        assert!(snapshot.members.len() >= a7::MEMBERS && snapshot.members.len() <= expected.len());
        assert!(
            snapshot
                .members
                .iter()
                .map(|member| member.0)
                .eq(expected[..snapshot.members.len()].iter().copied())
        );
    }
    let old = transition.old.active_signers().collect::<Vec<_>>();
    let target = transition.target.active_signers().collect::<Vec<_>>();
    let mut summary = json!({
        "schema": "cec-b10-a7-financial-handover-fixture-v1",
        "transition_id_hex":id, "old_slots":old, "target_slots":target,
        "old_effective_height":transition.old.tag.effective_height,
        "target_effective_height":transition.target.tag.effective_height,
    });
    match phase {
        "handover-view" => save(&path.join("handover-view.json"), &summary),
        "handover-manifest" => {
            let reports = old
                .iter()
                .map(|slot| {
                    let value = reply(
                        &path.join(format!("report-{slot}.json")),
                        capacity.max_report_bytes().div_ceil(3) * 4 + 65536,
                    );
                    let report = Report::decode_with_capacity(
                        &b64(&value["report_b64"], capacity.max_report_bytes()),
                        capacity,
                    )
                    .unwrap();
                    assert_eq!(report.signer, *slot);
                    assert_eq!(report.transition, transition);
                    report
                })
                .collect::<Vec<_>>();
            let manifest = Manifest { reports };
            let bytes = manifest.encode_with_capacity(capacity).unwrap();
            assert_eq!(
                Manifest::decode_with_capacity(&bytes, capacity).unwrap(),
                manifest
            );
            let root = hex::encode(manifest.root_with_capacity(capacity).unwrap());
            summary["manifest_root_hex"] = json!(root);
            summary["manifest_sha256"] = json!(hex::encode(Sha256::digest(&bytes)));
            put(&path.join("manifest.bin"), &bytes);
            save(&path.join("manifest.json"), &summary);
        }
        "handover-completion" => {
            let manifest = Manifest::decode_with_capacity(
                &checked_file(&path.join("manifest.bin"), capacity.max_manifest_bytes()),
                capacity,
            )
            .unwrap();
            assert_eq!(manifest.transition().unwrap(), &transition);
            let root = manifest.root_with_capacity(capacity).unwrap();
            let acks = target
                .iter()
                .map(|slot| {
                    let value = reply(
                        &path.join(format!("ack-{slot}.json")),
                        capacity.max_ack_bytes().div_ceil(3) * 4 + 65536,
                    );
                    assert_eq!(value["installed_root_hex"], hex::encode(root));
                    let ack = InstallAck::decode_with_capacity(
                        &b64(&value["ack_b64"], capacity.max_ack_bytes()),
                        capacity,
                    )
                    .unwrap();
                    assert_eq!(ack.signer, *slot);
                    assert_eq!(ack.transition, transition);
                    assert_eq!(ack.manifest_root, root);
                    ack
                })
                .collect::<Vec<_>>();
            let completion = Completion { manifest, acks };
            let bytes = completion.encode_with_capacity(capacity).unwrap();
            assert_eq!(
                Completion::decode_with_capacity(&bytes, capacity).unwrap(),
                completion
            );
            summary["manifest_root_hex"] = json!(hex::encode(root));
            summary["completion_sha256"] = json!(hex::encode(Sha256::digest(&bytes)));
            put(&path.join("completion.bin"), &bytes);
            save(&path.join("completion.json"), &summary);
        }
        _ => unreachable!(),
    }
}

#[test]
#[ignore = "selected A7, A8 and synthetic candidate launcher phases only"]
fn phase() {
    let root = PathBuf::from(std::env::var_os("CEC_B10_A7_ROOT").unwrap());
    assert!(
        a7::checked_run_root(&root)
            || a8::checked_run_root(&root)
            || s01::checked_run_root(&root)
            || s02::checked_run_root(&root)
    );
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o7777, 0o700);
    match std::env::var("CEC_B10_A7_PHASE").unwrap().as_str() {
        "init" => initialize(&root),
        "finish-genesis" => finish_genesis(&root),
        "prepare-config" => prepare_config(&root),
        "init-writers" => init_writers(&root),
        "membership-controls" if is_membership(&root) => membership::controls(&root),
        "membership-bond" if is_membership(&root) => membership::self_bond(&root),
        "fifth-pop" if !is_membership(&root) => fifth_pop(&root),
        "fifth-controls" if !is_membership(&root) => fifth_controls(&root),
        step @ ("handover-view" | "handover-manifest" | "handover-completion") => {
            compose_handover(&root, step)
        }
        _ => panic!("unsupported A7 fixture phase"),
    }
}
