//! Fresh isolated I5 and fixed-four DPoS genesis composition. Existing owner identities/proofs and
//! the current authenticated initializer retain all monetary authority.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[path = "wallet_w03_fixture.rs"]
pub(crate) mod w03_fixture;

use crate::pndr_owner_setup as setup;
use cec_nam::{
    genesis, genesis_partition as gp,
    note::{FieldBytes, NATIVE},
    proof::Artifacts,
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[path = "dpos_p5_fixture.rs"]
mod p5_fixture;

const ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r3-01";
/// Fresh S18's separate native fee stock; never drawn from swap actor notes.
pub const S18_DPOS_FEE_ORDINAL: u32 = 10;
pub const S18_DPOS_FEE_ATOMS: u64 = 1000;
/// Validator3 has 100% commission, so one whole-atom exit changes backing power.
pub const S18_DPOS_EXIT_ATOMS: u64 = 1;
type Check<T> = Result<T, String>;
fn ck<T, E>(value: Result<T, E>, code: &str) -> Check<T> {
    value.map_err(|_| code.to_owned())
}
fn need(value: bool, code: &str) -> Check<()> {
    if value { Ok(()) } else { Err(code.to_owned()) }
}

fn s08_genesis_seed(path: &Path, purpose: &str) -> Check<Zeroizing<[u8; 32]>> {
    let directory = path.parent().ok_or("S08_GENESIS_CUSTODY")?;
    ck(
        crate::protected_worker::require_tmpfs(directory),
        "S08_GENESIS_TMPFS",
    )?;
    need(
        path.is_absolute() && path.canonicalize().ok().as_deref() == Some(path),
        "S08_GENESIS_CUSTODY",
    )?;
    let seed = ck(setup::read(path, 32), "S08_GENESIS_CUSTODY")?;
    need(seed.len() == 32, "S08_GENESIS_SEED_LENGTH")?;
    let mut digest = Sha256::new();
    digest.update(b"CEC-WALLET-W04-W05-S08-SYNTHETIC-GENESIS-v1\0");
    digest.update(purpose.as_bytes());
    digest.update(&*seed);
    Ok(Zeroizing::new(digest.finalize().into()))
}

#[cfg(all(test, feature = "wallet-accounts-candidate", target_os = "linux"))]
pub(crate) fn s08_admission_key(path: &Path) -> Check<[u8; 32]> {
    let seed = s08_genesis_seed(path, "admission")?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

fn selected_s08_genesis_seed(purpose: &str) -> Check<Zeroizing<[u8; 32]>> {
    let path = std::env::var_os("CEC_W04_W05_S08_GENESIS_SEED")
        .map(PathBuf::from)
        .ok_or("S08_GENESIS_CUSTODY")?;
    need(path.starts_with("/dev/shm"), "S08_GENESIS_CUSTODY")?;
    s08_genesis_seed(&path, purpose)
}
fn id(value: &str) -> Check<[u8; 32]> {
    let bytes = ck(hex::decode(value), "DPOS_GENESIS_HEX")?;
    need(hex::encode(&bytes) == value, "DPOS_GENESIS_HEX")?;
    ck(bytes.try_into(), "DPOS_GENESIS_ID")
}
fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Check<T> {
    let bytes = ck(setup::read(path, 4 * 1024 * 1024), "DPOS_GENESIS_READ")?;
    ck(serde_json::from_slice(&bytes), "DPOS_GENESIS_INPUT")
}
fn save(path: &Path, value: &impl Serialize) -> Check<()> {
    let bytes = ck(serde_json::to_vec(value), "DPOS_GENESIS_ENCODING")?;
    ck(setup::write_new(path, &bytes), "DPOS_GENESIS_WRITE")
}
fn root() -> Check<PathBuf> {
    let root = PathBuf::from(ROOT);
    ck(setup::private_directory(&root), "DPOS_GENESIS_PRIVATE_ROOT")?;
    Ok(root)
}
fn authority(root: &Path, purpose: &str) -> Check<SigningKey> {
    need(
        ["admission", "operator", "finalizer"].contains(&purpose),
        "DPOS_GENESIS_KEY_PURPOSE",
    )?;
    let master = ck(
        setup::read(&root.join("w/p/setup-secrets"), 224),
        "DPOS_GENESIS_SETUP_SECRET",
    )?;
    need(master.len() == 224, "DPOS_GENESIS_SETUP_LENGTH")?;
    let mut h = Sha256::new();
    h.update(b"CEC-DPOS-I5-FRESH-GENESIS-KEY-v1\0");
    h.update(purpose.as_bytes());
    h.update(&master[..96]);
    let seed = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
    Ok(SigningKey::from_bytes(&seed))
}
fn directory(path: &Path) -> Check<()> {
    if path.exists() {
        ck(setup::private_directory(path), "DPOS_GENESIS_PRIVATE_DIR")
    } else {
        ck(setup::new_directory(path), "DPOS_GENESIS_NEW_DIR")
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityInput {
    schema: String,
    root: PathBuf,
}
fn identities(input: &Path, output: &Path) -> Check<Value> {
    let request: IdentityInput = read(input)?;
    let root = root()?;
    need(
        request.schema == "cec-dpos-i5-identity-v1" && request.root == root,
        "DPOS_GENESIS_IDENTITY_SCOPE",
    )?;
    directory(&root.join("w"))?;
    let mut owners = BTreeMap::new();
    for (name, label) in [
        ("p", "alice"),
        ("q", "bob"),
        ("r", "carol"),
        ("reserve", "reserve"),
    ] {
        let path = root.join("w").join(name);
        directory(&path)?;
        need(
            !path.join("setup-command").exists(),
            "DPOS_GENESIS_PRE_ENROLLMENT_ONLY",
        )?;
        owners.insert(
            label.to_owned(),
            hex::encode(ck(
                setup::prepare_wallet_identity(&path),
                "DPOS_GENESIS_OWNER_IDENTITY",
            )?),
        );
    }
    let result = json!({"schema":"cec-dpos-i5-identities-v1","owners":owners,
        "admission_key_hex":hex::encode(authority(&root,"admission")?.verifying_key().to_bytes())});
    save(output, &result)?;
    Ok(result)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    pool_hex: String,
    operator_hex: String,
    consensus_hex: String,
    financial_owner_hex: String,
    initial_commission: u32,
    commission: u32,
    maximum_commission: u32,
    self_bond_minimum: u64,
    metadata: String,
    sequence: u32,
    paused: bool,
    retired: bool,
}
impl Registration {
    fn native(&self) -> Check<gp::Registration> {
        Ok(gp::Registration {
            pool: id(&self.pool_hex)?,
            operator: id(&self.operator_hex)?,
            consensus: id(&self.consensus_hex)?,
            financial_owner: ck(
                FieldBytes::new(id(&self.financial_owner_hex)?),
                "DPOS_GENESIS_OWNER_FIELD",
            )?,
            initial_commission: self.initial_commission,
            commission: self.commission,
            maximum_commission: self.maximum_commission,
            self_bond_minimum: self.self_bond_minimum,
            metadata: self.metadata.clone(),
            sequence: self.sequence,
            paused: self.paused,
            retired: self.retired,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    schema: String,
    bootstrap_hex: String,
    registry_hex: String,
    allocations_hex: String,
    proof_hex: String,
    policy_hex: String,
    registration_context_hex: String,
    registration: Registration,
    protocol_minimum: u64,
}
fn genesis_plan(prepared: &Prepared, finalizer: [u8; 32]) -> Check<gp::Plan> {
    let bootstrap = ck(
        Bootstrap::decode(&ck(
            hex::decode(&prepared.bootstrap_hex),
            "DPOS_GENESIS_HEX",
        )?),
        "DPOS_GENESIS_BOOTSTRAP",
    )?;
    let network = bootstrap.network;
    Ok(gp::Plan {
        config: gp::Config {
            network,
            campaign: cec_nam::digest(b"CEC/DPoS/I5/campaign", &[&network]),
            rules: cec_nam::digest(b"CEC/DPoS/I5/rules", &[&network]),
            cutoff_policy: cec_nam::digest(b"CEC/DPoS/I5/cutoff", &[&network]),
            finalizer,
            protocol_self_bond_minimum: prepared.protocol_minimum,
            schedule: gp::Schedule {
                origin_height: 0,
                interval_blocks: 1_000_000,
            },
            classes: vec![
                gp::AllocationClass::PublicRecipient,
                gp::AllocationClass::PublicInventory,
                gp::AllocationClass::PeerLync,
                gp::AllocationClass::PublicRecipient,
                gp::AllocationClass::Token,
                gp::AllocationClass::Token,
                gp::AllocationClass::Token,
                gp::AllocationClass::Token,
                gp::AllocationClass::Token,
            ],
        },
        registrations: vec![gp::SignedRegistration {
            registration: prepared.registration.native()?,
            admin_signature: [0; 64],
            consensus_pop: [0; 64],
        }],
        instructions: vec![],
        finalizer_signature: [0; 64],
    })
}
fn prepare(input: &Path, output: &Path) -> Check<Value> {
    let request: Value = read(input)?;
    let root = root()?;
    let native = root.join("native");
    need(
        request["schema"] == "cec-lab-generation-request-v0"
            && request["run_directory"].as_str() == native.to_str()
            && input == native.join("generation-request.json")
            && output == native.join("dpos-genesis-prepared.json"),
        "DPOS_GENESIS_REQUEST_SCOPE",
    )?;
    let plan = &request["plan"];
    let selected = &plan["dpos_i5"];
    need(
        plan["validator_count"].as_u64() == Some(1)
            && request["validators"]
                .as_array()
                .is_some_and(|v| v.len() == 1)
            && selected["initial_height"].as_u64() == Some(1),
        "DPOS_GENESIS_TOPOLOGY",
    )?;
    let minimum = selected["protocol_minimum"]
        .as_u64()
        .ok_or("DPOS_GENESIS_MINIMUM")?;
    let profile = ck(Artifacts::derive(), "DPOS_GENESIS_PROFILE")?;
    let policy = cec_nam::fees::ResourcePolicy {
        weights: cec_nam::fees::ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: plan["consensus_limits"]["max_checkpoint_bytes"]
            .as_u64()
            .ok_or("DPOS_GENESIS_LIMIT")?,
        max_work: 2_000_000,
    };
    let admission = authority(&root, "admission")?.verifying_key().to_bytes();
    need(
        plan["nam_admission_key_hex"].as_str() == Some(hex::encode(admission).as_str()),
        "DPOS_GENESIS_ADMISSION",
    )?;
    let mut network = [0; 32];
    OsRng.fill_bytes(&mut network);
    let bootstrap = ck(
        Bootstrap {
            network,
            native_precision: 0,
            admission_key: admission,
        }
        .encode(),
        "DPOS_GENESIS_BOOTSTRAP",
    )?;
    let native_supply = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let tokens = [
        TokenRecord {
            asset: [1; 32],
            precision: 0,
            issuer: admission,
            policy: SupplyPolicy::LifetimeCap(2000),
            lifetime_issued: 1400,
            burned: 0,
            authority_nonce: 0,
        },
        TokenRecord {
            asset: [2; 32],
            precision: 0,
            issuer: admission,
            policy: SupplyPolicy::IssuerManaged,
            lifetime_issued: 1800,
            burned: 0,
            authority_nonce: 0,
        },
    ];
    let owner = |label: &str| -> Check<FieldBytes> {
        ck(
            FieldBytes::new(id(plan["nam_owners"][label]
                .as_str()
                .ok_or("DPOS_GENESIS_OWNER")?)?),
            "DPOS_GENESIS_OWNER",
        )
    };
    let alice = owner("alice")?;
    let bob = owner("bob")?;
    let carol = owner("carol")?;
    let reserve = owner("reserve")?;
    let allocations = [
        (NATIVE, 0, 100_000_000_000_000, alice),
        (NATIVE, 1, 49_000_000_000_000, reserve),
        (NATIVE, 2, 50_000_000_000_000, bob),
        (NATIVE, 3, 1_000_000_000_000, carol),
        ([1; 32], 0, 700, alice),
        ([1; 32], 1, 300, reserve),
        ([1; 32], 2, 400, reserve),
        ([2; 32], 0, 900, alice),
        ([2; 32], 1, 900, reserve),
    ]
    .map(|(asset, ordinal, amount, owner)| Allocation {
        asset,
        ordinal,
        amount,
        owner,
    });
    let registry = ck(
        supply::encode_registry(&native_supply, &tokens),
        "DPOS_GENESIS_REGISTRY",
    )?;
    let allocations = ck(
        supply::encode_allocations(&allocations),
        "DPOS_GENESIS_ALLOCATIONS",
    )?;
    let config = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    let state = ck(
        AllocationState::initialize(&config, &config),
        "DPOS_GENESIS_DECLARATIONS",
    )?;
    let operator = authority(&root, "operator")?;
    let finalizer = authority(&root, "finalizer")?;
    let consensus = request["validators"][0]["comet_public_key_hex"]
        .as_str()
        .ok_or("DPOS_GENESIS_NATIVE_KEY")?;
    let mut prepared = Prepared {
        schema: "cec-dpos-i5-genesis-prepared-v1".into(),
        bootstrap_hex: hex::encode(bootstrap),
        registry_hex: hex::encode(registry),
        allocations_hex: hex::encode(allocations),
        proof_hex: hex::encode(profile.identity()),
        policy_hex: hex::encode(ck(policy.id(), "DPOS_GENESIS_POLICY")?),
        registration_context_hex: String::new(),
        protocol_minimum: minimum,
        registration: Registration {
            pool_hex: hex::encode(gp::stable_pool_id(
                network,
                operator.verifying_key().to_bytes(),
            )),
            operator_hex: hex::encode(operator.verifying_key().to_bytes()),
            consensus_hex: consensus.into(),
            financial_owner_hex: hex::encode(alice.bytes()),
            initial_commission: 0,
            commission: 0,
            maximum_commission: 0,
            self_bond_minimum: minimum,
            metadata: "CEC DPoS I5 isolated development".into(),
            sequence: 0,
            paused: false,
            retired: false,
        },
    };
    let p = genesis_plan(&prepared, finalizer.verifying_key().to_bytes())?;
    let context = ck(
        p.registration_context(
            &state,
            profile.identity(),
            ck(policy.id(), "DPOS_GENESIS_POLICY")?,
        ),
        "DPOS_GENESIS_CONTEXT",
    )?;
    prepared.registration_context_hex = hex::encode(context);
    save(
        &native.join("dpos-genesis-pop-request.json"),
        &json!({"schema":"cec-dpos-i5-genesis-pop-v1", "context_hex":hex::encode(context),"registration":prepared.registration}),
    )?;
    save(output, &prepared)?;
    Ok(json!({"status":"PUBLIC_GENESIS_CONTEXT_PREPARED"}))
}
fn finish(input: &Path, output: &Path) -> Check<Value> {
    let root = root()?;
    let native = root.join("native");
    need(
        input == native.join("dpos-genesis-prepared.json")
            && output == native.join("dpos-genesis-output.json"),
        "DPOS_GENESIS_FINISH_SCOPE",
    )?;
    let prepared: Prepared = read(input)?;
    need(
        prepared.schema == "cec-dpos-i5-genesis-prepared-v1",
        "DPOS_GENESIS_SCHEMA",
    )?;
    let pop: Value = read(&native.join("dpos-genesis-pop-result.json"))?;
    need(
        pop["schema"] == "cec-dpos-i5-genesis-pop-result-v1"
            && pop["context_hex"] == prepared.registration_context_hex
            && pop["public_key_hex"] == prepared.registration.consensus_hex,
        "DPOS_GENESIS_POP_BINDING",
    )?;
    let signature: [u8; 64] = ck(
        ck(
            hex::decode(pop["signature_hex"].as_str().ok_or("DPOS_GENESIS_POP")?),
            "DPOS_GENESIS_POP",
        )?
        .try_into(),
        "DPOS_GENESIS_POP",
    )?;
    let bootstrap = ck(hex::decode(&prepared.bootstrap_hex), "DPOS_GENESIS_HEX")?;
    let registry = ck(hex::decode(&prepared.registry_hex), "DPOS_GENESIS_HEX")?;
    let allocations = ck(hex::decode(&prepared.allocations_hex), "DPOS_GENESIS_HEX")?;
    let config = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    let state = ck(
        AllocationState::initialize(&config, &config),
        "DPOS_GENESIS_DECLARATIONS",
    )?;
    let finalizer = authority(&root, "finalizer")?;
    let operator = authority(&root, "operator")?;
    let mut plan = genesis_plan(&prepared, finalizer.verifying_key().to_bytes())?;
    let proof = id(&prepared.proof_hex)?;
    let policy = id(&prepared.policy_hex)?;
    let context = ck(
        plan.registration_context(&state, proof, policy),
        "DPOS_GENESIS_CONTEXT",
    )?;
    need(
        id(&prepared.registration_context_hex)? == context,
        "DPOS_GENESIS_CONTEXT",
    )?;
    let registration = plan.registrations[0].registration.clone();
    ck(
        ck(
            supply::key(registration.consensus),
            "DPOS_GENESIS_CONSENSUS",
        )?
        .verify_strict(
            &ck(registration.pop_message(context), "DPOS_GENESIS_POP")?,
            &Signature::from_bytes(&signature),
        ),
        "DPOS_GENESIS_POP",
    )?;
    plan.registrations[0].consensus_pop = signature;
    plan.registrations[0].admin_signature = operator
        .sign(&ck(
            registration.admin_message(context),
            "DPOS_GENESIS_ADMIN",
        )?)
        .to_bytes();
    let context = ck(
        plan.instruction_context(&state, proof, policy),
        "DPOS_GENESIS_INSTRUCTION_CONTEXT",
    )?;
    let owner_artifacts = ck(gp::OwnerArtifacts::derive(), "DPOS_GENESIS_OWNER_RELATION")?;
    for (owner, ordinal, amount, role) in [
        ("p", 0, 3_000_000_000_000, gp::Role::SelfBond),
        ("r", 3, 1_000_000_000_000, gp::Role::Delegation),
    ] {
        let directory = root.join("w").join(owner);
        need(
            !directory.join("setup-command").exists(),
            "DPOS_GENESIS_PRE_ENROLLMENT_ONLY",
        )?;
        let master = ck(
            setup::read(&directory.join("setup-secrets"), 224),
            "DPOS_GENESIS_OWNER_SECRET",
        )?;
        need(master.len() == 224, "DPOS_GENESIS_SETUP_LENGTH")?;
        let seed: &[u8; 32] = ck(master[..32].try_into(), "DPOS_GENESIS_SEED")?;
        let secret = ck(
            crate::nam_spending_secret(seed),
            "DPOS_GENESIS_OWNER_SECRET",
        )?;
        let instruction = gp::Instruction {
            allocation: gp::AllocationKey {
                asset: NATIVE,
                ordinal,
            },
            revision: 1,
            legs: vec![gp::Leg {
                pool: registration.pool,
                amount,
                role,
            }],
        };
        let evidence = ck(
            owner_artifacts.prove(
                secret.field(),
                ck(instruction.message(context), "DPOS_GENESIS_INSTRUCTION")?,
            ),
            "DPOS_GENESIS_OWNER_PROOF",
        )?;
        plan.instructions.push(gp::SignedInstruction {
            instruction,
            evidence,
        });
    }
    plan.finalizer_signature = finalizer
        .sign(&ck(
            plan.manifest_message(&state, proof, policy),
            "DPOS_GENESIS_MANIFEST",
        )?)
        .to_bytes();
    let partition = ck(plan.encode(), "DPOS_GENESIS_PLAN")?;
    let genesis = ck(
        genesis::build_partitioned(&config, proof, policy, &partition),
        "DPOS_GENESIS_AUTHENTICATION",
    )?;
    let result = json!({"schema":"cec-dpos-i5-genesis-bundle-v1","bootstrap_hex":prepared.bootstrap_hex,
        "registry_hex":prepared.registry_hex,"allocations_hex":prepared.allocations_hex,"partition_hex":hex::encode(partition),
        "genesis_artifact_hex":hex::encode(genesis::artifact_identity(&genesis))});
    save(output, &result)?;
    Ok(json!({"status":"AUTHENTICATED_GENESIS_BUNDLE_CREATED","owner_proofs_generated":2}))
}
/// Fixed fresh fixture entry. It never reads an old NAM wallet or a native key.
pub fn run(stage: &str, input: &Path, output: &Path) -> Check<Value> {
    #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
    need(
        !cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
            .iter()
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
            .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
            .any(|root| input.starts_with(root) || output.starts_with(root)),
        "W03_ACCOUNT_FEATURE_REQUIRED",
    )?;
    need(
        input.is_absolute() && output.is_absolute(),
        "DPOS_GENESIS_ABSOLUTE_PATHS",
    )?;
    if input.starts_with(p3::ROOT)
        || output.starts_with(p3::ROOT)
        || input.starts_with(p3::P5_ROOT)
        || output.starts_with(p3::P5_ROOT)
        || input.starts_with(p3::P6_ROOT)
        || output.starts_with(p3::P6_ROOT)
        || input.starts_with(p3::P7_ROOT)
        || output.starts_with(p3::P7_ROOT)
        || input.starts_with(p3::P9_ROOT)
        || output.starts_with(p3::P9_ROOT)
        || input.starts_with(p3::P10_ROOT)
        || output.starts_with(p3::P10_ROOT)
        || input.starts_with(p3::P11_ROOT)
        || output.starts_with(p3::P11_ROOT)
        || input.starts_with(p3::S10_ROOT)
        || output.starts_with(p3::S10_ROOT)
        || input.starts_with(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT)
        || output.starts_with(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT)
        || [
            cec_core::pndr_nam_s12_binding::RUN_ROOT,
            cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::RUN_ROOT,
            cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT,
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[0],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS[1],
            cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS[0],
            cec_core::pndr_wallet_s08_binding::RUN_ROOT,
        ]
        .into_iter()
        .chain(cec_core::pndr_dpos_s06_binding::financial_fixture_roots())
        .chain([cec_core::pndr_wallet_installed_binding::RUN_ROOT])
        .chain(cec_core::pndr_swaps_s04_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s09_binding::ROOTS)
        .chain(cec_core::pndr_swaps_s18_binding::ROOTS)
        .any(|root| input.starts_with(root) || output.starts_with(root))
    {
        return p3::run(stage, input, output);
    }
    match stage {
        "identity" => identities(input, output),
        "prepare" => prepare(input, output),
        "finish" => finish(input, output),
        _ => Err("DPOS_GENESIS_STAGE".into()),
    }
}

/// The separate exact root and schemas do not expand I5's private-state authority.
mod p3 {
    use super::*;
    use cec_core::pndr_s28_capacity::DposP3Local;
    use std::collections::BTreeSet;

    pub(super) const ROOT: &str =
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P3/run-01";
    pub(super) const P5_ROOT: &str =
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P5/run-01";
    pub(super) const P6_ROOT: &str =
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P6/run-01";
    pub(super) const P7_ROOT: &str =
        "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P7/run-01";
    pub(super) const P9_ROOT: &str = cec_core::pndr_p9_binding::RUN_ROOT;
    pub(super) const P10_ROOT: &str = cec_core::pndr_p10_binding::RUN_ROOT;
    pub(super) const P11_ROOT: &str = cec_core::pndr_p11_binding::RUN_ROOT;
    pub(super) const S10_ROOT: &str = cec_core::pndr_nam_s10_binding::RUN_ROOT;
    fn swaps_s18(root: &Path) -> bool {
        cec_core::pndr_swaps_s18_binding::is_fixture_root(root)
    }
    fn s18_genesis_binding(
        root: &Path,
        raw: &Value,
    ) -> Check<cec_core::pndr_swaps_s18_binding::Binding> {
        let binding = ck(
            cec_core::pndr_swaps_s18_binding::verify(raw),
            "S18_GENESIS_BINDING",
        )?;
        need(
            swaps_s18(root)
                && binding.owners.first().is_some_and(|owner| {
                    owner.owner_root.as_os_str() == root.join("w/p/account").as_os_str()
                }),
            "S18_GENESIS_BINDING_ROOT",
        )?;
        Ok(binding)
    }
    fn independent_validators(root: &Path) -> bool {
        swaps_s09(root) || swaps_s18(root)
    }
    fn swaps_s09(root: &Path) -> bool {
        cec_core::pndr_swaps_s09_binding::is_fixture_root(root)
    }
    fn swaps_s08(root: &Path) -> bool {
        cec_core::pndr_swaps_s08_binding::is_fixture_root(root)
    }
    fn swaps_s07(root: &Path) -> bool {
        cec_core::pndr_swaps_s07_binding::is_fixture_root(root)
    }
    fn swaps_s06(root: &Path) -> bool {
        cec_core::pndr_swaps_s06_binding::is_fixture_root(root)
    }
    fn s05(root: &Path) -> bool {
        cec_core::pndr_swaps_s05_binding::is_fixture_root(root)
    }
    fn swaps(root: &Path) -> bool {
        s04(root)
            || s05(root)
            || swaps_s06(root)
            || swaps_s08(root)
            || swaps_s07(root)
            || swaps_s09(root)
            || swaps_s18(root)
    }
    fn s04(root: &Path) -> bool {
        cec_core::pndr_swaps_s04_binding::is_fixture_root(root)
    }
    fn s06(root: &Path) -> bool {
        cec_core::pndr_dpos_s06_binding::is_fixture_root(root)
    }
    fn managed_wallet_genesis(root: &Path) -> bool {
        cec_core::pndr_dpos_s06_binding::is_financial_fixture_root(root)
            || cec_core::pndr_wallet_installed_binding::is_root(root)
    }
    fn installed_gui_source(root: &Path) -> bool {
        root == Path::new(cec_core::pndr_dpos_s06_binding::GUI_S18_R1_ROOT)
            || cec_core::pndr_wallet_gui_s25_binding::is_fixture_root(root)
            || cec_core::pndr_wallet_installed_binding::is_root(root)
    }
    fn s12(root: &Path) -> bool {
        cec_core::pndr_nam_s12_binding::is_fixture_root(root)
    }
    fn nam_fee(root: &Path) -> bool {
        s10(root) || s12(root) || s06(root) || swaps(root)
    }
    fn s10(root: &Path) -> bool {
        cec_core::pndr_nam_s10_binding::is_fixture_root(root)
    }
    fn p11(root: &Path) -> bool {
        root == Path::new(P11_ROOT)
    }
    fn p10(root: &Path) -> bool {
        root == Path::new(P10_ROOT)
    }
    fn p9(root: &Path) -> bool {
        root == Path::new(P9_ROOT)
    }
    fn commission_owner(root: &Path) -> bool {
        p7(root) || p9(root) || p10(root) || p11(root)
    }
    fn p7(root: &Path) -> bool {
        root == Path::new(P7_ROOT)
    }
    fn p6(root: &Path) -> bool {
        root == Path::new(P6_ROOT)
    }
    fn p5(root: &Path) -> bool {
        root == Path::new(P5_ROOT)
    }
    fn schema(root: &Path, suffix: &str) -> String {
        if swaps_s18(root) {
            return format!("cec-swaps-s18-{suffix}-v1");
        } else if swaps_s09(root) {
            return format!("cec-swaps-s09-{suffix}-v1");
        } else if swaps_s08(root) {
            return format!("cec-swaps-s08-{suffix}-v1");
        } else if swaps_s07(root) {
            return format!("cec-swaps-s07-{suffix}-v1");
        } else if swaps_s06(root) {
            return format!("cec-swaps-s06-{suffix}-v1");
        } else if s05(root) {
            return format!("cec-swaps-s05-{suffix}-v1");
        }
        if s04(root) {
            return format!("cec-swaps-s04-{suffix}-v1");
        }
        if s06(root) {
            return format!("cec-dpos-s06-{suffix}-v1");
        }
        if s12(root) {
            return format!("cec-nam-s12-{suffix}-v1");
        }
        if s10(root) {
            return format!("cec-nam-s10-{suffix}-v1");
        }
        format!(
            "cec-dpos-s05-{}-{suffix}-v1",
            if p11(root) {
                "p11"
            } else if p10(root) {
                "p10"
            } else if p9(root) {
                "p9"
            } else if p7(root) {
                "p7"
            } else if p6(root) {
                "p6"
            } else if p5(root) {
                "p5"
            } else {
                "p3"
            }
        )
    }
    const OWNERS: [(&str, &str); 4] = [("p", "alice"), ("q", "bob"), ("r", "carol"), ("s", "dave")];
    const BONDS: [u64; 4] = [
        1_600_000_000_000,
        1_200_000_000_000,
        800_000_000_000,
        400_000_000_000,
    ];
    const RATES: [u32; 4] = [0, 250_000, 500_000, 1_000_000];
    // Prospective synthetic fixture inputs, not production parameter advice.
    // The funded accountant preflight exercises these before native enrollment.
    const P9_BONDS: [u64; 4] = [4_000_000, 3_000_000, 2_000_000, 1_000_000];
    const P9_RATES: [u32; 4] = [0, 333_333, 500_000, 1_000_000];
    fn bonds(root: &Path) -> [u64; 4] {
        if p9(root) || p10(root) {
            P9_BONDS
        } else {
            BONDS
        }
    }
    fn rates(root: &Path) -> [u32; 4] {
        if p9(root) || p10(root) {
            P9_RATES
        } else {
            RATES
        }
    }
    const ORDINALS: [u32; 4] = [0, 2, 3, 4];
    const FINANCIAL_POOLS: [&str; 4] = ["fee-pool-0", "fee-pool-1", "fee-pool-2", "fee-pool-3"];

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreparedP3 {
        schema: String,
        bootstrap_hex: String,
        registry_hex: String,
        allocations_hex: String,
        proof_hex: String,
        policy_hex: String,
        registration_context_hex: String,
        registrations: Vec<Registration>,
        protocol_minimum: u64,
    }

    fn authority(root: &Path, purpose: &str) -> Check<SigningKey> {
        need(
            [
                "admission",
                "finalizer",
                "operator-v000",
                "operator-v001",
                "operator-v002",
                "operator-v003",
            ]
            .contains(&purpose)
                || (managed_wallet_genesis(root) && FINANCIAL_POOLS.contains(&purpose)),
            "DPOS_P3_KEY_PURPOSE",
        )?;
        if cec_core::pndr_wallet_s08_binding::is_fixture_root(root) {
            let seed = selected_s08_genesis_seed(purpose)?;
            return Ok(SigningKey::from_bytes(&seed));
        }
        if swaps_s18(root) && purpose == "operator-v003" {
            let seed = Zeroizing::new(ck(
                setup::read(&root.join("fixture-inputs/validator3/operator-seed"), 32),
                "S18_OPERATOR_CUSTODY",
            )?);
            need(seed.len() == 32, "S18_OPERATOR_CUSTODY_LENGTH")?;
            let mut digest = Sha256::new();
            digest.update(b"CEC-SWAPS-S18-FRESH-GENESIS-KEY-v1\0");
            digest.update(purpose.as_bytes());
            digest.update(&*seed);
            return Ok(SigningKey::from_bytes(&Zeroizing::new(<[u8; 32]>::from(
                digest.finalize(),
            ))));
        }
        let master = ck(
            setup::read(
                &root.join(
                    if cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
                        .iter()
                        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
                        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
                        .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
                        .any(|allowed| root == Path::new(allowed))
                        || managed_wallet_genesis(root)
                    {
                        "w/reserve/setup-secrets"
                    } else if swaps_s18(root) {
                        match purpose {
                            "operator-v001" => "w/validator1/setup-secrets",
                            "operator-v002" => "w/validator2/setup-secrets",
                            _ => "w/validator0/setup-secrets",
                        }
                    } else if swaps_s09(root) {
                        "w/validator0/setup-secrets"
                    } else {
                        "w/p/setup-secrets"
                    },
                ),
                224,
            ),
            "DPOS_P3_SETUP_SECRET",
        )?;
        need(master.len() == 224, "DPOS_P3_SETUP_LENGTH")?;
        let mut h = Sha256::new();
        h.update(if swaps_s18(root) {
            b"CEC-SWAPS-S18-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if swaps_s09(root) {
            b"CEC-SWAPS-S09-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if swaps_s08(root) {
            b"CEC-SWAPS-S07-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if swaps_s07(root) {
            b"CEC-SWAPS-S07-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if swaps_s06(root) {
            b"CEC-SWAPS-S06-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if s05(root) {
            b"CEC-SWAPS-S05-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if s04(root) {
            b"CEC-SWAPS-S04-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if cec_core::pndr_wallet_gui_s25_binding::is_fixture_root(root) {
            b"CEC-WALLET-GUI-S25-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if managed_wallet_genesis(root) {
            b"CEC-W16-W20-S06-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if s06(root) {
            b"CEC-DPOS-S06-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if s12(root) {
            b"CEC-NAM-S12-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if s10(root) {
            b"CEC-NAM-S10-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if p11(root) {
            b"CEC-DPOS-S05-P11-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if p10(root) {
            b"CEC-DPOS-S05-P10-FRESH-GENESIS-KEY-v1\0".as_slice()
        } else if p9(root) {
            b"CEC-DPOS-S05-P9-FRESH-GENESIS-KEY-v1\0"
        } else if p7(root) {
            b"CEC-DPOS-S05-P7-FRESH-GENESIS-KEY-v1\0"
        } else if p6(root) {
            b"CEC-DPOS-S05-P6-FRESH-GENESIS-KEY-v1\0"
        } else if p5(root) {
            b"CEC-DPOS-S05-P5-FRESH-GENESIS-KEY-v1\0"
        } else {
            b"CEC-DPOS-S05-P3-FRESH-GENESIS-KEY-v1\0"
        });
        h.update(purpose.as_bytes());
        h.update(&master[..96]);
        let seed = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        Ok(SigningKey::from_bytes(&seed))
    }

    fn identities(root: &Path, input: &Path, output: &Path) -> Check<Value> {
        need(
            !cec_core::pndr_wallet_s08_binding::is_fixture_root(root),
            "S08_PROTECTED_IDENTITY_REQUIRED",
        )?;
        let request: IdentityInput = read(input)?;
        need(
            request.schema == schema(root, "identity") && request.root == root,
            "DPOS_P3_IDENTITY_SCOPE",
        )?;
        directory(&root.join("w"))?;
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        if super::w03_fixture::independent_root(root) {
            super::w03_fixture::initialize_independent(root)?;
        }
        let mut owners = BTreeMap::new();
        if independent_validators(root) {
            let protected: Value = read(&root.join("protected-owner-keys.json"))?;
            need(
                protected["schema"]
                    == if swaps_s18(root) {
                        "cec-swaps-s18-protected-owner-keys-v1"
                    } else {
                        "cec-swaps-s09-protected-owner-keys-v1"
                    },
                "S09_PROTECTED_OWNER_KEYS",
            )?;
            for actor in ["alice", "bob", "carol"]
                .into_iter()
                .chain(if swaps_s18(root) {
                    Some("validator3")
                } else {
                    None
                })
            {
                let value = protected["owners"][actor]
                    .as_str()
                    .ok_or("S09_PROTECTED_OWNER_KEY")?;
                ck(FieldBytes::new(id(value)?), "S09_PROTECTED_OWNER_KEY")?;
                owners.insert(actor, value.to_owned());
            }
            for name in [
                "validator0",
                "validator1",
                "validator2",
                "validator3",
                "reserve",
            ] {
                if swaps_s18(root) && name == "validator3" {
                    continue;
                }
                let path = root.join("w").join(name);
                directory(&path)?;
                need(
                    !path.join("setup-command").exists(),
                    "S09_PRE_ENROLLMENT_ONLY",
                )?;
                owners.insert(
                    name,
                    hex::encode(ck(
                        setup::prepare_wallet_identity(&path),
                        "S09_FRESH_VALIDATOR_IDENTITY",
                    )?),
                );
            }
            need(
                owners.values().collect::<BTreeSet<_>>().len() == 8,
                "S09_DISTINCT_PROTECTED_AND_VALIDATOR_IDENTITIES",
            )?;
            let result = json!({"schema":schema(root,"identities"), "owners":owners,
                "validator_keys_hex":[owners["validator0"], owners["validator1"], owners["validator2"], owners["validator3"]],
                "admission_key_hex":hex::encode(authority(root,"admission")?.verifying_key().to_bytes())});
            save(output, &result)?;
            return Ok(result);
        }
        let managed_owner_keys = if managed_wallet_genesis(root) {
            let protected: Value = read(&root.join("protected-owner-keys.json"))?;
            need(
                protected["schema"] == "cec-wallet-w16-w20-s06-protected-owner-keys-v1",
                "W16_W20_S06_PROTECTED_OWNER_KEYS",
            )?;
            Some(protected)
        } else {
            None
        };
        for (name, label) in OWNERS.into_iter().chain([("reserve", "reserve")]) {
            if installed_gui_source(root) && name == "q" {
                // The installed wallet does not exist when genesis is prepared.
                // This public placeholder carries no allocation or signing role.
                owners.insert(label, hex::encode([1; 32]));
                continue;
            }
            if let Some(keys) = managed_owner_keys.as_ref().filter(|_| matches!(name, "p" | "q" | "r")) {
                let value = keys["owners"][label]
                    .as_str()
                    .ok_or("W16_W20_S06_PROTECTED_OWNER_KEY")?;
                ck(FieldBytes::new(id(value)?), "W16_W20_S06_PROTECTED_OWNER_KEY")?;
                owners.insert(label, value.to_owned());
                continue;
            }
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            if super::w03_fixture::staged_root(root) && name == "q" {
                // Genesis may plan Q's public credit; no Q allocation/directory
                // or independent private material exists before old capture.
                owners.insert(
                    label,
                    hex::encode(super::w03_fixture::public_owner(root, 1)?),
                );
                continue;
            }
            let path = root.join("w").join(name);
            directory(&path)?;
            need(
                !path.join("setup-command").exists(),
                "DPOS_P3_PRE_ENROLLMENT_ONLY",
            )?;
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            if cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
                .iter()
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
                .any(|allowed| root == Path::new(allowed))
                && matches!(name, "p" | "q")
            {
                owners.insert(
                    label,
                    hex::encode(super::w03_fixture::selected_owner(
                        root,
                        usize::from(name == "q"),
                        !super::w03_fixture::independent_root(root),
                    )?),
                );
                continue;
            }
            owners.insert(
                label,
                hex::encode(ck(
                    setup::prepare_wallet_identity(&path),
                    "DPOS_P3_OWNER_IDENTITY",
                )?),
            );
        }
        // The financial commission owner is an original independent wallet.
        if commission_owner(root) {
            let path = root.join("w/operator");
            directory(&path)?;
            need(
                !path.join("setup-command").exists(),
                "DPOS_P7_PRE_ENROLLMENT_ONLY",
            )?;
            owners.insert(
                "operator",
                hex::encode(ck(
                    setup::prepare_wallet_identity(&path),
                    "DPOS_P7_OWNER_IDENTITY",
                )?),
            );
        }
        // The payment sender and recipients are independent of the funded pool owners.
        if p6(root) {
            for name in ["sender", "recipient", "onward"] {
                let path = root.join("w").join(name);
                directory(&path)?;
                need(
                    !path.join("setup-command").exists(),
                    "DPOS_P6_PRE_ENROLLMENT_ONLY",
                )?;
                owners.insert(
                    name,
                    hex::encode(ck(
                        setup::prepare_wallet_identity(&path),
                        "DPOS_P6_OWNER_IDENTITY",
                    )?),
                );
            }
        }
        let result = json!({"schema":schema(root,"identities"), "owners":owners,
            "admission_key_hex":hex::encode(authority(root,"admission")?.verifying_key().to_bytes())});
        save(output, &result)?;
        Ok(result)
    }

    fn genesis_plan(prepared: &PreparedP3, finalizer: [u8; 32]) -> Check<gp::Plan> {
        let bootstrap = ck(
            Bootstrap::decode(&ck(hex::decode(&prepared.bootstrap_hex), "DPOS_P3_HEX")?),
            "DPOS_P3_BOOTSTRAP",
        )?;
        let is_p5 = prepared.schema == "cec-dpos-s05-p5-genesis-prepared-v1";
        let is_p6 = prepared.schema == "cec-dpos-s05-p6-genesis-prepared-v1";
        let is_p7 = prepared.schema == "cec-dpos-s05-p7-genesis-prepared-v1";
        let is_p9 = prepared.schema == "cec-dpos-s05-p9-genesis-prepared-v1";
        let is_p10 = prepared.schema == "cec-dpos-s05-p10-genesis-prepared-v1";
        let is_p11 = prepared.schema == "cec-dpos-s05-p11-genesis-prepared-v1";
        let is_s10 = prepared.schema == "cec-nam-s10-genesis-prepared-v1";
        let is_s12 = prepared.schema == "cec-nam-s12-genesis-prepared-v1";
        let is_s06 = prepared.schema == "cec-dpos-s06-genesis-prepared-v1";
        let is_s04 = prepared.schema == "cec-swaps-s04-genesis-prepared-v1";
        let is_s05 = prepared.schema == "cec-swaps-s05-genesis-prepared-v1";
        let is_swaps_s18 = prepared.schema == "cec-swaps-s18-genesis-prepared-v1";
        let is_swaps_s09 = prepared.schema == "cec-swaps-s09-genesis-prepared-v1";
        let is_swaps_s08 = prepared.schema == "cec-swaps-s08-genesis-prepared-v1";
        let is_swaps_s07 = prepared.schema == "cec-swaps-s07-genesis-prepared-v1";
        let is_swaps_s06 = prepared.schema == "cec-swaps-s06-genesis-prepared-v1";
        let expected_bonds = if is_p9 || is_p10 { P9_BONDS } else { BONDS };
        let expected_rates = if is_p9 || is_p10 { P9_RATES } else { RATES };
        need(
            (prepared.schema == "cec-dpos-s05-p3-genesis-prepared-v1"
                || is_p5
                || is_p6
                || is_p7
                || is_p9
                || is_p10
                || is_p11
                || is_s10
                || is_s12
                || is_s06
                || is_s04
                || is_s05
                || is_swaps_s06
                || is_swaps_s08
                || is_swaps_s07
                || is_swaps_s09
                || is_swaps_s18)
                && prepared.registrations.len() == DposP3Local::MEMBERS
                && prepared.protocol_minimum > 0
                && prepared.protocol_minimum
                    <= if is_p5 {
                        40_000_000_000
                    } else {
                        expected_bonds[3] - if is_swaps_s18 { S18_DPOS_EXIT_ATOMS } else { 0 }
                    }
                && bootstrap.native_precision == 0,
            "DPOS_P3_PREPARED",
        )?;
        let network = bootstrap.network;
        let mut keys = BTreeSet::new();
        let mut owners = BTreeSet::new();
        let mut registrations = prepared
            .registrations
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let registration = r.native()?;
                need(
                    registration.pool == gp::stable_pool_id(network, registration.operator)
                        && registration.initial_commission == expected_rates[i]
                        && registration.commission == expected_rates[i]
                        && registration.maximum_commission == expected_rates[i]
                        && registration.self_bond_minimum == prepared.protocol_minimum
                        && registration.metadata
                            == if is_swaps_s18 {
                                "CEC SWAPS S18 isolated development"
                            } else if is_swaps_s09 {
                                "CEC SWAPS S09 isolated development"
                            } else if is_swaps_s08 {
                                "CEC SWAPS S08 isolated development"
                            } else if is_swaps_s07 {
                                "CEC SWAPS S07 isolated development"
                            } else if is_swaps_s06 {
                                "CEC SWAPS S06 isolated development"
                            } else if is_s05 {
                                "CEC SWAPS S05 isolated development"
                            } else if is_s04 {
                                "CEC SWAPS S04 isolated development"
                            } else if is_s06 {
                                "CEC DPoS S06 isolated development"
                            } else if is_s12 {
                                "CEC NAM S12 isolated development"
                            } else if is_s10 {
                                "CEC NAM S10 isolated development"
                            } else if is_p11 {
                                "CEC DPoS S05 P11 isolated development"
                            } else if is_p10 {
                                "CEC DPoS S05 P10 isolated development"
                            } else if is_p9 {
                                "CEC DPoS S05 P9 isolated development"
                            } else if is_p7 {
                                "CEC DPoS S05 P7 isolated development"
                            } else if is_p6 {
                                "CEC DPoS S05 P6 isolated development"
                            } else if is_p5 {
                                "CEC DPoS S05 P5 isolated development"
                            } else {
                                "CEC DPoS S05 P3 isolated development"
                            }
                        && registration.sequence == 0
                        && !registration.paused
                        && !registration.retired
                        && keys.insert(registration.consensus)
                        && owners.insert(registration.financial_owner.bytes()),
                    "DPOS_P3_FIXED_REGISTRATION",
                )?;
                Ok(gp::SignedRegistration {
                    registration,
                    admin_signature: [0; 64],
                    consensus_pop: [0; 64],
                })
            })
            .collect::<Check<Vec<_>>>()?;
        // The canonical partition order is by authenticated pool ID, not native position.
        registrations.sort_by_key(|r| r.registration.pool);
        Ok(gp::Plan {
            config: gp::Config {
                network,
                campaign: cec_nam::digest(
                    if is_swaps_s18 {
                        b"CEC/SWAPS/S18/campaign".as_slice()
                    } else if is_swaps_s09 {
                        b"CEC/SWAPS/S09/campaign".as_slice()
                    } else if is_swaps_s08 {
                        b"CEC/SWAPS/S08/campaign".as_slice()
                    } else if is_swaps_s07 {
                        b"CEC/SWAPS/S07/campaign".as_slice()
                    } else if is_swaps_s06 {
                        b"CEC/SWAPS/S06/campaign".as_slice()
                    } else if is_s05 {
                        b"CEC/SWAPS/S05/campaign".as_slice()
                    } else if is_s04 {
                        b"CEC/SWAPS/S04/campaign".as_slice()
                    } else if is_s06 {
                        b"CEC/DPoS/S06/campaign".as_slice()
                    } else if is_s12 {
                        b"CEC/NAM/S12/campaign".as_slice()
                    } else if is_s10 {
                        b"CEC/NAM/S10/campaign".as_slice()
                    } else if is_p11 {
                        b"CEC/DPoS/S05-P11/campaign".as_slice()
                    } else if is_p10 {
                        b"CEC/DPoS/S05-P10/campaign".as_slice()
                    } else if is_p9 {
                        b"CEC/DPoS/S05-P9/campaign"
                    } else if is_p7 {
                        b"CEC/DPoS/S05-P7/campaign"
                    } else if is_p6 {
                        b"CEC/DPoS/S05-P6/campaign"
                    } else if is_p5 {
                        b"CEC/DPoS/S05-P5/campaign"
                    } else {
                        b"CEC/DPoS/S05-P3/campaign"
                    },
                    &[&network],
                ),
                rules: cec_nam::digest(
                    if is_swaps_s18 {
                        b"CEC/SWAPS/S18/rules".as_slice()
                    } else if is_swaps_s09 {
                        b"CEC/SWAPS/S09/rules".as_slice()
                    } else if is_swaps_s08 {
                        b"CEC/SWAPS/S08/rules".as_slice()
                    } else if is_swaps_s07 {
                        b"CEC/SWAPS/S07/rules".as_slice()
                    } else if is_swaps_s06 {
                        b"CEC/SWAPS/S06/rules".as_slice()
                    } else if is_s05 {
                        b"CEC/SWAPS/S05/rules".as_slice()
                    } else if is_s04 {
                        b"CEC/SWAPS/S04/rules".as_slice()
                    } else if is_s06 {
                        b"CEC/DPoS/S06/rules".as_slice()
                    } else if is_s12 {
                        b"CEC/NAM/S12/rules".as_slice()
                    } else if is_s10 {
                        b"CEC/NAM/S10/rules".as_slice()
                    } else if is_p11 {
                        b"CEC/DPoS/S05-P11/rules".as_slice()
                    } else if is_p10 {
                        b"CEC/DPoS/S05-P10/rules".as_slice()
                    } else if is_p9 {
                        b"CEC/DPoS/S05-P9/rules"
                    } else if is_p7 {
                        b"CEC/DPoS/S05-P7/rules"
                    } else if is_p6 {
                        b"CEC/DPoS/S05-P6/rules"
                    } else if is_p5 {
                        b"CEC/DPoS/S05-P5/rules"
                    } else {
                        b"CEC/DPoS/S05-P3/rules"
                    },
                    &[&network],
                ),
                cutoff_policy: cec_nam::digest(
                    if is_swaps_s18 {
                        b"CEC/SWAPS/S18/cutoff".as_slice()
                    } else if is_swaps_s09 {
                        b"CEC/SWAPS/S09/cutoff".as_slice()
                    } else if is_swaps_s08 {
                        b"CEC/SWAPS/S08/cutoff".as_slice()
                    } else if is_swaps_s07 {
                        b"CEC/SWAPS/S07/cutoff".as_slice()
                    } else if is_swaps_s06 {
                        b"CEC/SWAPS/S06/cutoff".as_slice()
                    } else if is_s05 {
                        b"CEC/SWAPS/S05/cutoff".as_slice()
                    } else if is_s04 {
                        b"CEC/SWAPS/S04/cutoff".as_slice()
                    } else if is_s06 {
                        b"CEC/DPoS/S06/cutoff".as_slice()
                    } else if is_s12 {
                        b"CEC/NAM/S12/cutoff".as_slice()
                    } else if is_s10 {
                        b"CEC/NAM/S10/cutoff".as_slice()
                    } else if is_p11 {
                        b"CEC/DPoS/S05-P11/cutoff".as_slice()
                    } else if is_p10 {
                        b"CEC/DPoS/S05-P10/cutoff".as_slice()
                    } else if is_p9 {
                        b"CEC/DPoS/S05-P9/cutoff"
                    } else if is_p7 {
                        b"CEC/DPoS/S05-P7/cutoff"
                    } else if is_p6 {
                        b"CEC/DPoS/S05-P6/cutoff"
                    } else if is_p5 {
                        b"CEC/DPoS/S05-P5/cutoff"
                    } else {
                        b"CEC/DPoS/S05-P3/cutoff"
                    },
                    &[&network],
                ),
                finalizer,
                protocol_self_bond_minimum: prepared.protocol_minimum,
                schedule: gp::Schedule {
                    origin_height: 0,
                    interval_blocks: 1_000_000,
                },
                classes: {
                    let mut classes = vec![
                        gp::AllocationClass::PublicRecipient,
                        gp::AllocationClass::PublicInventory,
                        gp::AllocationClass::PeerLync,
                        gp::AllocationClass::PublicRecipient,
                        gp::AllocationClass::PublicRecipient,
                    ];
                    if is_s10
                        || is_s12
                        || is_s06
                        || is_s04
                        || is_s05
                        || is_swaps_s06
                        || is_swaps_s08
                        || is_swaps_s07
                        || is_swaps_s09
                        || is_swaps_s18
                    {
                        // The reserve owns the unchanged 50T PeerLync partition;
                        // its 45T lock is separate from each pool owner's bond.
                        classes[1] = gp::AllocationClass::PeerLync;
                        classes[2] = gp::AllocationClass::PublicRecipient;
                        classes.push(gp::AllocationClass::PublicInventory);
                        classes.extend(std::iter::repeat_n(
                            gp::AllocationClass::PublicRecipient,
                            if is_s12 {
                                2
                            } else if is_swaps_s18 {
                                5
                            } else if is_swaps_s09 {
                                3
                            } else {
                                4
                            },
                        ));
                        classes.extend([gp::AllocationClass::Token; 4]);
                    } else if is_p6 || is_p7 || is_p9 || is_p10 || is_p11 {
                        classes.push(gp::AllocationClass::PublicRecipient);
                    } else if is_p5 {
                        classes.extend([gp::AllocationClass::PublicRecipient; 4]);
                    }
                    classes
                },
            },
            registrations,
            instructions: vec![],
            finalizer_signature: [0; 64],
        })
    }

    fn allocation_plan(
        root: &Path,
        owners: &[FieldBytes],
        reserve: FieldBytes,
        extra_owner: Option<FieldBytes>,
    ) -> Check<Vec<Allocation>> {
        need(owners.len() == 4, "DPOS_P3_DISTINCT_OWNERS")?;
        if swaps_s18(root) {
            let validator1 = extra_owner.ok_or("S18_VALIDATOR_FINANCIAL_OWNER")?;
            need(
                !validator1.is_zero() && !owners.contains(&validator1) && validator1 != reserve,
                "S18_DISTINCT_VALIDATOR_FINANCIAL_OWNER",
            )?;
            return Ok(vec![
                (NATIVE, 0, BONDS[0], owners[0]),
                (NATIVE, 1, 50_000_000_000_000, reserve),
                (NATIVE, 2, BONDS[1], validator1),
                (NATIVE, 3, BONDS[2], owners[2]),
                (NATIVE, 4, BONDS[3], owners[3]),
                (
                    NATIVE,
                    5,
                    146_000_000_000_000 - 1100 - S18_DPOS_FEE_ATOMS,
                    reserve,
                ),
                (NATIVE, 6, 1000, owners[0]),
                (NATIVE, 7, 30, owners[1]),
                (NATIVE, 8, 40, owners[2]),
                (NATIVE, 9, 30, owners[2]),
                (NATIVE, S18_DPOS_FEE_ORDINAL, S18_DPOS_FEE_ATOMS, owners[3]),
                ([1; 32], 0, 700, reserve),
                ([1; 32], 1, 700, reserve),
                ([2; 32], 0, 900, reserve),
                ([2; 32], 1, 900, reserve),
            ]
            .into_iter()
            .map(|(asset, ordinal, amount, owner)| Allocation {
                asset,
                ordinal,
                amount,
                owner,
            })
            .collect());
        }
        if nam_fee(root) {
            // Keep every original economic partition. Only existing liquid
            // allocation is divided into the approved three-owner fixture.
            let mut allocations = vec![
                (NATIVE, 0, BONDS[0], owners[0]),
                (NATIVE, 1, 50_000_000_000_000, reserve),
                (
                    NATIVE,
                    2,
                    BONDS[1],
                    if swaps_s09(root) {
                        extra_owner.ok_or("S09_VALIDATOR_FINANCIAL_OWNER")?
                    } else {
                        owners[1]
                    },
                ),
                (NATIVE, 3, BONDS[2], owners[2]),
                (NATIVE, 4, BONDS[3], owners[3]),
                (
                    NATIVE,
                    5,
                    146_000_000_000_000 - if swaps_s09(root) { 1070 } else { 1100 },
                    reserve,
                ),
                (NATIVE, 6, 1000, owners[0]),
                ([1; 32], 0, 700, owners[0]),
                ([1; 32], 1, 700, reserve),
                ([2; 32], 0, 900, owners[0]),
                ([2; 32], 1, 900, reserve),
            ]
            .into_iter()
            .map(|(asset, ordinal, amount, owner)| Allocation {
                asset,
                ordinal,
                amount,
                owner,
            })
            .collect::<Vec<_>>();
            if swaps_s09(root) {
                need(
                    extra_owner
                        .is_some_and(|v| !v.is_zero() && !owners.contains(&v) && v != reserve),
                    "S09_DISTINCT_VALIDATOR_FINANCIAL_OWNER",
                )?;
            } else {
                allocations.push(Allocation {
                    asset: NATIVE,
                    ordinal: 7,
                    amount: if s12(root) { 100 } else { 30 },
                    owner: if installed_gui_source(root) {
                        reserve
                    } else if s12(root) {
                        owners[2]
                    } else {
                        owners[1]
                    },
                });
            }
            if s10(root) || s06(root) || swaps(root) {
                allocations.extend(
                    (if swaps_s09(root) {
                        [(7, 40), (8, 30)]
                    } else {
                        [(8, 40), (9, 30)]
                    })
                    .into_iter()
                    .map(|(ordinal, amount)| Allocation {
                        asset: NATIVE,
                        ordinal,
                        amount,
                        // The managed fee case uses both of these already
                        // eligible notes in the target owner's account.
                        owner: if managed_wallet_genesis(root) {
                            owners[0]
                        } else {
                            owners[2]
                        },
                    }),
                );
            }
            if cec_core::pndr_dpos_s06_binding::is_gui_s05_root(root) {
                // Keep the DPoS partition and token supply conservation. Give the
                // payer exact small notes for the fitting and capacity cases.
                let split_only = root == Path::new(cec_core::pndr_dpos_s06_binding::GUI_S05_R3_ROOT);
                allocations.retain(|row| row.asset == NATIVE);
                for row in &mut allocations {
                    if split_only && row.ordinal == 6 {
                        row.owner = reserve;
                    }
                    row.amount = match row.ordinal {
                        5 => 146_000_000_000_000 - 62,
                        6 => 9,
                        8 => 11,
                        9 => 12,
                        _ => row.amount,
                    };
                }
                allocations.extend([
                    ([1; 32], 0, 24, if split_only { reserve } else { owners[0] }),
                    ([1; 32], 1, 30, owners[0]),
                    ([1; 32], 2, 31, owners[0]),
                    ([2; 32], 0, 1800, reserve),
                ].map(|(asset, ordinal, amount, owner)| Allocation { asset, ordinal, amount, owner }));
            }
            if cec_core::pndr_dpos_s06_binding::is_gui_s07_root(root) {
                allocations.retain(|row| row.asset == NATIVE);
                allocations.push(Allocation {
                    asset: [1; 32],
                    ordinal: 0,
                    amount: 85,
                    owner: owners[0],
                });
                if root != Path::new(cec_core::pndr_dpos_s06_binding::GUI_S07_R1_ROOT) {
                    // The DposS06 declaration binds four token rows. Only
                    // the one note above is owned by the payer.
                    allocations.extend((1..4).map(|ordinal| Allocation {
                        asset: [1; 32],
                        ordinal,
                        amount: 1,
                        owner: reserve,
                    }));
                }
            }
            allocations.sort_by_key(|a| (a.asset, a.ordinal));
            return Ok(allocations);
        }
        if p6(root) || commission_owner(root) {
            need(
                extra_owner.is_some_and(|value| {
                    !value.is_zero() && value != reserve && !owners.contains(&value)
                }),
                "DPOS_P6_INDEPENDENT_SENDER",
            )?;
        }
        let mut allocations = vec![
            (
                0,
                100_000_000_000_000
                    - if commission_owner(root) {
                        bonds(root)[1]
                    } else if p6(root) {
                        1000
                    } else if p5(root) {
                        2_760_000_001_000
                    } else {
                        0
                    },
                owners[0],
            ),
            (1, 48_000_000_000_000, reserve),
            (2, 50_000_000_000_000, owners[1]),
            (
                3,
                if p5(root) {
                    640_000_000_000
                } else {
                    1_000_000_000_000
                },
                owners[2],
            ),
            (
                4,
                if p5(root) {
                    640_000_000_000
                } else {
                    1_000_000_000_000
                },
                owners[3],
            ),
        ];
        // Extra allocations are carved from alice, never added supply.
        if commission_owner(root) {
            // The commission wallet owns exactly its already-bonded genesis
            // allocation, with no liquid CEC needed for zero-fee owner actions.
            allocations.push((5, bonds(root)[1], extra_owner.ok_or("DPOS_P7_OPERATOR")?));
        } else if p6(root) {
            allocations.push((5, 1000, extra_owner.ok_or("DPOS_P6_SENDER")?));
        } else if p5(root) {
            allocations.extend([
                (5, 1000, owners[0]),
                (6, 2_760_000_000_000, owners[0]),
                (7, 360_000_000_000, owners[2]),
                (8, 360_000_000_000, owners[3]),
            ]);
        }
        Ok(allocations
            .into_iter()
            .map(|(ordinal, amount, owner)| Allocation {
                asset: NATIVE,
                ordinal,
                amount,
                owner,
            })
            .collect::<Vec<_>>())
    }

    #[cfg(test)]
    fn s09_bond_owners(
        allocations: &mut [Allocation],
        actors: &[FieldBytes],
        validators: &[FieldBytes],
        reserve: FieldBytes,
    ) -> Check<()> {
        independent_bond_owners(
            Path::new(cec_core::pndr_swaps_s09_binding::RUN_ROOT),
            allocations,
            actors,
            validators,
            reserve,
        )
    }

    fn independent_bond_owners(
        root: &Path,
        allocations: &mut [Allocation],
        actors: &[FieldBytes],
        validators: &[FieldBytes],
        reserve: FieldBytes,
    ) -> Check<()> {
        need(
            validators.len() == 4
                && validators
                    .iter()
                    .map(|v| v.bytes())
                    .collect::<BTreeSet<_>>()
                    .len()
                    == 4
                && validators
                    .iter()
                    .all(|v| !v.is_zero() && !actors[..3].contains(v) && *v != reserve),
            "S09_DISTINCT_VALIDATOR_BENEFICIARIES",
        )?;
        for (index, ordinal) in ORDINALS.into_iter().enumerate() {
            allocations
                .iter_mut()
                .find(|a| a.asset == NATIVE && a.ordinal == ordinal)
                .ok_or("S09_VALIDATOR_BOND_ALLOCATION")?
                .owner = validators[index];
        }
        if swaps_s18(root) {
            let fee = allocations
                .iter_mut()
                .find(|a| a.asset == NATIVE && a.ordinal == S18_DPOS_FEE_ORDINAL)
                .ok_or("S18_DPOS_FEE_ALLOCATION")?;
            fee.owner = validators[3];
            need(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE && a.owner == actors[1])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>()
                    == vec![30],
                "S18_EXACT_BUYER_FEE_STOCK",
            )
        } else {
            need(
                allocations.iter().all(|a| a.owner != actors[1]),
                "S09_ZERO_BUYER_ECONOMIC_ALLOCATION",
            )
        }
    }

    fn prepare(root: &Path, input: &Path, output: &Path) -> Check<Value> {
        let native = root.join("native");
        let request: Value = read(input)?;
        need(
            request["schema"] == "cec-lab-generation-request-v0"
                && request["run_directory"].as_str() == native.to_str()
                && input == native.join("generation-request.json")
                && output == native.join("dpos-genesis-prepared.json"),
            "DPOS_P3_REQUEST_SCOPE",
        )?;
        let plan = &request["plan"];
        let selected = &plan[if swaps_s18(root) {
            "swaps_s18"
        } else if swaps_s09(root) {
            "swaps_s09"
        } else if swaps_s08(root) {
            "swaps_s08"
        } else if swaps_s07(root) {
            "swaps_s07"
        } else if swaps_s06(root) {
            "swaps_s06"
        } else if s05(root) {
            "swaps_s05"
        } else if s04(root) {
            "swaps_s04"
        } else if s06(root) {
            "dpos_s06"
        } else if s12(root) {
            "nam_s12"
        } else if s10(root) {
            "nam_s10"
        } else if p11(root) {
            "dpos_p11"
        } else if p10(root) {
            "dpos_p10"
        } else if p9(root) {
            "dpos_p9"
        } else if p7(root) {
            "dpos_p7"
        } else if p6(root) {
            "dpos_p6"
        } else if p5(root) {
            "dpos_p5"
        } else {
            "dpos_p3"
        }];
        let validators = request["validators"].as_array().ok_or("DPOS_P3_TOPOLOGY")?;
        need(
            plan["validator_count"].as_u64() == Some(4)
                && validators.len() == 4
                && selected["initial_height"].as_u64() == Some(1)
                && plan["dpos_i5"].is_null()
                && selected["local_profile_hex"].as_str()
                    == Some(
                        hex::encode(if swaps_s18(root) {
                            cec_core::pndr_s28_capacity::SwapsS18Local::identity()
                        } else if swaps_s09(root) {
                            cec_core::pndr_s28_capacity::SwapsS09Local::identity()
                        } else if swaps_s08(root) {
                            cec_core::pndr_s28_capacity::SwapsS08Local::identity()
                        } else if swaps_s07(root) {
                            cec_core::pndr_s28_capacity::SwapsS07Local::identity()
                        } else if swaps_s06(root) {
                            cec_core::pndr_s28_capacity::SwapsS06Local::identity()
                        } else if s05(root) {
                            cec_core::pndr_s28_capacity::SwapsS05Local::identity()
                        } else if s04(root) {
                            cec_core::pndr_s28_capacity::SwapsS04Local::identity()
                        } else if s06(root) {
                            cec_core::pndr_s28_capacity::DposS06Local::identity()
                        } else if s12(root) {
                            cec_core::pndr_s28_capacity::NamS12Local::identity()
                        } else if s10(root) {
                            cec_core::pndr_s28_capacity::NamS10Local::identity()
                        } else if p11(root) {
                            cec_core::pndr_s28_capacity::DposP11Local::identity()
                        } else if p10(root) {
                            cec_core::pndr_s28_capacity::DposP10Local::identity()
                        } else if p9(root) {
                            cec_core::pndr_s28_capacity::DposP9Local::identity()
                        } else if p7(root) {
                            cec_core::pndr_s28_capacity::DposP7Local::identity()
                        } else if p6(root) {
                            cec_core::pndr_s28_capacity::DposP6Local::identity()
                        } else if p5(root) {
                            cec_core::pndr_s28_capacity::DposP5Local::identity()
                        } else {
                            DposP3Local::identity()
                        })
                        .as_str(),
                    ),
            "DPOS_P3_PROFILE",
        )?;
        let minimum = selected["protocol_minimum"]
            .as_u64()
            .ok_or("DPOS_P3_MINIMUM")?;
        need(
            minimum > 0
                && minimum
                    <= if p5(root) {
                        40_000_000_000
                    } else {
                        bonds(root)[3]
                            - if swaps_s18(root) {
                                S18_DPOS_EXIT_ATOMS
                            } else {
                                0
                            }
                    },
            "DPOS_P3_MINIMUM",
        )?;
        let admission = authority(root, "admission")?.verifying_key().to_bytes();
        need(
            plan["nam_admission_key_hex"].as_str() == Some(hex::encode(admission).as_str()),
            "DPOS_P3_ADMISSION",
        )?;
        let owner = |label: &str| -> Check<FieldBytes> {
            ck(
                FieldBytes::new(id(plan["nam_owners"][label]
                    .as_str()
                    .ok_or("DPOS_P3_OWNER")?)?),
                "DPOS_P3_OWNER",
            )
        };
        let owner_labels = if independent_validators(root) {
            ["alice", "bob", "carol", "validator3"]
        } else {
            OWNERS.map(|(_, label)| label)
        };
        let owners = owner_labels
            .map(owner)
            .into_iter()
            .collect::<Check<Vec<_>>>()?;
        need(
            owners
                .iter()
                .map(|o| o.bytes())
                .collect::<BTreeSet<_>>()
                .len()
                == 4,
            "DPOS_P3_DISTINCT_OWNERS",
        )?;
        if commission_owner(root) {
            let operator = owner("operator")?;
            let actual = ck(
                setup::prepare_wallet_identity(&root.join("w/operator")),
                "DPOS_P7_OWNER_IDENTITY",
            )?;
            need(
                operator.bytes() == actual
                    && !owners.contains(&operator)
                    && operator != owner("reserve")?,
                "DPOS_P7_FINANCIAL_OWNER",
            )?;
        }
        let mut network = [0; 32];
        OsRng.fill_bytes(&mut network);
        let bootstrap = ck(
            Bootstrap {
                network,
                native_precision: 0,
                admission_key: admission,
            }
            .encode(),
            "DPOS_P3_BOOTSTRAP",
        )?;
        // Use the common 200T initializer. No extra token or duplicated bonded allocations.
        let gui_batch = cec_core::pndr_dpos_s06_binding::is_gui_s05_root(root);
        let gui_repeat = cec_core::pndr_dpos_s06_binding::is_gui_s07_root(root);
        let corrected_repeat = gui_repeat && root != Path::new(cec_core::pndr_dpos_s06_binding::GUI_S07_R1_ROOT);
        let registry = ck(
            supply::encode_registry(
                &NativeSupply {
                    precision: 0,
                    genesis_issued: supply::GENESIS_CEC,
                    future_issued: 0,
                    burned: 0,
                    eligible_rewards: 0,
                },
                &if nam_fee(root) {
                    let mut tokens = vec![TokenRecord {
                        asset: [1; 32],
                        precision: if gui_batch || gui_repeat { 2 } else { 0 },
                        issuer: admission,
                        policy: SupplyPolicy::LifetimeCap(2000),
                        lifetime_issued: if corrected_repeat { 88 } else if gui_batch || gui_repeat { 85 } else { 1400 },
                        burned: 0,
                        authority_nonce: 0,
                    }];
                    if !gui_repeat {
                        tokens.push(TokenRecord {
                            asset: [2; 32],
                            precision: 0,
                            issuer: admission,
                            policy: SupplyPolicy::IssuerManaged,
                            lifetime_issued: 1800,
                            burned: 0,
                            authority_nonce: 0,
                        });
                    }
                    tokens
                } else {
                    vec![]
                },
            ),
            "DPOS_P3_REGISTRY",
        )?;
        let reserve = owner("reserve")?;
        let mut allocations = allocation_plan(
            root,
            &owners,
            reserve,
            if independent_validators(root) {
                Some(owner("validator1")?)
            } else if commission_owner(root) {
                Some(owner("operator")?)
            } else if p6(root) {
                Some(owner("sender")?)
            } else {
                None
            },
        )?;
        let pool_owners = if independent_validators(root) {
            let pool_owners = ["validator0", "validator1", "validator2", "validator3"]
                .map(owner)
                .into_iter()
                .collect::<Check<Vec<_>>>()?;
            independent_bond_owners(
                root,
                &mut allocations,
                &owners,
                &pool_owners,
                owner("reserve")?,
            )?;
            let keys = pool_owners
                .iter()
                .map(|o| hex::encode(o.bytes()))
                .collect::<Vec<_>>();
            need(
                plan[if swaps_s18(root) {
                    "swaps_s18_binding"
                } else {
                    "swaps_s09_binding"
                }]["validator_keys_hex"]
                    == json!(keys)
                    && !pool_owners.contains(&owners[1]),
                "S09_EXACT_VALIDATOR_BINDING",
            )?;
            if swaps_s18(root) {
                let binding = s18_genesis_binding(root, &plan["swaps_s18_binding"])?;
                need(
                    binding
                        .owners
                        .iter()
                        .zip(&owners)
                        .all(|(bound, actual)| bound.owner_key == actual.bytes()),
                    "S18_GENESIS_ACTOR_BINDING",
                )?;
            }
            pool_owners
        } else if managed_wallet_genesis(root) {
            let binding = ck(
                cec_core::pndr_dpos_s06_binding::verify(&plan["dpos_s06_binding"]),
                "W16_W20_S06_GENESIS_BINDING",
            )?;
            need(
                binding.owners.iter().zip(&owners).enumerate().all(|(index, (bound, actual))| {
                    if installed_gui_source(root) && index == 1 {
                        // The permit's provisional q key is the separately selected
                        // installer issuer. It is never a genesis note owner.
                        !owners.iter().any(|owner| owner.bytes() == bound.owner_key)
                            && bound.owner_key != reserve.bytes()
                    } else {
                        bound.owner_key == actual.bytes()
                    }
                }),
                "W16_W20_S06_GENESIS_OWNER",
            )?;
            let mut pool_owners = Vec::with_capacity(4);
            for (index, ordinal) in ORDINALS.into_iter().enumerate() {
                let seed = Zeroizing::new(authority(root, FINANCIAL_POOLS[index])?.to_bytes());
                let key = ck(crate::nam_owner_from_seed(&seed), "W16_W20_S06_POOL_OWNER")?;
                let pool_owner = ck(FieldBytes::new(key), "W16_W20_S06_POOL_OWNER")?;
                allocations.iter_mut().find(|row| row.asset == NATIVE && row.ordinal == ordinal)
                    .ok_or("W16_W20_S06_POOL_ALLOCATION")?.owner = pool_owner;
                pool_owners.push(pool_owner);
            }
            pool_owners
        } else if cec_core::pndr_wallet_s08_binding::is_fixture_root(root) {
            let binding = ck(
                cec_core::pndr_wallet_s08_binding::verify(&plan["dpos_s06_binding"]),
                "S08_GENESIS_BINDING",
            )?;
            need(
                binding.owners[0].owner_key == owners[0].bytes(),
                "S08_GENESIS_OWNER",
            )?;
            let mut pool_owners = Vec::with_capacity(4);
            for (index, ordinal) in ORDINALS.into_iter().enumerate() {
                let seed = selected_s08_genesis_seed(&format!("pool-owner-{index}"))?;
                let pool_owner = ck(crate::nam_owner_from_seed(&seed), "S08_GENESIS_POOL_OWNER")?;
                let pool_owner = ck(FieldBytes::new(pool_owner), "S08_GENESIS_POOL_OWNER")?;
                let allocation = allocations
                    .iter_mut()
                    .find(|row| row.asset == NATIVE && row.ordinal == ordinal)
                    .ok_or("S08_GENESIS_POOL_ALLOCATION")?;
                allocation.owner = pool_owner;
                pool_owners.push(pool_owner);
            }
            pool_owners
        } else {
            owners.clone()
        };
        let allocations = ck(
            supply::encode_allocations(&allocations),
            "DPOS_P3_ALLOCATIONS",
        )?;
        let config = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        };
        let state = ck(
            AllocationState::initialize(&config, &config),
            "DPOS_P3_DECLARATIONS",
        )?;
        let profile = ck(Artifacts::derive(), "DPOS_P3_PROFILE")?;
        let fixture_policy = cec_nam::fees::ResourcePolicy {
            weights: cec_nam::fees::ResourceUsage {
                public_bytes: 1,
                decode_items: 1,
                monetary_proofs: 1,
                auth_signatures: 1,
                state_queries: 1,
                nullifier_writes: 1,
                output_appends: 1,
            },
            max_public_bytes: plan["consensus_limits"]["max_checkpoint_bytes"]
                .as_u64()
                .ok_or("DPOS_P3_LIMIT")?,
            max_work: 2_000_000,
        };
        let policy = if nam_fee(root) {
            let measured = &plan["resource_policy"];
            let weights: [u64; 7] = ck(
                serde_json::from_value(measured["weights"].clone()),
                "NAM_S10_POLICY_WEIGHTS",
            )?;
            let max_work = measured["max_work"].as_str().ok_or("NAM_S10_POLICY_WORK")?;
            let work = ck(max_work.parse::<u128>(), "NAM_S10_POLICY_WORK")?;
            need(work.to_string() == max_work, "NAM_S10_POLICY_WORK")?;
            let policy = cec_nam::fees::ResourcePolicy {
                weights: cec_nam::fees::ResourceUsage::from_terms(weights),
                max_public_bytes: measured["max_public_bytes"]
                    .as_u64()
                    .ok_or("NAM_S10_POLICY_BYTES")?,
                max_work: work,
            };
            ck(policy.validate(), "NAM_S10_POLICY")?;
            need(
                policy.max_public_bytes
                    <= plan["consensus_limits"]["max_checkpoint_bytes"]
                        .as_u64()
                        .ok_or("NAM_S10_POLICY_BYTES")?,
                "NAM_S10_POLICY_BYTES",
            )?;
            policy
        } else {
            fixture_policy
        };
        let mut registrations = Vec::with_capacity(4);
        let mut consensus_keys = BTreeSet::new();
        for (i, validator) in validators.iter().enumerate() {
            need(
                validator["operator_id"].as_str() == Some(format!("v{i:03}").as_str()),
                "DPOS_P3_MEMBER_ORDER",
            )?;
            let consensus = id(validator["comet_public_key_hex"]
                .as_str()
                .ok_or("DPOS_P3_NATIVE_KEY")?)?;
            ck(supply::key(consensus), "DPOS_P3_NATIVE_KEY")?;
            need(consensus_keys.insert(consensus), "DPOS_P3_DUPLICATE_KEY")?;
            let operator = authority(root, &format!("operator-v{i:03}"))?
                .verifying_key()
                .to_bytes();
            registrations.push(Registration {
                pool_hex: hex::encode(gp::stable_pool_id(network, operator)),
                operator_hex: hex::encode(operator),
                consensus_hex: hex::encode(consensus),
                financial_owner_hex: hex::encode(if commission_owner(root) && i == 1 {
                    owner("operator")?.bytes()
                } else {
                    pool_owners[i].bytes()
                }),
                initial_commission: rates(root)[i],
                commission: rates(root)[i],
                maximum_commission: rates(root)[i],
                self_bond_minimum: minimum,
                metadata: if swaps_s18(root) {
                    "CEC SWAPS S18 isolated development"
                } else if swaps_s09(root) {
                    "CEC SWAPS S09 isolated development"
                } else if swaps_s08(root) {
                    "CEC SWAPS S08 isolated development"
                } else if swaps_s07(root) {
                    "CEC SWAPS S07 isolated development"
                } else if swaps_s06(root) {
                    "CEC SWAPS S06 isolated development"
                } else if s05(root) {
                    "CEC SWAPS S05 isolated development"
                } else if s04(root) {
                    "CEC SWAPS S04 isolated development"
                } else if s06(root) {
                    "CEC DPoS S06 isolated development"
                } else if s12(root) {
                    "CEC NAM S12 isolated development"
                } else if s10(root) {
                    "CEC NAM S10 isolated development"
                } else if p11(root) {
                    "CEC DPoS S05 P11 isolated development"
                } else if p10(root) {
                    "CEC DPoS S05 P10 isolated development"
                } else if p9(root) {
                    "CEC DPoS S05 P9 isolated development"
                } else if p7(root) {
                    "CEC DPoS S05 P7 isolated development"
                } else if p6(root) {
                    "CEC DPoS S05 P6 isolated development"
                } else if p5(root) {
                    "CEC DPoS S05 P5 isolated development"
                } else {
                    "CEC DPoS S05 P3 isolated development"
                }
                .into(),
                sequence: 0,
                paused: false,
                retired: false,
            });
        }
        let mut prepared = PreparedP3 {
            schema: schema(root, "genesis-prepared"),
            bootstrap_hex: hex::encode(bootstrap),
            registry_hex: hex::encode(registry),
            allocations_hex: hex::encode(allocations),
            proof_hex: hex::encode(profile.identity()),
            policy_hex: hex::encode(ck(policy.id(), "DPOS_P3_POLICY")?),
            registration_context_hex: String::new(),
            registrations,
            protocol_minimum: minimum,
        };
        let genesis = genesis_plan(
            &prepared,
            authority(root, "finalizer")?.verifying_key().to_bytes(),
        )?;
        let context = ck(
            genesis.registration_context(
                &state,
                profile.identity(),
                ck(policy.id(), "DPOS_P3_POLICY")?,
            ),
            "DPOS_P3_CONTEXT",
        )?;
        prepared.registration_context_hex = hex::encode(context);
        for (i, registration) in prepared.registrations.iter().enumerate() {
            save(
                &native.join(format!("dpos-genesis-pop-request-v{i:03}.json")),
                &json!({
                "schema":schema(root,"genesis-pop"), "context_hex":hex::encode(context), "registration":registration }),
            )?;
        }
        save(output, &prepared)?;
        Ok(json!({"status":"PUBLIC_GENESIS_CONTEXT_PREPARED", "members":4}))
    }

    fn owner_instructions(root: &Path) -> Vec<(u32, &'static str, usize, u64, gp::Role)> {
        // Each allocation proof authorizes its actual owner, including original O.
        // P5 delegation allocations remain separately carved.
        let mut instructions = Vec::new();
        for (i, (owner, _)) in OWNERS.iter().enumerate() {
            instructions.push((
                if commission_owner(root) && i == 1 {
                    5
                } else {
                    ORDINALS[i]
                },
                if independent_validators(root) {
                    ["validator0", "validator1", "validator2", "validator3"][i]
                } else if commission_owner(root) && i == 1 {
                    "operator"
                } else {
                    *owner
                },
                i,
                if p5(root) {
                    [
                        40_000_000_000,
                        400_000_000_000,
                        40_000_000_000,
                        40_000_000_000,
                    ][i]
                } else {
                    bonds(root)[i]
                },
                gp::Role::SelfBond,
            ));
        }
        if p5(root) {
            instructions.extend([
                (6, "p", 0, 2_760_000_000_000, gp::Role::Delegation),
                (7, "r", 2, 360_000_000_000, gp::Role::Delegation),
                (8, "s", 3, 360_000_000_000, gp::Role::Delegation),
            ]);
        }
        instructions.sort_by_key(|(ordinal, ..)| *ordinal);
        instructions
    }

    fn finish(root: &Path, input: &Path, output: &Path) -> Check<Value> {
        let native = root.join("native");
        need(
            input == native.join("dpos-genesis-prepared.json")
                && output == native.join("dpos-genesis-output.json"),
            "DPOS_P3_FINISH_SCOPE",
        )?;
        let prepared: PreparedP3 = read(input)?;
        need(
            prepared.schema == schema(root, "genesis-prepared"),
            "DPOS_P3_PREPARED_SCOPE",
        )?;
        let bootstrap = ck(hex::decode(&prepared.bootstrap_hex), "DPOS_P3_HEX")?;
        let registry = ck(hex::decode(&prepared.registry_hex), "DPOS_P3_HEX")?;
        let allocations = ck(hex::decode(&prepared.allocations_hex), "DPOS_P3_HEX")?;
        let config = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        };
        let state = ck(
            AllocationState::initialize(&config, &config),
            "DPOS_P3_DECLARATIONS",
        )?;
        let finalizer = authority(root, "finalizer")?;
        let mut plan = genesis_plan(&prepared, finalizer.verifying_key().to_bytes())?;
        let proof = id(&prepared.proof_hex)?;
        let policy = id(&prepared.policy_hex)?;
        let context = ck(
            plan.registration_context(&state, proof, policy),
            "DPOS_P3_CONTEXT",
        )?;
        need(
            id(&prepared.registration_context_hex)? == context,
            "DPOS_P3_CONTEXT",
        )?;
        for (i, registration) in prepared.registrations.iter().enumerate() {
            let pop: Value = read(&native.join(format!("dpos-genesis-pop-result-v{i:03}.json")))?;
            need(
                pop["schema"] == schema(root, "genesis-pop-result")
                    && pop["context_hex"] == prepared.registration_context_hex
                    && pop["public_key_hex"] == registration.consensus_hex,
                "DPOS_P3_POP_BINDING",
            )?;
            let signature: [u8; 64] = ck(
                ck(
                    hex::decode(pop["signature_hex"].as_str().ok_or("DPOS_P3_POP")?),
                    "DPOS_P3_POP",
                )?
                .try_into(),
                "DPOS_P3_POP",
            )?;
            let registration = registration.native()?;
            ck(
                ck(supply::key(registration.consensus), "DPOS_P3_NATIVE_KEY")?.verify_strict(
                    &ck(registration.pop_message(context), "DPOS_P3_POP")?,
                    &Signature::from_bytes(&signature),
                ),
                "DPOS_P3_POP",
            )?;
            let operator = authority(root, &format!("operator-v{i:03}"))?;
            need(
                registration.operator == operator.verifying_key().to_bytes(),
                "DPOS_P3_OPERATOR_BINDING",
            )?;
            let signed = plan
                .registrations
                .iter_mut()
                .find(|r| r.registration.pool == registration.pool)
                .ok_or("DPOS_P3_POOL")?;
            signed.consensus_pop = signature;
            signed.admin_signature = operator
                .sign(&ck(registration.admin_message(context), "DPOS_P3_ADMIN")?)
                .to_bytes();
        }
        let context = ck(
            plan.instruction_context(&state, proof, policy),
            "DPOS_P3_INSTRUCTION_CONTEXT",
        )?;
        let artifacts = ck(gp::OwnerArtifacts::derive(), "DPOS_P3_OWNER_RELATION")?;
        let instructions = owner_instructions(root);
        let owner_proofs = instructions.len();
        for (ordinal, owner, i, amount, role) in instructions {
            let directory = root.join("w").join(owner);
            need(
                !directory.join("setup-command").exists(),
                "DPOS_P3_PRE_ENROLLMENT_ONLY",
            )?;
            #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
            let derived = cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS
                .iter()
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS.iter())
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS.iter())
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS.iter())
                .any(|allowed| root == Path::new(allowed))
                && matches!(owner, "p" | "q");
            #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
            let derived = false;
            let instruction = gp::Instruction {
                allocation: gp::AllocationKey {
                    asset: NATIVE,
                    ordinal,
                },
                revision: 1,
                legs: vec![gp::Leg {
                    pool: id(&prepared.registrations[i].pool_hex)?,
                    amount,
                    role,
                }],
            };
            if swaps_s18(root) && owner == "validator3" {
                #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
                {
                    let inputs = root.join("fixture-inputs/validator3");
                    let metadata: Value = read(&inputs.join("fixture.json"))?;
                    let password = Zeroizing::new(ck(
                        setup::read(&inputs.join("fixture-password"), 32),
                        "S18_GENESIS_FACTOR",
                    )?);
                    need(password.len() == 32, "S18_GENESIS_FACTOR")?;
                    let vault_id = ck(
                        serde_json::from_value(metadata["id"].clone()),
                        "S18_GENESIS_VAULT_ID",
                    )?;
                    let custody = ck(
                        crate::protected_setup::ProtectedSetup::open(
                            &directory,
                            vault_id,
                            crate::protected_setup::Credential::Password {
                                slot: [0x99; 16],
                                password: &password,
                            },
                        ),
                        "S18_GENESIS_PROTECTED_OWNER",
                    )?;
                    need(
                        hex::encode(ck(custody.public_owner(), "S18_GENESIS_PROTECTED_OWNER")?)
                            == prepared.registrations[i].financial_owner_hex,
                        "S18_GENESIS_PROTECTED_OWNER_BINDING",
                    )?;
                    let evidence = ck(
                        custody.prove_genesis_ownership(
                            crate::protected_setup::Credential::Password {
                                slot: [0x99; 16],
                                password: &password,
                            },
                            &artifacts,
                            ck(instruction.message(context), "DPOS_P3_INSTRUCTION")?,
                        ),
                        "S18_GENESIS_PROTECTED_OWNER_PROOF",
                    )?;
                    plan.instructions.push(gp::SignedInstruction {
                        instruction,
                        evidence,
                    });
                    continue;
                }
                #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
                return Err("S18_ACCOUNT_FEATURE_REQUIRED".into());
            }
            let secret = if cec_core::pndr_wallet_s08_binding::is_fixture_root(root) {
                let seed = selected_s08_genesis_seed(&format!("pool-owner-{i}"))?;
                ck(crate::nam_spending_secret(&seed), "S08_GENESIS_POOL_SECRET")?
            } else if managed_wallet_genesis(root) {
                let seed = Zeroizing::new(authority(root, FINANCIAL_POOLS[i])?.to_bytes());
                ck(crate::nam_spending_secret(&seed), "W16_W20_S06_POOL_SECRET")?
            } else if derived {
                #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
                {
                    if super::w03_fixture::staged_root(root) {
                        super::w03_fixture::with_public_leaf(
                            root,
                            usize::from(owner == "q"),
                            |leaf| {
                                ck(
                                    crate::nam_spending_secret(leaf.borrow_for_nam()),
                                    "W03_GENESIS_OWNER_SECRET",
                                )
                            },
                        )?
                    } else {
                        super::w03_fixture::with_selected(
                            root,
                            usize::from(owner == "q"),
                            false,
                            |_, account| {
                                account.with_financial_leaf(|leaf| {
                                    ck(
                                        crate::nam_spending_secret(leaf.borrow_for_nam()),
                                        "W03_GENESIS_OWNER_SECRET",
                                    )
                                })
                            },
                        )?
                    }
                }
                #[cfg(not(all(feature = "wallet-accounts-candidate", target_os = "linux")))]
                {
                    return Err("W03_ACCOUNT_FEATURE_REQUIRED".into());
                }
            } else {
                let master = ck(
                    setup::read(&directory.join("setup-secrets"), 224),
                    "DPOS_P3_OWNER_SECRET",
                )?;
                need(master.len() == 224, "DPOS_P3_SETUP_LENGTH")?;
                let seed: &[u8; 32] = ck(master[..32].try_into(), "DPOS_P3_SEED")?;
                ck(crate::nam_spending_secret(seed), "DPOS_P3_OWNER_SECRET")?
            };
            let evidence = ck(
                artifacts.prove(
                    secret.field(),
                    ck(instruction.message(context), "DPOS_P3_INSTRUCTION")?,
                ),
                "DPOS_P3_OWNER_PROOF",
            )?;
            plan.instructions.push(gp::SignedInstruction {
                instruction,
                evidence,
            });
        }
        plan.finalizer_signature = finalizer
            .sign(&ck(
                plan.manifest_message(&state, proof, policy),
                "DPOS_P3_MANIFEST",
            )?)
            .to_bytes();
        let partition = ck(plan.encode(), "DPOS_P3_PLAN")?;
        let authenticated_partition = ck(
            gp::Partition::authenticate(&partition, &state, proof, policy),
            "DPOS_P3_AUTHENTICATION",
        )?;
        need(
            authenticated_partition.totals().liquid
                == 155_000_000_000_000 - u128::from(bonds(root).into_iter().sum::<u64>())
                && authenticated_partition.totals().bonded
                    == u128::from(bonds(root).into_iter().sum::<u64>())
                && authenticated_partition.totals().locked == 45_000_000_000_000
                && authenticated_partition.pools().len() == 4
                && authenticated_partition.pools().iter().all(|p| p.selected),
            "DPOS_P3_PARTITION",
        )?;
        let genesis = ck(
            genesis::build_partitioned(&config, proof, policy, &partition),
            "DPOS_P3_GENESIS",
        )?;
        let result = json!({"schema":schema(root,"genesis-bundle"), "bootstrap_hex":prepared.bootstrap_hex,
            "registry_hex":prepared.registry_hex,"allocations_hex":prepared.allocations_hex,"partition_hex":hex::encode(partition),
            "genesis_artifact_hex":hex::encode(genesis::artifact_identity(&genesis))});
        save(output, &result)?;
        Ok(
            json!({"status":"AUTHENTICATED_GENESIS_BUNDLE_CREATED", "owner_proofs_generated":owner_proofs,
            "consensus_pops_verified":4, "admin_signatures_generated":4, "finalizer_signatures_generated":1}),
        )
    }

    pub(super) fn run(stage: &str, input: &Path, output: &Path) -> Check<Value> {
        let root = PathBuf::from(
            if let Some(root) = cec_core::pndr_dpos_s06_binding::financial_fixture_roots()
                .chain([cec_core::pndr_wallet_installed_binding::RUN_ROOT])
                .find(|root| input.starts_with(root) || output.starts_with(root))
            {
                root
            } else if input.starts_with(cec_core::pndr_wallet_s08_binding::RUN_ROOT)
                || output.starts_with(cec_core::pndr_wallet_s08_binding::RUN_ROOT)
            {
                cec_core::pndr_wallet_s08_binding::RUN_ROOT
            } else if let Some(root) = cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS
                .into_iter()
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS)
                .find(|root| input.starts_with(root) || output.starts_with(root))
            {
                root
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0])
            {
                cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[0]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1])
            {
                cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS[1]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0])
            {
                cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[0]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1])
            {
                cec_core::pndr_dpos_s06_binding::WALLET_W03_ROOTS[1]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0])
            {
                cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[0]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1])
            {
                cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS[1]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0])
            {
                cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[0]
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1])
                || output.starts_with(cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1])
            {
                cec_core::pndr_dpos_s06_binding::VIEW_ROOTS[1]
            } else if let Some(root) = cec_core::pndr_swaps_s04_binding::ROOTS
                .into_iter()
                .chain(cec_core::pndr_swaps_s05_binding::ROOTS)
                .chain(cec_core::pndr_swaps_s06_binding::ROOTS)
                .chain(cec_core::pndr_swaps_s08_binding::ROOTS)
                .chain(cec_core::pndr_swaps_s07_binding::ROOTS)
                .chain(cec_core::pndr_swaps_s09_binding::ROOTS)
                .chain(cec_core::pndr_swaps_s18_binding::ROOTS)
                .find(|root| input.starts_with(root) || output.starts_with(root))
            {
                root
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT)
                || output.starts_with(cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT)
            {
                cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT
            } else if input.starts_with(cec_core::pndr_dpos_s06_binding::RUN_ROOT)
                || output.starts_with(cec_core::pndr_dpos_s06_binding::RUN_ROOT)
            {
                cec_core::pndr_dpos_s06_binding::RUN_ROOT
            } else if input.starts_with(cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT)
                || output.starts_with(cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT)
            {
                cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT
            } else if input.starts_with(cec_core::pndr_nam_s12_binding::RUN_ROOT)
                || output.starts_with(cec_core::pndr_nam_s12_binding::RUN_ROOT)
            {
                cec_core::pndr_nam_s12_binding::RUN_ROOT
            } else if input.starts_with(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT)
                || output.starts_with(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT)
            {
                cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT
            } else if input.starts_with(S10_ROOT) || output.starts_with(S10_ROOT) {
                S10_ROOT
            } else if input.starts_with(P11_ROOT) || output.starts_with(P11_ROOT) {
                P11_ROOT
            } else if input.starts_with(P10_ROOT) || output.starts_with(P10_ROOT) {
                P10_ROOT
            } else if input.starts_with(P9_ROOT) || output.starts_with(P9_ROOT) {
                P9_ROOT
            } else if input.starts_with(P7_ROOT) || output.starts_with(P7_ROOT) {
                P7_ROOT
            } else if input.starts_with(P6_ROOT) || output.starts_with(P6_ROOT) {
                P6_ROOT
            } else if input.starts_with(P5_ROOT) || output.starts_with(P5_ROOT) {
                P5_ROOT
            } else {
                ROOT
            },
        );
        ck(setup::private_directory(&root), "DPOS_P3_PRIVATE_ROOT")?;
        need(
            input.starts_with(&root) && output.starts_with(&root),
            "DPOS_P3_EXACT_ROOT",
        )?;
        match stage {
            "identity" => identities(&root, input, output),
            "prepare" => prepare(&root, input, output),
            "finish" => finish(&root, input, output),
            "adopt" | "request" | "payments" if p5(&root) => {
                super::p5_fixture::run(stage, &root, input, output)
            }
            _ => Err("DPOS_P3_STAGE".into()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn prepared() -> PreparedP3 {
            let network = [31; 32];
            let key = |n| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
            PreparedP3 {
                schema: "cec-dpos-s05-p3-genesis-prepared-v1".into(),
                bootstrap_hex: hex::encode(
                    Bootstrap {
                        network,
                        native_precision: 0,
                        admission_key: key(32),
                    }
                    .encode()
                    .unwrap(),
                ),
                registry_hex: String::new(),
                allocations_hex: String::new(),
                proof_hex: String::new(),
                policy_hex: String::new(),
                registration_context_hex: String::new(),
                protocol_minimum: 1_000_000,
                registrations: (0..4)
                    .map(|i| Registration {
                        pool_hex: hex::encode(gp::stable_pool_id(network, key(40 + i))),
                        operator_hex: hex::encode(key(40 + i)),
                        consensus_hex: hex::encode(key(50 + i)),
                        financial_owner_hex: hex::encode({
                            let mut owner = [0; 32];
                            owner[0] = i + 1;
                            owner
                        }),
                        initial_commission: RATES[i as usize],
                        commission: RATES[i as usize],
                        maximum_commission: RATES[i as usize],
                        self_bond_minimum: 1_000_000,
                        metadata: "CEC DPoS S05 P3 isolated development".into(),
                        sequence: 0,
                        paused: false,
                        retired: false,
                    })
                    .collect(),
            }
        }

        #[test]
        fn swaps_s18_fresh_stock_keeps_partitions_and_independent_reweight_custody() {
            for selected_root in cec_core::pndr_swaps_s18_binding::ROOTS {
                check_swaps_s18_fresh_stock_keeps_partitions_and_independent_reweight_custody(
                    selected_root,
                );
            }
        }

        fn check_swaps_s18_fresh_stock_keeps_partitions_and_independent_reweight_custody(
            selected_root: &str,
        ) {
            let owner = |n| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let root = Path::new(selected_root);
            assert!(swaps_s18(root));
            assert!(!swaps_s18(&root.parent().unwrap().join("r1")));
            assert!(!swaps_s09(root));
            let actors = [owner(1), owner(2), owner(3), owner(8)];
            let validators = [owner(5), owner(6), owner(7), owner(8)];
            let reserve = owner(9);
            let mut allocations =
                allocation_plan(root, &actors, reserve, Some(validators[1])).unwrap();
            independent_bond_owners(root, &mut allocations, &actors, &validators, reserve).unwrap();
            assert_eq!(allocations.len(), 15);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            for (actor, expected) in actors[..3].iter().zip([vec![1000], vec![30], vec![40, 30]]) {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE && a.owner == *actor)
                        .map(|a| a.amount)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            for (i, ordinal) in ORDINALS.into_iter().enumerate() {
                let allocation = allocations
                    .iter()
                    .find(|a| a.asset == NATIVE && a.ordinal == ordinal)
                    .unwrap();
                assert!(allocation.owner == validators[i]);
                assert_eq!(allocation.amount, BONDS[i]);
            }
            let fee = allocations
                .iter()
                .find(|a| a.asset == NATIVE && a.ordinal == S18_DPOS_FEE_ORDINAL)
                .unwrap();
            assert!(fee.owner == validators[3]);
            assert_eq!(fee.amount, S18_DPOS_FEE_ATOMS);
            assert_eq!(
                allocations
                    .iter()
                    .find(|a| a.asset == NATIVE && a.ordinal == 5)
                    .unwrap()
                    .amount,
                146_000_000_000_000 - 1100 - S18_DPOS_FEE_ATOMS
            );
            assert!(
                allocations
                    .iter()
                    .filter(|a| a.asset != NATIVE)
                    .all(|a| a.owner == reserve)
            );
            assert!(supply::encode_allocations(&allocations).is_ok());
            let mut crossed = validators;
            crossed[0] = actors[0];
            assert!(
                independent_bond_owners(root, &mut allocations, &actors, &crossed, reserve)
                    .is_err()
            );
            assert!(allocation_plan(root, &actors, reserve, None).is_err());
            let mut current = prepared();
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S18 isolated development".into();
            }
            let selected = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(selected.config.classes.len(), 15);
            assert_eq!(
                owner_instructions(root)
                    .iter()
                    .map(|row| row.1)
                    .collect::<Vec<_>>(),
                ["validator0", "validator1", "validator2", "validator3"]
            );
            let old = genesis_plan(&prepared(), [1; 32]).unwrap();
            assert_ne!(selected.config.campaign, old.config.campaign);
            assert_ne!(selected.config.rules, old.config.rules);
            assert_ne!(selected.config.cutoff_policy, old.config.cutoff_policy);
            current.protocol_minimum = BONDS[3];
            for registration in &mut current.registrations {
                registration.self_bond_minimum = current.protocol_minimum;
            }
            assert!(genesis_plan(&current, [1; 32]).is_err());
            current.schema = "cec-swaps-s09-genesis-prepared-v1".into();
            assert!(genesis_plan(&current, [1; 32]).is_err());
            assert_eq!(RATES[3], 1_000_000);
            assert!(BONDS[3] - S18_DPOS_EXIT_ATOMS >= prepared().protocol_minimum);
        }

        #[test]
        fn swaps_s18_genesis_binds_the_fully_verified_original_root() {
            use cec_core::pndr_swaps_s18_binding as selected;
            for route in selected::ROUTES {
                let root = Path::new(route.root);
                let raw = json!({
                    "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
                    "validator_keys_hex":([4u8,5,6,7]).map(|n|hex::encode([n;32])),
                    "owners": ([("alice","p",1u8),("bob","q",2),("carol","r",3),("validator3","validator3",7)])
                        .into_iter().map(|(owner,role,n)|json!({"owner":owner,"owner_key_hex":hex::encode([n;32]),
                            "owner_root":root.join("w").join(role).join("account"),"endpoint_root":root.join(role)})).collect::<Vec<_>>(),
                    "workers":selected::ROLES.into_iter().enumerate().map(|(n,role)|(role.to_owned(),json!({
                        "path":format!("/immutable/{role}"),"sha256_hex":hex::encode([n as u8+10;32]),"abi":selected::abi(role)})))
                        .collect::<serde_json::Map<_,_>>()});
                assert!(s18_genesis_binding(root, &raw).is_ok());
                for other in selected::ROUTES.into_iter().filter(|other| *other != route) {
                    assert!(s18_genesis_binding(Path::new(other.root), &raw).is_err());
                    let mut crossed = raw.clone();
                    crossed["owners"][1]["endpoint_root"] = json!(Path::new(other.root).join("q"));
                    assert!(s18_genesis_binding(root, &crossed).is_err());
                }
                for bad_root in [
                    format!("{}/.", route.root),
                    format!("{}/", route.root),
                    format!("{}-other", route.root),
                    route.root.replace("/r2", "/r1").replace("/r3", "/r1"),
                ] {
                    assert!(s18_genesis_binding(Path::new(&bad_root), &raw).is_err());
                }
            }
        }

        #[test]
        fn swaps_s09_zero_buyer_keeps_supply_and_separates_all_validator_bonds() {
            let owner = |n: u8| {
                let mut b = [0; 32];
                b[0] = n;
                FieldBytes::new(b).unwrap()
            };
            let actors = [owner(1), owner(2), owner(3), owner(8)];
            let validators = [owner(5), owner(6), owner(7), owner(8)];
            let reserve = owner(9);
            let root = Path::new(cec_core::pndr_swaps_s09_binding::RUN_ROOT);
            let mut allocations =
                allocation_plan(root, &actors, reserve, Some(validators[1])).unwrap();
            s09_bond_owners(&mut allocations, &actors, &validators, reserve).unwrap();
            assert_eq!(allocations.len(), 13);
            assert!(allocations.iter().all(|a| a.owner != actors[1]));
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            assert_eq!(
                allocations
                    .iter()
                    .find(|a| a.asset == NATIVE && a.ordinal == 5)
                    .unwrap()
                    .amount,
                146_000_000_000_000 - 1070
            );
            for (i, ordinal) in ORDINALS.into_iter().enumerate() {
                let a = allocations
                    .iter()
                    .find(|a| a.asset == NATIVE && a.ordinal == ordinal)
                    .unwrap();
                assert!(a.owner == validators[i]);
                assert_eq!(a.amount, BONDS[i]);
            }
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE && a.owner == actors[0])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>(),
                vec![1000]
            );
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE && a.owner == actors[2])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>(),
                vec![40, 30]
            );
            assert!(supply::encode_allocations(&allocations).is_ok());
            assert!(allocation_plan(root, &actors, reserve, None).is_err());
            let mut crossed = validators;
            crossed[1] = actors[1];
            assert!(s09_bond_owners(&mut allocations, &actors, &crossed, reserve).is_err());
            let mut prepared = prepared();
            prepared.schema = schema(root, "genesis-prepared");
            for r in &mut prepared.registrations {
                r.metadata = "CEC SWAPS S09 isolated development".into();
            }
            let plan = genesis_plan(&prepared, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 13);
            assert_eq!(
                owner_instructions(root)
                    .iter()
                    .map(|x| x.1)
                    .collect::<Vec<_>>(),
                vec!["validator0", "validator1", "validator2", "validator3"]
            );
            prepared.schema = "cec-swaps-s07-genesis-prepared-v1".into();
            assert!(genesis_plan(&prepared, [1; 32]).is_err());
        }
        #[test]
        fn swaps_s08_fresh_constructor_keeps_principal_and_fee_notes_and_distinct_domains() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
            assert!(swaps_s08(root));
            assert!(!s04(root));
            assert!(!swaps_s06(root));
            assert!(!swaps_s08(&root.parent().unwrap().join("r3")));
            assert!(!swaps_s08(&root.parent().unwrap().join("r1")));
            assert!(!swaps_s08(&root.parent().unwrap().join("r4")));
            assert_eq!(
                schema(root, "genesis-pop-result"),
                "cec-swaps-s08-genesis-pop-result-v1"
            );
            let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 14);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            let instructions = owner_instructions(root);
            for (i, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE
                            && a.owner == owners[i]
                            && !instructions.iter().any(|x| x.0 == a.ordinal))
                        .map(|a| a.amount)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == [1; 32] && a.owner == owners[0])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>(),
                vec![700]
            );
            let mut current = prepared();
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S08 isolated development".into();
            }
            let plan = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 14);
            current.schema = "cec-swaps-s04-genesis-prepared-v1".into();
            assert!(genesis_plan(&current, [1; 32]).is_err());
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S04 isolated development".into();
            }
            assert!(genesis_plan(&current, [1; 32]).is_err());
            let s04_plan = genesis_plan(
                &PreparedP3 {
                    schema: "cec-swaps-s04-genesis-prepared-v1".into(),
                    ..current
                },
                [1; 32],
            )
            .unwrap();
            assert_ne!(plan.config.campaign, s04_plan.config.campaign);
            assert_ne!(plan.config.rules, s04_plan.config.rules);
            assert_ne!(plan.config.cutoff_policy, s04_plan.config.cutoff_policy);
        }
        #[test]
        fn swaps_s07_fresh_constructor_keeps_principal_and_fee_notes_and_distinct_domains() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(cec_core::pndr_swaps_s07_binding::RUN_ROOT);
            assert!(swaps_s07(root));
            assert!(!s04(root));
            assert!(!swaps_s06(root));
            assert!(!swaps_s07(&root.parent().unwrap().join("r3")));
            assert!(!swaps_s07(&root.parent().unwrap().join("r2")));
            assert!(!swaps_s07(&root.parent().unwrap().join("r4")));
            assert_eq!(
                schema(root, "genesis-pop-result"),
                "cec-swaps-s07-genesis-pop-result-v1"
            );
            let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 14);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            let instructions = owner_instructions(root);
            for (i, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE
                            && a.owner == owners[i]
                            && !instructions.iter().any(|x| x.0 == a.ordinal))
                        .map(|a| a.amount)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == [1; 32] && a.owner == owners[0])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>(),
                vec![700]
            );
            let mut current = prepared();
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S07 isolated development".into();
            }
            let plan = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 14);
            current.schema = "cec-swaps-s04-genesis-prepared-v1".into();
            assert!(genesis_plan(&current, [1; 32]).is_err());
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S04 isolated development".into();
            }
            assert!(genesis_plan(&current, [1; 32]).is_err());
            let s04_plan = genesis_plan(
                &PreparedP3 {
                    schema: "cec-swaps-s04-genesis-prepared-v1".into(),
                    ..current
                },
                [1; 32],
            )
            .unwrap();
            assert_ne!(plan.config.campaign, s04_plan.config.campaign);
            assert_ne!(plan.config.rules, s04_plan.config.rules);
            assert_ne!(plan.config.cutoff_policy, s04_plan.config.cutoff_policy);
        }
        #[test]
        fn swaps_s06_fresh_constructor_keeps_principal_and_fee_notes_and_distinct_domains() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(cec_core::pndr_swaps_s06_binding::RUN_ROOT);
            assert!(swaps_s06(root));
            assert!(!s04(root));
            assert!(!swaps_s06(&root.parent().unwrap().join("r1")));
            assert!(!swaps_s06(&root.parent().unwrap().join("r2")));
            assert!(!swaps_s06(&root.parent().unwrap().join("r4")));
            assert_eq!(
                schema(root, "genesis-pop-result"),
                "cec-swaps-s06-genesis-pop-result-v1"
            );
            let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 14);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            let instructions = owner_instructions(root);
            for (i, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE
                            && a.owner == owners[i]
                            && !instructions.iter().any(|x| x.0 == a.ordinal))
                        .map(|a| a.amount)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == [1; 32] && a.owner == owners[0])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>(),
                vec![700]
            );
            let mut current = prepared();
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S06 isolated development".into();
            }
            let plan = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 14);
            current.schema = "cec-swaps-s04-genesis-prepared-v1".into();
            assert!(genesis_plan(&current, [1; 32]).is_err());
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S04 isolated development".into();
            }
            assert!(genesis_plan(&current, [1; 32]).is_err());
            let s04_plan = genesis_plan(
                &PreparedP3 {
                    schema: "cec-swaps-s04-genesis-prepared-v1".into(),
                    ..current
                },
                [1; 32],
            )
            .unwrap();
            assert_ne!(plan.config.campaign, s04_plan.config.campaign);
            assert_ne!(plan.config.rules, s04_plan.config.rules);
            assert_ne!(plan.config.cutoff_policy, s04_plan.config.cutoff_policy);
        }
        #[test]
        fn s05_fresh_constructor_keeps_principal_and_fee_notes_and_distinct_domains() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(cec_core::pndr_swaps_s05_binding::RUN_ROOT);
            assert!(s05(root));
            assert!(!s04(root));
            assert!(!s05(&root.parent().unwrap().join("r2")));
            assert_eq!(
                schema(root, "genesis-pop-result"),
                "cec-swaps-s05-genesis-pop-result-v1"
            );
            let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 14);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            let instructions = owner_instructions(root);
            for (i, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE
                            && a.owner == owners[i]
                            && !instructions.iter().any(|x| x.0 == a.ordinal))
                        .map(|a| a.amount)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == [1; 32] && a.owner == owners[0])
                    .map(|a| a.amount)
                    .collect::<Vec<_>>(),
                vec![700]
            );
            let mut current = prepared();
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S05 isolated development".into();
            }
            let plan = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 14);
            current.schema = "cec-swaps-s04-genesis-prepared-v1".into();
            assert!(genesis_plan(&current, [1; 32]).is_err());
            current.schema = schema(root, "genesis-prepared");
            for registration in &mut current.registrations {
                registration.metadata = "CEC SWAPS S04 isolated development".into();
            }
            assert!(genesis_plan(&current, [1; 32]).is_err());
            let s04_plan = genesis_plan(
                &PreparedP3 {
                    schema: "cec-swaps-s04-genesis-prepared-v1".into(),
                    ..current
                },
                [1; 32],
            )
            .unwrap();
            assert_ne!(plan.config.campaign, s04_plan.config.campaign);
            assert_ne!(plan.config.rules, s04_plan.config.rules);
            assert_ne!(plan.config.cutoff_policy, s04_plan.config.cutoff_policy);
        }

        #[test]
        fn s04_fresh_constructor_funds_owners_and_keeps_partitions() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            for selected in cec_core::pndr_swaps_s04_binding::ROOTS {
                let root = Path::new(selected);
                assert_eq!(
                    schema(root, "genesis-prepared"),
                    "cec-swaps-s04-genesis-prepared-v1"
                );
                let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
                assert_eq!(allocations.len(), 14);
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE)
                        .map(|a| a.amount)
                        .sum::<u64>(),
                    supply::GENESIS_CEC as u64
                );
                let instructions = owner_instructions(root);
                for (i, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                    assert_eq!(
                        allocations
                            .iter()
                            .filter(|a| a.asset == NATIVE
                                && a.owner == owners[i]
                                && !instructions.iter().any(|x| x.0 == a.ordinal))
                            .map(|a| a.amount)
                            .collect::<Vec<_>>(),
                        expected
                    );
                }
                assert!(
                    allocations
                        == allocation_plan(
                            Path::new(cec_core::pndr_swaps_s04_binding::PREFLIGHT_ROOT),
                            &owners,
                            owner(5),
                            None
                        )
                        .unwrap()
                );
                let mut current = prepared();
                current.schema = "cec-swaps-s04-genesis-prepared-v1".into();
                for registration in &mut current.registrations {
                    registration.metadata = "CEC SWAPS S04 isolated development".into();
                }
                let plan = genesis_plan(&current, [1; 32]).unwrap();
                assert_eq!(plan.config.classes.len(), 14);
                current.schema = "cec-nam-s12-genesis-prepared-v1".into();
                assert!(genesis_plan(&current, [1; 32]).is_err());
            }
        }

        #[test]
        fn s06_fresh_constructor_funds_owners_and_keeps_partitions() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(cec_core::pndr_dpos_s06_binding::RUN_ROOT);
            assert_eq!(
                schema(root, "genesis-prepared"),
                "cec-dpos-s06-genesis-prepared-v1"
            );
            let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 14);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            let instructions = owner_instructions(root);
            for (i, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == NATIVE
                            && a.owner == owners[i]
                            && !instructions.iter().any(|x| x.0 == a.ordinal))
                        .map(|a| a.amount)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            assert!(
                allocations
                    == allocation_plan(
                        Path::new(cec_core::pndr_dpos_s06_binding::PREFLIGHT_ROOT),
                        &owners,
                        owner(5),
                        None
                    )
                    .unwrap()
            );
            for selected in cec_core::pndr_dpos_s06_binding::VIEW_INTEGRATED_ROOTS
                .into_iter()
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S05_ROOTS)
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S07_ROOTS)
                .chain(cec_core::pndr_dpos_s06_binding::WALLET_W03_S08_ROOTS)
            {
                let selected = Path::new(selected);
                assert_eq!(
                    schema(selected, "genesis-prepared"),
                    "cec-dpos-s06-genesis-prepared-v1"
                );
                assert!(allocation_plan(selected, &owners, owner(5), None).unwrap() == allocations);
                assert!(owner_instructions(selected) == instructions);
            }
            let mut current = prepared();
            current.schema = "cec-dpos-s06-genesis-prepared-v1".into();
            for registration in &mut current.registrations {
                registration.metadata = "CEC DPoS S06 isolated development".into();
            }
            let plan = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 14);
            current.schema = "cec-nam-s12-genesis-prepared-v1".into();
            assert!(genesis_plan(&current, [1; 32]).is_err());
        }

        #[test]
        fn gui_s07_r2_allocations_match_signed_classes() {
            use cec_core::pndr_dpos_s06_binding::{GUI_S07_R1_ROOT, GUI_S07_R2_ROOT, GUI_S07_R3_ROOT};

            let owner = |n| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let reserve = owner(5);
            let root = Path::new(GUI_S07_R2_ROOT);
            let mut selected = prepared();
            selected.schema = schema(root, "genesis-prepared");
            for registration in &mut selected.registrations {
                registration.metadata = "CEC DPoS S06 isolated development".into();
            }
            let plan = genesis_plan(&selected, [1; 32]).unwrap();
            let allocations = allocation_plan(root, &owners, reserve, None).unwrap();
            assert_eq!(allocations.len(), plan.config.classes.len());
            assert!(allocations == allocation_plan(Path::new(GUI_S07_R3_ROOT), &owners, reserve, None).unwrap());
            let tokens: Vec<_> = allocations.iter().zip(plan.config.classes).filter_map(
                |(row, class)| (class == gp::AllocationClass::Token).then_some((row.asset, row.amount, row.owner)),
            ).collect();
            assert!(tokens == [
                ([1; 32], 85, owners[0]),
                ([1; 32], 1, reserve),
                ([1; 32], 1, reserve),
                ([1; 32], 1, reserve),
            ]);
            assert_eq!(allocation_plan(Path::new(GUI_S07_R1_ROOT), &owners, reserve, None).unwrap().len(),
                       allocations.len() - 3);
        }

        #[test]
        fn managed_s06_has_three_disjoint_existing_payer_allocations() {
            let owners = [1, 2, 3, 4].map(|identity| {
                let mut bytes = [0; 32];
                bytes[0] = identity;
                FieldBytes::new(bytes).unwrap()
            });
            let mut bytes = [0; 32];
            bytes[0] = 5;
            let reserve = FieldBytes::new(bytes).unwrap();
            let root = Path::new(cec_core::pndr_dpos_s06_binding::FINANCIAL_ROOTS[1]);
            let allocations = allocation_plan(root, &owners, reserve, None).unwrap();
            let liquid = allocations.iter()
                .filter(|row| row.asset == NATIVE && row.owner == owners[0]
                    && !ORDINALS.contains(&row.ordinal))
                .map(|row| (row.ordinal, row.amount))
                .collect::<Vec<_>>();
            assert_eq!(liquid, [(6, 1000), (8, 40), (9, 30)]);
            assert_eq!(allocations.iter().filter(|row| row.asset == NATIVE)
                .map(|row| row.amount as u128).sum::<u128>(), supply::GENESIS_CEC);
        }

        #[test]
        fn gui_s25_genesis_funds_only_independent_payer_and_never_installed_q() {
            let owner = |identity| {
                let mut key = [0; 32];
                key[0] = identity;
                FieldBytes::new(key).unwrap()
            };
            let owners = [1, 2, 3, 4].map(owner);
            let reserve = owner(5);
            let run = Path::new(cec_core::pndr_wallet_gui_s25_binding::RUN_ROOT);
            let allocations = allocation_plan(run, &owners, reserve, None).unwrap();
            // Preparation replaces the four bond rows with exact independent
            // pool keys. The unopened installed q has no liquid allocation.
            assert!(allocations.iter().all(|row| row.owner != owners[1]
                || (row.asset == NATIVE && ORDINALS.contains(&row.ordinal))));
            assert_eq!(
                allocations.iter()
                    .filter(|row| row.asset == NATIVE && row.owner == owners[0] && !ORDINALS.contains(&row.ordinal))
                    .map(|row| row.amount)
                    .sum::<u64>(),
                1070,
            );
            assert!(
                allocations == allocation_plan(
                    Path::new(cec_core::pndr_dpos_s06_binding::GUI_S18_R1_ROOT),
                    &owners, reserve, None,
                ).unwrap(),
            );
        }

        #[test]
        fn s12_exact_liquid_manifest_keeps_partitions_and_no_bob_funding() {
            let owner = |n: u8| {
                let mut b = [0; 32];
                b[0] = n;
                FieldBytes::new(b).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(cec_core::pndr_nam_s12_binding::RUN_ROOT);
            let allocations = allocation_plan(root, &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 12);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            let instructions = owner_instructions(root);
            for (index, expected) in [(0, vec![1000]), (1, vec![]), (2, vec![100])] {
                let liquid = allocations
                    .iter()
                    .filter(|a| {
                        a.asset == NATIVE
                            && a.owner == owners[index]
                            && !instructions.iter().any(|i| i.0 == a.ordinal)
                    })
                    .map(|a| a.amount)
                    .collect::<Vec<_>>();
                assert_eq!(liquid, expected);
            }
            for (asset, total) in [([1; 32], 1400), ([2; 32], 1800)] {
                assert_eq!(
                    allocations
                        .iter()
                        .filter(|a| a.asset == asset)
                        .map(|a| a.amount)
                        .sum::<u64>(),
                    total
                );
            }
            assert!(
                allocations
                    == allocation_plan(
                        Path::new(cec_core::pndr_nam_s12_binding::PREFLIGHT_ROOT),
                        &owners,
                        owner(5),
                        None
                    )
                    .unwrap()
            );
            let mut current = prepared();
            current.schema = "cec-nam-s12-genesis-prepared-v1".into();
            for registration in &mut current.registrations {
                registration.metadata = "CEC NAM S12 isolated development".into();
            }
            let plan = genesis_plan(&current, [1; 32]).unwrap();
            assert_eq!(plan.config.classes.len(), 12);
            assert_eq!(
                plan.config
                    .classes
                    .iter()
                    .filter(|c| **c == gp::AllocationClass::Token)
                    .count(),
                4
            );
            assert_eq!(
                plan.config
                    .classes
                    .iter()
                    .filter(|c| **c == gp::AllocationClass::PeerLync)
                    .count(),
                1
            );
        }

        #[test]
        fn s10_liquid_notes_and_tokens_preserve_native_partitions() {
            let owner = |n: u8| {
                let mut b = [0; 32];
                b[0] = n;
                FieldBytes::new(b).unwrap()
            };
            let owners = [owner(1), owner(2), owner(3), owner(4)];
            let allocations =
                allocation_plan(Path::new(S10_ROOT), &owners, owner(5), None).unwrap();
            assert_eq!(allocations.len(), 14);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE)
                    .map(|a| a.amount)
                    .sum::<u64>(),
                supply::GENESIS_CEC as u64
            );
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == [1; 32])
                    .map(|a| a.amount)
                    .sum::<u64>(),
                1400
            );
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == [2; 32])
                    .map(|a| a.amount)
                    .sum::<u64>(),
                1800
            );
            let instructions = owner_instructions(Path::new(S10_ROOT));
            assert_eq!(instructions.len(), 4);
            assert_eq!(
                instructions.iter().map(|i| i.3).sum::<u64>(),
                4_000_000_000_000
            );
            for (index, expected) in [(0, vec![1000]), (1, vec![30]), (2, vec![40, 30])] {
                let actual = allocations
                    .iter()
                    .filter(|a| {
                        a.asset == NATIVE
                            && a.owner == owners[index]
                            && !instructions.iter().any(|i| i.0 == a.ordinal)
                    })
                    .map(|a| a.amount)
                    .collect::<Vec<_>>();
                assert_eq!(actual, expected);
            }
            let mut value = prepared();
            let prior = genesis_plan(&value, [1; 32]).unwrap();
            value.schema = "cec-nam-s10-genesis-prepared-v1".into();
            for registration in &mut value.registrations {
                registration.metadata = "CEC NAM S10 isolated development".into();
            }
            let selected = genesis_plan(&value, [1; 32]).unwrap();
            assert_eq!(selected.config.classes.len(), allocations.len());
            assert_ne!(selected.config.campaign, prior.config.campaign);
            assert_eq!(selected.config.schedule.interval_blocks, 1_000_000);
            // Exercise the actual initializer boundary, including allocation
            // classes. Counts and total supply alone cannot establish this.
            let bootstrap = hex::decode(&value.bootstrap_hex).unwrap();
            let admission = Bootstrap::decode(&bootstrap).unwrap().admission_key;
            let registry = supply::encode_registry(
                &NativeSupply {
                    precision: 0,
                    genesis_issued: supply::GENESIS_CEC,
                    future_issued: 0,
                    burned: 0,
                    eligible_rewards: 0,
                },
                &[
                    TokenRecord {
                        asset: [1; 32],
                        precision: 0,
                        issuer: admission,
                        policy: SupplyPolicy::LifetimeCap(2000),
                        lifetime_issued: 1400,
                        burned: 0,
                        authority_nonce: 0,
                    },
                    TokenRecord {
                        asset: [2; 32],
                        precision: 0,
                        issuer: admission,
                        policy: SupplyPolicy::IssuerManaged,
                        lifetime_issued: 1800,
                        burned: 0,
                        authority_nonce: 0,
                    },
                ],
            )
            .unwrap();
            let declarations = supply::encode_allocations(&allocations).unwrap();
            let config = GenesisConfig {
                bootstrap: &bootstrap,
                registry: &registry,
                allocations: &declarations,
            };
            let state = AllocationState::initialize(&config, &config).unwrap();
            assert!(
                selected
                    .registration_context(&state, [1; 32], [2; 32])
                    .is_ok()
            );
            let peer = allocations
                .iter()
                .zip(&selected.config.classes)
                .filter(|(_, class)| **class == gp::AllocationClass::PeerLync)
                .collect::<Vec<_>>();
            assert_eq!(peer.len(), 1);
            assert_eq!(peer[0].0.amount, 50_000_000_000_000);
            assert_eq!(peer[0].0.owner.bytes(), owner(5).bytes());
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.asset == NATIVE && a.owner == owner(5))
                    .map(|a| a.amount)
                    .sum::<u64>()
                    - 45_000_000_000_000,
                151_000_000_000_000 - 1100
            );
            let mut malformed = genesis_plan(&value, [1; 32]).unwrap();
            malformed.config.classes[10] = gp::AllocationClass::PublicRecipient;
            assert!(
                malformed
                    .registration_context(&state, [1; 32], [2; 32])
                    .is_err()
            );
            let mut malformed = genesis_plan(&value, [1; 32]).unwrap();
            malformed.config.classes[1] = gp::AllocationClass::PublicInventory;
            malformed.config.classes[2] = gp::AllocationClass::PeerLync;
            assert!(
                malformed
                    .registration_context(&state, [1; 32], [2; 32])
                    .is_err()
            );
            assert!(
                allocation_plan(
                    Path::new(cec_core::pndr_nam_s10_binding::PREFLIGHT_ROOT),
                    &owners,
                    owner(5),
                    None
                )
                .unwrap()
                    == allocations
            );
        }

        #[test]
        fn p7_preserves_partition_allocations_and_has_a_distinct_domain() {
            let owner = |n: u64| {
                let mut bytes = [0; 32];
                bytes[..8].copy_from_slice(&n.to_le_bytes());
                FieldBytes::new(bytes).unwrap()
            };
            let pools = [owner(1), owner(2), owner(3), owner(4)];
            let allocations =
                allocation_plan(Path::new(P7_ROOT), &pools, owner(5), Some(owner(6))).unwrap();
            assert_eq!(allocations.len(), 6);
            assert_eq!(
                allocations.iter().map(|a| a.amount).sum::<u64>(),
                200_000_000_000_000
            );
            assert_eq!(
                allocations
                    .iter()
                    .filter(|a| a.owner == owner(6))
                    .map(|a| a.amount)
                    .sum::<u64>(),
                BONDS[1]
            );
            assert_eq!(allocations[0].amount, 100_000_000_000_000 - BONDS[1]);
            assert_eq!(allocations[2].amount, 50_000_000_000_000);
            let instructions = owner_instructions(Path::new(P7_ROOT));
            assert_eq!(instructions.len(), 4);
            let operator = instructions
                .iter()
                .find(|(ordinal, ..)| *ordinal == 5)
                .unwrap();
            assert_eq!(
                (operator.1, operator.2, operator.3),
                ("operator", 1, BONDS[1])
            );
            assert!(operator.4 == gp::Role::SelfBond);
            let bonded = instructions.iter().map(|row| row.3).sum::<u64>();
            let locked = 45_000_000_000_000u64;
            let liquid = allocations.iter().map(|a| a.amount).sum::<u64>() - bonded - locked;
            assert_eq!(
                (liquid, bonded, locked),
                (151_000_000_000_000, 4_000_000_000_000, 45_000_000_000_000)
            );
            assert_eq!(allocations[5].amount - operator.3, 0);

            let mut value = prepared();
            let prior = genesis_plan(&value, [1; 32]).unwrap();
            value.schema = "cec-dpos-s05-p7-genesis-prepared-v1".into();
            for r in &mut value.registrations {
                r.metadata = "CEC DPoS S05 P7 isolated development".into();
            }
            let next = genesis_plan(&value, [1; 32]).unwrap();
            assert_ne!(prior.config.campaign, next.config.campaign);
            assert_ne!(prior.config.rules, next.config.rules);
            assert_ne!(prior.config.cutoff_policy, next.config.cutoff_policy);
            assert_eq!(next.config.classes.len(), 6);
            assert_eq!(next.registrations.len(), 4);
        }

        #[test]
        fn p10_original_owner_partition_matches_p9_economics_with_distinct_authority() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let pools = [owner(1), owner(2), owner(3), owner(4)];
            let p9_allocations =
                allocation_plan(Path::new(P9_ROOT), &pools, owner(5), Some(owner(6))).unwrap();
            let p10_allocations =
                allocation_plan(Path::new(P10_ROOT), &pools, owner(5), Some(owner(6))).unwrap();
            assert_eq!(bonds(Path::new(P10_ROOT)), P9_BONDS);
            assert_eq!(rates(Path::new(P10_ROOT)), P9_RATES);
            assert_eq!(
                p10_allocations.iter().map(|a| a.amount).collect::<Vec<_>>(),
                p9_allocations.iter().map(|a| a.amount).collect::<Vec<_>>()
            );
            let instructions = owner_instructions(Path::new(P10_ROOT));
            assert_eq!(
                instructions.iter().map(|a| u128::from(a.3)).sum::<u128>(),
                10_000_000
            );
            let original = instructions.iter().find(|row| row.1 == "operator").unwrap();
            assert_eq!((original.0, original.2, original.3), (5, 1, 3_000_000));
            assert!(original.4 == gp::Role::SelfBond);
            assert_eq!(
                p10_allocations
                    .iter()
                    .filter(|a| a.owner == owner(6))
                    .map(|a| a.amount)
                    .sum::<u64>(),
                original.3
            );
            let mut value = prepared();
            value.schema = "cec-dpos-s05-p9-genesis-prepared-v1".into();
            for (i, r) in value.registrations.iter_mut().enumerate() {
                r.initial_commission = P9_RATES[i];
                r.commission = P9_RATES[i];
                r.maximum_commission = P9_RATES[i];
                r.metadata = "CEC DPoS S05 P9 isolated development".into();
            }
            let p9 = genesis_plan(&value, [1; 32]).unwrap();
            value.schema = "cec-dpos-s05-p10-genesis-prepared-v1".into();
            assert!(genesis_plan(&value, [1; 32]).is_err());
            for r in &mut value.registrations {
                r.metadata = "CEC DPoS S05 P10 isolated development".into();
            }
            let p10 = genesis_plan(&value, [1; 32]).unwrap();
            assert_ne!(p9.config.campaign, p10.config.campaign);
            assert_ne!(p9.config.rules, p10.config.rules);
            assert_ne!(p9.config.cutoff_policy, p10.config.cutoff_policy);
            assert!(p10.config.classes == p9.config.classes);
            assert_eq!(
                schema(Path::new(P10_ROOT), "identity"),
                "cec-dpos-s05-p10-identity-v1"
            );
        }

        #[test]
        fn p11_share_recovery_uses_fresh_authority_and_zero_liquid_owner() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let pools = [owner(1), owner(2), owner(3), owner(4)];
            let root = Path::new(P11_ROOT);
            let allocations = allocation_plan(root, &pools, owner(5), Some(owner(6))).unwrap();
            let instructions = owner_instructions(root);
            assert_eq!(bonds(root), BONDS);
            assert_eq!(rates(root), RATES);
            assert_eq!(
                allocations.iter().map(|row| row.amount).sum::<u64>(),
                200_000_000_000_000
            );
            let original = instructions.iter().find(|row| row.1 == "operator").unwrap();
            assert_eq!((original.0, original.2, original.3), (5, 1, BONDS[1]));
            assert!(original.4 == gp::Role::SelfBond);
            assert_eq!(
                allocations
                    .iter()
                    .filter(|row| row.owner == owner(6))
                    .map(|row| row.amount)
                    .sum::<u64>(),
                original.3
            );
            let bonded = instructions.iter().map(|row| row.3).sum::<u64>();
            let locked = 45_000_000_000_000u64;
            let liquid = allocations.iter().map(|row| row.amount).sum::<u64>() - bonded - locked;
            assert_eq!(
                (liquid, bonded, locked),
                (151_000_000_000_000, 4_000_000_000_000, 45_000_000_000_000)
            );
            assert_eq!(allocations[5].amount - original.3, 0);
            assert_eq!(schema(root, "identity"), "cec-dpos-s05-p11-identity-v1");
            let mut value = prepared();
            value.schema = "cec-dpos-s05-p7-genesis-prepared-v1".into();
            for row in &mut value.registrations {
                row.metadata = "CEC DPoS S05 P7 isolated development".into();
            }
            let prior = genesis_plan(&value, [1; 32]).unwrap();
            value.schema = "cec-dpos-s05-p11-genesis-prepared-v1".into();
            assert!(genesis_plan(&value, [1; 32]).is_err());
            for row in &mut value.registrations {
                row.metadata = "CEC DPoS S05 P11 isolated development".into();
            }
            let next = genesis_plan(&value, [1; 32]).unwrap();
            assert_ne!(prior.config.campaign, next.config.campaign);
            assert_ne!(prior.config.rules, next.config.rules);
            assert_ne!(prior.config.cutoff_policy, next.config.cutoff_policy);
            assert!(next.config.classes == prior.config.classes);
        }

        #[test]
        fn p9_resized_genesis_preserves_classes_and_zero_liquid_owner() {
            let owner = |n: u8| {
                let mut bytes = [0; 32];
                bytes[0] = n;
                FieldBytes::new(bytes).unwrap()
            };
            let pools = [owner(1), owner(2), owner(3), owner(4)];
            let operator = owner(6);
            let allocations =
                allocation_plan(Path::new(P9_ROOT), &pools, owner(5), Some(operator)).unwrap();
            let instructions = owner_instructions(Path::new(P9_ROOT));
            assert_eq!(
                bonds(Path::new(P9_ROOT)),
                [4_000_000, 3_000_000, 2_000_000, 1_000_000]
            );
            assert_eq!(rates(Path::new(P9_ROOT)), [0, 333_333, 500_000, 1_000_000]);
            assert_eq!(instructions.len(), 4);
            let bonded = instructions
                .iter()
                .map(|row| u128::from(row.3))
                .sum::<u128>();
            assert_eq!(bonded, 10_000_000);
            assert_eq!(allocations.len(), 6);
            assert_eq!(
                allocations
                    .iter()
                    .map(|a| u128::from(a.amount))
                    .sum::<u128>(),
                supply::GENESIS_CEC
            );
            let operator_allocation = allocations
                .iter()
                .filter(|a| a.owner == operator)
                .collect::<Vec<_>>();
            assert_eq!(operator_allocation.len(), 1);
            assert_eq!(
                (
                    operator_allocation[0].ordinal,
                    operator_allocation[0].amount
                ),
                (5, 3_000_000)
            );
            let instruction = instructions.iter().find(|row| row.0 == 5).unwrap();
            assert_eq!(
                (instruction.1, instruction.2, instruction.3),
                ("operator", 1, 3_000_000)
            );
            assert!(instruction.4 == gp::Role::SelfBond);
            assert_eq!(operator_allocation[0].amount - instruction.3, 0);
            assert_eq!(155_000_000_000_000u128 - bonded, 154_999_990_000_000);

            let mut value = prepared();
            let prior = genesis_plan(&value, [1; 32]).unwrap();
            value.schema = "cec-dpos-s05-p9-genesis-prepared-v1".into();
            for (i, registration) in value.registrations.iter_mut().enumerate() {
                registration.initial_commission = P9_RATES[i];
                registration.commission = P9_RATES[i];
                registration.maximum_commission = P9_RATES[i];
                registration.metadata = "CEC DPoS S05 P9 isolated development".into();
            }
            let next = genesis_plan(&value, [1; 32]).unwrap();
            assert_ne!(prior.config.campaign, next.config.campaign);
            assert_ne!(prior.config.rules, next.config.rules);
            assert_ne!(prior.config.cutoff_policy, next.config.cutoff_policy);
            let peerlync = allocations
                .iter()
                .zip(&next.config.classes)
                .filter(|(_, class)| **class == gp::AllocationClass::PeerLync)
                .map(|(allocation, _)| u128::from(allocation.amount))
                .sum::<u128>();
            assert_eq!(peerlync, 50_000_000_000_000);
            assert_eq!(supply::GENESIS_CEC - peerlync, 150_000_000_000_000);
            assert_eq!(next.config.classes.len(), 6);
            assert_eq!(next.registrations.len(), 4);
            value.registrations[1].commission = RATES[1];
            assert!(genesis_plan(&value, [1; 32]).is_err());
            value.registrations[1].commission = P9_RATES[1];
            value.protocol_minimum = P9_BONDS[3] + 1;
            assert!(genesis_plan(&value, [1; 32]).is_err());
            assert!(allocation_plan(Path::new(P9_ROOT), &pools, owner(5), Some(pools[1])).is_err());
            assert!(allocation_plan(Path::new(P9_ROOT), &pools, owner(5), None).is_err());
        }

        #[test]
        fn p6_sender_has_only_1000_and_recipients_have_no_genesis_value() {
            let owner = |byte| {
                FieldBytes::new({
                    let mut value = [0; 32];
                    value[0] = byte;
                    value
                })
                .unwrap()
            };
            let pools = [owner(1), owner(2), owner(3), owner(4)];
            let sender = owner(6);
            let recipient = owner(7);
            let onward = owner(8);
            let allocations =
                allocation_plan(Path::new(P6_ROOT), &pools, owner(5), Some(sender)).unwrap();
            let sender_notes = allocations
                .iter()
                .filter(|row| row.owner == sender)
                .collect::<Vec<_>>();
            assert_eq!(sender_notes.len(), 1);
            assert_eq!((sender_notes[0].ordinal, sender_notes[0].amount), (5, 1000));
            assert!(
                allocations
                    .iter()
                    .all(|row| row.owner != recipient && row.owner != onward)
            );
            assert_eq!(
                allocations
                    .iter()
                    .map(|row| u128::from(row.amount))
                    .sum::<u128>(),
                supply::GENESIS_CEC
            );
            assert_eq!(allocations[0].amount, 100_000_000_000_000 - 1000);
            assert!(allocation_plan(Path::new(P6_ROOT), &pools, owner(5), Some(pools[0])).is_err());
            assert!(allocation_plan(Path::new(P6_ROOT), &pools, owner(5), None).is_err());
        }

        #[test]
        fn p6_uses_distinct_domains_and_only_one_carved_payment_allocation() {
            let mut value = prepared();
            let p3 = genesis_plan(&value, [1; 32]).unwrap();
            value.schema = "cec-dpos-s05-p6-genesis-prepared-v1".into();
            for registration in &mut value.registrations {
                registration.metadata = "CEC DPoS S05 P6 isolated development".into();
            }
            let p6 = genesis_plan(&value, [1; 32]).unwrap();
            assert_ne!(p3.config.campaign, p6.config.campaign);
            assert_ne!(p3.config.rules, p6.config.rules);
            assert_ne!(p3.config.cutoff_policy, p6.config.cutoff_policy);
            assert_eq!(p6.config.classes.len(), 6);
            assert_eq!(p6.registrations.len(), 4);
            value.registrations[3].metadata = "CEC DPoS S05 P5 isolated development".into();
            assert!(genesis_plan(&value, [1; 32]).is_err());
        }

        #[test]
        fn fixed_four_registration_mapping_and_nonfirst_refusals() {
            let mut prepared = prepared();
            let plan = genesis_plan(&prepared, [1; 32]).unwrap();
            assert_eq!(plan.registrations.len(), 4);
            assert!(
                plan.registrations
                    .windows(2)
                    .all(|p| p[0].registration.pool < p[1].registration.pool)
            );
            for original in &prepared.registrations {
                let original = original.native().unwrap();
                assert!(
                    plan.registrations
                        .iter()
                        .any(|r| r.registration == original)
                );
            }
            prepared.registrations[3].commission = 1;
            assert!(genesis_plan(&prepared, [1; 32]).is_err());
            prepared.registrations[3].commission = RATES[3];
            prepared.registrations[3].consensus_hex =
                prepared.registrations[0].consensus_hex.clone();
            assert!(genesis_plan(&prepared, [1; 32]).is_err());
            prepared.registrations.pop();
            assert!(genesis_plan(&prepared, [1; 32]).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guarded_native_pop_canonical_vector() {
        let registration = Registration {
            pool_hex: hex::encode([0x11; 32]),
            operator_hex: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c".into(),
            consensus_hex: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                .into(),
            financial_owner_hex: format!("01{}", "00".repeat(31)),
            initial_commission: 0,
            commission: 0,
            maximum_commission: 0,
            self_bond_minimum: 1_000_000,
            metadata: "CEC DPoS I5 isolated development".into(),
            sequence: 0,
            paused: false,
            retired: false,
        }
        .native()
        .unwrap();
        assert_eq!(
            hex::encode(registration.pop_message([0x12; 32]).unwrap()),
            "f5b5ffee5b58d46edb19d0f581cc5e1fa43007b07aff8f10fe14e67f906acfc2"
        );
    }
}
