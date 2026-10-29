//! Fresh isolated I5 genesis composition. Existing owner identities/proofs and
//! the current authenticated initializer retain all monetary authority.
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

const ROOT: &str =
    "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-r2-01";
type Check<T> = Result<T, String>;
fn ck<T, E>(value: Result<T, E>, code: &str) -> Check<T> {
    value.map_err(|_| code.to_owned())
}
fn need(value: bool, code: &str) -> Check<()> {
    if value { Ok(()) } else { Err(code.to_owned()) }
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
    need(
        input.is_absolute() && output.is_absolute(),
        "DPOS_GENESIS_ABSOLUTE_PATHS",
    )?;
    match stage {
        "identity" => identities(input, output),
        "prepare" => prepare(input, output),
        "finish" => finish(input, output),
        _ => Err("DPOS_GENESIS_STAGE".into()),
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
