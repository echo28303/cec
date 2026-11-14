//! Shared test/example input only. Every key and owner below is deliberately
//! public synthetic material and must never be used for a deployed identity.
use super::nam as cec_nam;
use cec_nam::{
    Id, Result,
    genesis_partition::{
        self as gp, AllocationClass, AllocationKey, Config, Instruction, Leg, OwnerArtifacts, Plan,
        Registration, Role, Schedule, SignedInstruction, SignedRegistration, TRILLION,
    },
    genesis_publication::{Draft, Parameters, Trust},
    note::{self, FieldBytes},
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use ed25519_dalek::{Signer, SigningKey};
use pasta_curves::Fp;

pub fn finalizer() -> SigningKey {
    SigningKey::from_bytes(&[203; 32])
}
pub fn trust() -> Trust {
    Trust {
        parameters: Parameters {
            allocation_source: [211; 32],
            profile: [212; 32],
            initial_height: 7,
        },
        network: [201; 32],
        campaign: [202; 32],
        rules: [204; 32],
        cutoff_policy: [205; 32],
        finalizer: finalizer().verifying_key().to_bytes(),
        proof: [206; 32],
        policy: [207; 32],
    }
}
pub fn draft() -> Result<Draft> {
    let t = trust();
    let operator = SigningKey::from_bytes(&[208; 32]);
    let consensus = SigningKey::from_bytes(&[209; 32]);
    let owner = FieldBytes::from_field(note::owner(Fp::from(301))?);
    let peer = FieldBytes::from_field(note::owner(Fp::from(302))?);
    let bootstrap = Bootstrap {
        network: t.network,
        native_precision: 0,
        admission_key: SigningKey::from_bytes(&[210; 32])
            .verifying_key()
            .to_bytes(),
    }
    .encode()?;
    let native = NativeSupply {
        precision: 0,
        genesis_issued: supply::GENESIS_CEC,
        future_issued: 0,
        burned: 0,
        eligible_rewards: 0,
    };
    let registry = supply::encode_registry(&native, &[])?;
    let allocations = supply::encode_allocations(&[
        Allocation {
            ordinal: 0,
            asset: note::NATIVE,
            owner,
            amount: 150 * TRILLION,
        },
        Allocation {
            ordinal: 1,
            asset: note::NATIVE,
            owner: peer,
            amount: 50 * TRILLION,
        },
    ])?;
    let input = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    let mut plan = Plan {
        config: Config {
            network: t.network,
            campaign: t.campaign,
            rules: t.rules,
            cutoff_policy: t.cutoff_policy,
            finalizer: t.finalizer,
            protocol_self_bond_minimum: 1,
            schedule: Schedule {
                origin_height: 7,
                interval_blocks: 1,
            },
            classes: vec![AllocationClass::PublicRecipient, AllocationClass::PeerLync],
        },
        registrations: Vec::new(),
        instructions: Vec::new(),
        finalizer_signature: [0; 64],
    };
    let registration = Registration {
        pool: gp::stable_pool_id(t.network, operator.verifying_key().to_bytes()),
        operator: operator.verifying_key().to_bytes(),
        consensus: consensus.verifying_key().to_bytes(),
        financial_owner: owner,
        initial_commission: 0,
        commission: 0,
        maximum_commission: 0,
        self_bond_minimum: 1,
        metadata: "B08 synthetic publication example".into(),
        sequence: 0,
        paused: false,
        retired: false,
    };
    let state = AllocationState::initialize(&input, &input)?;
    let context = plan.registration_context(&state, t.proof, t.policy)?;
    let signed = SignedRegistration {
        admin_signature: operator
            .sign(&registration.admin_message(context)?)
            .to_bytes(),
        consensus_pop: consensus
            .sign(&registration.pop_message(context)?)
            .to_bytes(),
        registration,
    };
    plan.registrations.push(signed);
    Draft::new(t.parameters, &input, plan, t.proof, t.policy)
}
pub fn instruction(
    context: Id,
    revision: u32,
    amount: u64,
    artifacts: &OwnerArtifacts,
) -> Result<SignedInstruction> {
    let instruction = Instruction {
        allocation: AllocationKey {
            asset: note::NATIVE,
            ordinal: 0,
        },
        revision,
        legs: vec![Leg {
            pool: gp::stable_pool_id(
                trust().network,
                SigningKey::from_bytes(&[208; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
            amount,
            role: Role::SelfBond,
        }],
    };
    let evidence = artifacts.prove(Fp::from(301), instruction.message(context)?)?;
    Ok(SignedInstruction {
        instruction,
        evidence,
    })
}
/// Proofs use fresh cryptographic randomness; retaining/reverifying the resulting
/// complete bytes reproduces the same adopted genesis, not the random prover tape.
pub fn bundle() -> Result<Vec<u8>> {
    let mut draft = draft()?;
    let artifacts = OwnerArtifacts::derive()?;
    let first = instruction(draft.instruction_context(), 1, 3, &artifacts)?;
    let later = instruction(draft.instruction_context(), 2, 5, &artifacts)?;
    draft.submit(first.clone())?;
    draft.submit(later)?;
    draft.submit(first)?;
    let prepared =
        draft.prepare_freeze(finalizer().sign(&draft.finalization_message()?).to_bytes())?;
    let signature = finalizer().sign(&prepared.adoption_message()?).to_bytes();
    prepared.seal(signature)
}
