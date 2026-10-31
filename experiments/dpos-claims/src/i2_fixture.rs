//! Test-only complete I1 initialization input for the I2 proof bridge.
//!
//! Declarations and key seeds are deterministic, public synthetic test data.
//! Genuine initializer owner proofs use their maintained randomized prover, so
//! complete artifact bytes need not repeat between runs. Nothing here installs
//! a monetary ledger or mutates the initializer's immutable consumed markers.
#![cfg(test)]

use cec_nam::{
    Id, Reject, Result,
    genesis::{self, Genesis, Trust},
    genesis_partition::{self as gp, AllocationClass, AllocationKey, Role},
    note::{self, FieldBytes, NATIVE},
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use ed25519_dalek::{Signer, SigningKey};
use pasta_curves::Fp;

const NETWORK: Id = [9; 32];

/// Original synthetic secrets stay inside this test fixture and are never part
/// of the public genesis, a derived Debug representation, or an exported log.
pub(super) struct Fixture {
    pub(super) genesis: Genesis,
    pub(super) artifact_bytes: Vec<u8>,
    pub(super) trust: Trust,
    pub(super) selected_entitlement: Id,
    pub(super) selected_pool: Id,
    pub(super) plan: gp::Plan,
    original_secrets: [(FieldBytes, Fp); 3],
}

impl Fixture {
    /// The caller selects proof/policy before assembly. These are initialization
    /// context pins, not permission to perform ordinary NAM spends or admission.
    pub(super) fn new(proof: Id, policy: Id) -> Result<Self> {
        let t = gp::TRILLION;
        // Explicitly TEST-ONLY seeds. Never reuse for real ownership or signing.
        let original_secrets = [77u64, 88, 44].map(|n| {
            let secret = Fp::from(n);
            (FieldBytes::from_field(note::owner_hash(secret)), secret)
        });
        let finalizer = SigningKey::from_bytes(&[41; 32]);
        let admin = SigningKey::from_bytes(&[61; 32]);
        let consensus = SigningKey::from_bytes(&[71; 32]);
        let bootstrap = Bootstrap {
            network: NETWORK,
            native_precision: 0,
            admission_key: finalizer.verifying_key().to_bytes(),
        }
        .encode()?;
        let native = NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let allocations = [30 * t, 120 * t, 50 * t]
            .into_iter()
            .enumerate()
            .map(|(ordinal, amount)| Allocation {
                asset: NATIVE,
                ordinal: ordinal as u32,
                amount,
                owner: original_secrets[ordinal].0,
            })
            .collect::<Vec<_>>();
        let registry = supply::encode_registry(&native, &[])?;
        let allocation_bytes = supply::encode_allocations(&allocations)?;
        let config = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocation_bytes,
        };
        // Maintained public initialization supplies all declaration validation.
        let state = AllocationState::initialize(&config, &config)?;
        let mut plan = gp::Plan {
            config: gp::Config {
                network: NETWORK,
                campaign: [51; 32],
                rules: [52; 32],
                cutoff_policy: [53; 32],
                finalizer: finalizer.verifying_key().to_bytes(),
                protocol_self_bond_minimum: 1,
                // Selected synthetic heights, not an approved chain clock.
                schedule: gp::Schedule {
                    origin_height: 10,
                    interval_blocks: 172800,
                },
                classes: vec![
                    AllocationClass::PublicRecipient,
                    AllocationClass::PublicInventory,
                    AllocationClass::PeerLync,
                ],
            },
            registrations: vec![],
            instructions: vec![],
            finalizer_signature: [0; 64],
        };
        let registration_context = plan.registration_context(&state, proof, policy)?;
        let registration = gp::Registration {
            pool: gp::stable_pool_id(NETWORK, admin.verifying_key().to_bytes()),
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: original_secrets[0].0,
            initial_commission: 200000,
            commission: 100000,
            maximum_commission: 150000,
            self_bond_minimum: 1,
            metadata: "synthetic I2 initializer pool".to_owned(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let declared_pool = registration.pool;
        let admin_signature = admin
            .sign(&registration.admin_message(registration_context)?)
            .to_bytes();
        let consensus_pop = consensus
            .sign(&registration.pop_message(registration_context)?)
            .to_bytes();
        plan.registrations.push(gp::SignedRegistration {
            registration,
            admin_signature,
            consensus_pop,
        });
        let instruction_context = plan.instruction_context(&state, proof, policy)?;
        let owner_artifacts = gp::OwnerArtifacts::derive()?;
        // Two authorizations are sufficient: 3T public self-bond and 1T
        // PeerLync delegation. The remainder gives 151T liquid +45T locked.
        for (ordinal, amount, role) in [(0, 3 * t, Role::SelfBond), (2, t, Role::Delegation)] {
            let instruction = gp::Instruction {
                allocation: AllocationKey {
                    asset: NATIVE,
                    ordinal,
                },
                revision: 1,
                legs: vec![gp::Leg {
                    pool: declared_pool,
                    amount,
                    role,
                }],
            };
            let evidence = owner_artifacts.prove(
                original_secrets[ordinal as usize].1,
                instruction.message(instruction_context)?,
            )?;
            plan.instructions.push(gp::SignedInstruction {
                instruction,
                evidence,
            });
        }
        plan.finalizer_signature = finalizer
            .sign(&plan.manifest_message(&state, proof, policy)?)
            .to_bytes();
        let artifact_bytes = genesis::build_partitioned(&config, proof, policy, &plan.encode()?)?;

        // The test harness appoints this original, complete artifact as its
        // selected anchor. Keep the pins separately: a later tampered supplied
        // input must never derive a replacement anchor from itself.
        let trust = Trust {
            artifact: genesis::artifact_identity(&artifact_bytes),
            proof,
            policy,
        };
        let genesis = Genesis::authenticate(&artifact_bytes, &trust)?;
        // Select the actual authenticated record and its accepted financial
        // mapping, rather than constructing a publicly writable substitute.
        let selected = genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| {
                e.allocation
                    == AllocationKey {
                        asset: NATIVE,
                        ordinal: 0,
                    }
            })
            .ok_or(Reject::Context)?;
        let selected_entitlement = selected.identity;
        let selected_pool = selected.pool;
        let pool = genesis
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == selected_pool)
            .ok_or(Reject::Context)?;
        if selected.role != Role::SelfBond
            || selected.amount != 3 * t
            || selected.consumed
            || pool.registration.financial_owner != selected.owner
        {
            return Err(Reject::Context);
        }
        Ok(Self {
            genesis,
            artifact_bytes,
            trust,
            selected_entitlement,
            selected_pool,
            plan,
            original_secrets,
        })
    }

    pub(super) fn selected(&self) -> &gp::Entitlement {
        self.genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.identity == self.selected_entitlement)
            .expect("fixture selects an authenticated immutable entitlement")
    }

    pub(super) fn pool(&self) -> &gp::Pool {
        self.genesis
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == self.selected_pool)
            .expect("fixture selects an authenticated immutable pool mapping")
    }

    pub(super) fn secret_for_owner(&self, owner: FieldBytes) -> Option<Fp> {
        self.original_secrets
            .iter()
            .find_map(|(known, secret)| (*known == owner).then_some(*secret))
    }

    pub(super) fn selected_secret(&self) -> Fp {
        self.secret_for_owner(self.selected().owner)
            .expect("fixture retains the selected original test owner secret")
    }
}
