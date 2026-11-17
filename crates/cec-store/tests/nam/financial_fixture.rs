// Shared genuine fixed-four genesis/certificate helpers; no test registrations.
pub(super) fn fixture(public: &[Id; 4]) -> Fixture {
    fixture_with_commission(public, false, 1, false, None)
}
fn fixture_with_handover_capacity(public: &[Id; 4], capacity: Capacity) -> Fixture {
    let mut f = fixture(public);
    if capacity == Capacity::DposS06Local {
        // Prospectively authenticated PUBLIC component genesis, like the
        // existing conditional S06 fixture. No runtime permit or state rebind.
        let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
        descriptor["schema_version"] = json!("cec-network-dpos-s06-local-v3");
        descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
            cec_core::pndr_s28_capacity::DposS06Local::identity()
        ));
        f.descriptor = cj::encode(&descriptor).unwrap();
        f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    }
    f
}
/// Same authenticated fixed-four core fixture, with rates selected prospectively.
pub(super) fn commissioned_fixture(public: &[Id; 4]) -> Fixture {
    fixture_with_commission(public, true, 1, false, None)
}
/// P8-only monetary scale, selected prospectively in genuine genesis instructions.
/// Existing P4/P7 fixtures retain scale one and their original allocations.
pub(super) fn commissioned_fixture_scaled(public: &[Id; 4], scale: u64) -> Fixture {
    assert!(scale > 0);
    fixture_with_commission(public, true, scale, false, None)
}
pub(super) fn fee_fixture(public: &[Id; 4], policy: ResourcePolicy) -> Fixture {
    fixture_with_commission(public, false, 1, true, Some(policy))
}
fn fixture_with_commission(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
) -> Fixture {
    fixture_from_base(
        public,
        commissioned,
        scale,
        selector_extra,
        selected_policy,
        Fixture::new(public[0]),
        None,
        None,
        None,
        None,
    )
    .0
}
pub(crate) fn fixture_with_shared(public: &[Id; 4], artifacts: Arc<Artifacts>) -> Fixture {
    fixture_from_base(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        None,
        None,
        None,
        None,
    )
    .0
}
pub(crate) fn fixture_with_native_keys(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
) -> Fixture {
    fixture_with_native_keys_and_plan(public, artifacts, native).0
}
/// Return the already constructed public plan without encoding/decoding it.
pub(crate) fn fixture_with_native_keys_and_plan(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
) -> (Fixture, gp::Plan) {
    fixture_from_base(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        None,
        None,
        None,
    )
}
/// Fresh identities and one genuine genesis owner proof for the maintained
/// native successor fixture. No owner signs a transaction after genesis.
pub(crate) struct OperationalEntryFixtureKeys<'a> {
    pub(crate) operators: &'a [SigningKey; 4],
    pub(crate) finalizer: &'a SigningKey,
    pub(crate) bond_secret: FieldBytes,
    pub(crate) network: Id,
}

pub(crate) fn fixture_with_operational_entry_keys(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
) -> (Fixture, gp::Plan) {
    fixture_from_base(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        None,
        Some(keys),
        None,
    )
}
/// Assign the existing 1000-atomic liquid allocation prospectively, before
/// genesis and partition authorization are signed. No monetary totals change.
pub(crate) fn fixture_with_native_keys_and_liquid_owner(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    liquid_owner: Id,
) -> Fixture {
    fixture_from_base(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        Some(FieldBytes::new(liquid_owner).unwrap()),
        None,
        None,
    )
    .0
}
/// F1-only rates and fresh owners selected before all registration signatures,
/// partition authorization and genesis proofs. Existing fixtures are unchanged.
pub(crate) fn fixture_with_live_commission_keys(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    liquid_owner: FieldBytes,
) -> Fixture {
    fixture_from_base(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        Some(liquid_owner),
        Some(keys),
        Some((50_000, 50_000)),
    )
    .0
}
fn fixture_from_base(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
    base: Fixture,
    native_keys: Option<&[SigningKey; 4]>,
    liquid_owner: Option<FieldBytes>,
    operational: Option<&OperationalEntryFixtureKeys<'_>>,
    initial_rates: Option<(u32, u32)>,
) -> (Fixture, gp::Plan) {
    fixture_from_base_with_sign_sink(
        public,
        commissioned,
        scale,
        selector_extra,
        selected_policy,
        base,
        native_keys,
        liquid_owner,
        operational,
        initial_rates,
        None,
    )
}
/// F1 only: retain each exact signing request before signing, and its completed
/// signature before incorporating it into any genesis/partition object.
pub(crate) fn fixture_with_operational_entry_keys_and_sign_sink(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    fixture_from_base_with_sign_sink(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        None,
        Some(keys),
        None,
        Some(sink),
    )
}
/// B04's fresh, prospectively signed genesis also assigns the existing small
/// liquid allocation to the protected owner. The operational 120T allocation's
/// ordinary remainder still supplies principal; this wrapper creates no money.
pub(crate) fn fixture_with_operational_entry_keys_liquid_owner_and_sign_sink(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    liquid_owner: FieldBytes,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    fixture_from_base_with_sign_sink(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        Some(liquid_owner),
        Some(keys),
        None,
        Some(sink),
    )
}

fn fixture_from_base_with_sign_sink(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
    base: Fixture,
    native_keys: Option<&[SigningKey; 4]>,
    liquid_owner: Option<FieldBytes>,
    operational: Option<&OperationalEntryFixtureKeys<'_>>,
    initial_rates: Option<(u32, u32)>,
    sign_sink: Option<&mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>)>,
) -> (Fixture, gp::Plan) {
    fixture_from_base_with_parameters(
        public,
        commissioned,
        scale,
        selector_extra,
        selected_policy,
        base,
        native_keys,
        liquid_owner,
        operational,
        initial_rates,
        sign_sink,
        None,
    )
}

/// All B08-only values are fixed before any genesis owner proof or signature.
/// Existing fixtures retain their historical schedule, minimum and owner.
pub(crate) struct ProspectiveGenesisParameters {
    pub(crate) schedule: gp::Schedule,
    pub(crate) self_bond_minimum: u64,
    pub(crate) locked_owner: FieldBytes,
}

pub(crate) fn fixture_with_prospective_genesis(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    liquid_owner: FieldBytes,
    parameters: ProspectiveGenesisParameters,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    parameters.schedule.validate().unwrap();
    assert!(parameters.self_bond_minimum > 0 && parameters.self_bond_minimum <= 10);
    fixture_from_base_with_parameters(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        Some(liquid_owner),
        Some(keys),
        None,
        Some(sink),
        Some(parameters),
    )
}

fn fixture_from_base_with_parameters(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
    base: Fixture,
    native_keys: Option<&[SigningKey; 4]>,
    liquid_owner: Option<FieldBytes>,
    operational: Option<&OperationalEntryFixtureKeys<'_>>,
    initial_rates: Option<(u32, u32)>,
    mut sign_sink: Option<&mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>)>,
    prospective: Option<ProspectiveGenesisParameters>,
) -> (Fixture, gp::Plan) {
    fixture_from_base_with_liquid_parts(
        public,
        commissioned,
        scale,
        selector_extra,
        selected_policy,
        base,
        native_keys,
        liquid_owner,
        operational,
        initial_rates,
        sign_sink,
        prospective,
        None,
    )
}

/// Prospectively split the existing 1000-atom public allocation for an independent
/// contributor and target. All sums, genesis membership and signatures remain real.
pub(crate) fn fixture_with_conditional_funding(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    contributor: FieldBytes,
    target: FieldBytes,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    let parts = [
        (100, target),
        (300, contributor),
        (300, contributor),
        (300, contributor),
    ];
    fixture_from_base_with_liquid_parts(
        public,
        false,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        None,
        Some(keys),
        None,
        Some(sink),
        Some(ProspectiveGenesisParameters {
            schedule: gp::Schedule {
                origin_height: 0,
                interval_blocks: 1,
            },
            self_bond_minimum: 10,
            locked_owner: contributor,
        }),
        Some(&parts),
    )
}

/// Fresh retained-history fixture: the same conserved 1000-atom liquid split
/// as conditional funding, with positive commission selected before the normal
/// registration/genesis signatures. Historical fixture constructors are unchanged.
pub(crate) fn fixture_with_retained_commission_funding(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    contributor: FieldBytes,
    target: FieldBytes,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    fixture_with_retained_commission_rates(
        public,
        artifacts,
        native,
        keys,
        contributor,
        target,
        250_000,
        sink,
    )
}

/// Fresh DATA/native selections may choose a lawful rate before every genesis
/// proof/signature. Existing retained constructors retain their exact 25% plan.
pub(crate) fn fixture_with_retained_commission_rates(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    contributor: FieldBytes,
    target: FieldBytes,
    initial_rate: u32,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    let parts = [
        (100, target),
        (300, contributor),
        (300, contributor),
        (300, contributor),
    ];
    fixture_from_base_with_liquid_parts(
        public,
        true,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        None,
        Some(keys),
        Some((initial_rate, initial_rate)),
        Some(sink),
        Some(ProspectiveGenesisParameters {
            schedule: gp::Schedule {
                origin_height: 0,
                interval_blocks: 1,
            },
            self_bond_minimum: 10,
            locked_owner: contributor,
        }),
        Some(&parts),
    )
}

/// A3-only genuine delegation from the existing ordinal-one allocation. Its
/// owner and instruction are selected before genesis proofs and signatures;
/// historical A1/A2 constructors retain their original self-bond-only plan.
pub(crate) fn fixture_with_retained_delegation_funding(
    public: &[Id; 4],
    artifacts: Arc<Artifacts>,
    native: &[SigningKey; 4],
    keys: &OperationalEntryFixtureKeys<'_>,
    contributor: FieldBytes,
    target: FieldBytes,
    delegator_secret: FieldBytes,
    sink: &mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>),
) -> (Fixture, gp::Plan) {
    let parts = [
        (100, target),
        (300, contributor),
        (300, contributor),
        (300, contributor),
    ];
    fixture_from_base_with_liquid_parts_and_delegation(
        public,
        true,
        1,
        false,
        None,
        Fixture::new_with_artifacts(public[0], artifacts),
        Some(native),
        None,
        Some(keys),
        Some((250_000, 250_000)),
        Some(sink),
        Some(ProspectiveGenesisParameters {
            schedule: gp::Schedule {
                origin_height: 0,
                interval_blocks: 1,
            },
            self_bond_minimum: 10,
            locked_owner: contributor,
        }),
        Some(&parts),
        Some(delegator_secret),
    )
}

fn fixture_from_base_with_liquid_parts(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
    base: Fixture,
    native_keys: Option<&[SigningKey; 4]>,
    liquid_owner: Option<FieldBytes>,
    operational: Option<&OperationalEntryFixtureKeys<'_>>,
    initial_rates: Option<(u32, u32)>,
    sign_sink: Option<&mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>)>,
    prospective: Option<ProspectiveGenesisParameters>,
    liquid_parts: Option<&[(u64, FieldBytes)]>,
) -> (Fixture, gp::Plan) {
    fixture_from_base_with_liquid_parts_and_delegation(
        public,
        commissioned,
        scale,
        selector_extra,
        selected_policy,
        base,
        native_keys,
        liquid_owner,
        operational,
        initial_rates,
        sign_sink,
        prospective,
        liquid_parts,
        None,
    )
}

fn fixture_from_base_with_liquid_parts_and_delegation(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
    base: Fixture,
    native_keys: Option<&[SigningKey; 4]>,
    liquid_owner: Option<FieldBytes>,
    operational: Option<&OperationalEntryFixtureKeys<'_>>,
    initial_rates: Option<(u32, u32)>,
    mut sign_sink: Option<&mut dyn FnMut(&str, Id, &[u8], Option<&[u8]>)>,
    prospective: Option<ProspectiveGenesisParameters>,
    liquid_parts: Option<&[(u64, FieldBytes)]>,
    delegator_secret: Option<FieldBytes>,
) -> (Fixture, gp::Plan) {
    // Reuse proof material, but construct the required 150T public / 50T
    // PeerLync allocation classes before applying the staking partition.
    let original = base.genesis.allocations();
    let mut allocations = original.allocations().to_vec();
    let financial_owner = operational.map_or_else(
        || owner(88),
        |keys| FieldBytes::from_field(note::owner(keys.bond_secret.field()).unwrap()),
    );
    for a in &mut allocations {
        if a.asset == NATIVE && a.ordinal == 0 {
            if let Some(owner) = liquid_owner {
                a.owner = owner;
            }
        }
        if a.asset == NATIVE && a.ordinal == 1 {
            a.amount = 30 * gp::TRILLION - 1000;
            if let Some(secret) = delegator_secret {
                a.owner = FieldBytes::from_field(note::owner(secret.field()).unwrap());
            }
        }
        if a.asset == NATIVE && a.ordinal == 2 {
            a.amount = 120 * gp::TRILLION;
            if operational.is_some() {
                a.owner = financial_owner;
            }
        }
    }
    allocations.push(Allocation {
        asset: NATIVE,
        ordinal: 3,
        amount: 50 * gp::TRILLION,
        owner: prospective
            .as_ref()
            .map_or_else(|| owner(44), |p| p.locked_owner),
    });
    if let Some(parts) = liquid_parts {
        assert_eq!(parts.iter().map(|(amount, _)| *amount).sum::<u64>(), 1000);
        let original = allocations
            .iter_mut()
            .find(|a| a.asset == NATIVE && a.ordinal == 0)
            .unwrap();
        assert_eq!(original.amount, 1000);
        original.amount = parts[0].0;
        original.owner = parts[0].1;
        for (i, (amount, owner)) in parts.iter().enumerate().skip(1) {
            assert!(*amount > 0);
            allocations.push(Allocation {
                asset: NATIVE,
                ordinal: 3 + i as u32,
                amount: *amount,
                owner: *owner,
            });
        }
    }
    if selector_extra {
        let reserve = allocations
            .iter_mut()
            .find(|a| a.asset == NATIVE && a.ordinal == 2)
            .unwrap();
        reserve.amount = reserve.amount.checked_sub(30).unwrap();
        allocations.push(Allocation {
            asset: NATIVE,
            ordinal: 4,
            amount: 30,
            owner: owner(99),
        });
    }
    allocations.sort_by_key(|a| (a.asset, a.ordinal));
    let mut bootstrap = original.bootstrap().clone();
    if let Some(keys) = operational {
        bootstrap.network = keys.network;
        bootstrap.admission_key = keys.finalizer.verifying_key().to_bytes();
    }
    let bootstrap = bootstrap.encode().unwrap();
    let registry = supply::encode_registry(original.native(), original.tokens()).unwrap();
    let allocation_bytes = supply::encode_allocations(&allocations).unwrap();
    let policy = selected_policy.unwrap_or(ResourcePolicy {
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
    });
    let ordinary = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocation_bytes,
        },
        base.artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let base = Fixture::complete(public[0], base.artifacts, base.prover, ordinary, policy);
    let state = base.genesis.allocations();
    let historical_finalizer = SigningKey::from_bytes(&[41; 32]);
    let finalizer = operational.map_or(&historical_finalizer, |keys| keys.finalizer);
    let mut plan = gp::Plan {
        config: gp::Config {
            network: state.bootstrap().network,
            campaign: [181; 32],
            rules: [182; 32],
            cutoff_policy: [183; 32],
            finalizer: finalizer.verifying_key().to_bytes(),
            protocol_self_bond_minimum: prospective.as_ref().map_or(1, |p| p.self_bond_minimum),
            schedule: prospective.as_ref().map_or(
                gp::Schedule {
                    origin_height: 10,
                    interval_blocks: 172800,
                },
                |p| p.schedule,
            ),
            classes: state
                .allocations()
                .iter()
                .map(|a| {
                    if a.asset == NATIVE && a.ordinal == 3 {
                        AllocationClass::PeerLync
                    } else if a.asset == NATIVE {
                        AllocationClass::PublicRecipient
                    } else {
                        AllocationClass::Token
                    }
                })
                .collect(),
        },
        registrations: vec![],
        instructions: vec![],
        finalizer_signature: [0; 64],
    };
    let context = plan
        .registration_context(state, base.artifacts.identity(), policy.id().unwrap())
        .unwrap();
    for i in 0..4u8 {
        let historical_operator = SigningKey::from_bytes(&[111 + i; 32]);
        let operator = operational.map_or(&historical_operator, |keys| &keys.operators[i as usize]);
        let consensus = native_keys
            .map(|keys| keys[i as usize].clone())
            .unwrap_or_else(|| SigningKey::from_bytes(&[121 + i; 32]));
        let rate = initial_rates.map_or_else(
            || {
                if commissioned {
                    [0, 250_000, 500_000, 1_000_000][i as usize]
                } else {
                    0
                }
            },
            |rates| rates.0,
        );
        let registration = gp::Registration {
            pool: gp::stable_pool_id(
                state.bootstrap().network,
                operator.verifying_key().to_bytes(),
            ),
            operator: operator.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner,
            initial_commission: rate,
            commission: rate,
            maximum_commission: initial_rates.map_or(rate, |rates| rates.1),
            self_bond_minimum: prospective.as_ref().map_or(1, |p| p.self_bond_minimum),
            metadata: "S05-P4 synthetic pool".to_owned(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let mut sign = |purpose: &str, key: &SigningKey, message: Id| {
            let public = key.verifying_key().to_bytes();
            if let Some(sink) = sign_sink.as_mut() {
                sink(purpose, public, &message, None);
            }
            let signature = key.sign(&message).to_bytes();
            if let Some(sink) = sign_sink.as_mut() {
                sink(purpose, public, &message, Some(&signature));
            }
            signature
        };
        let admin_signature = sign(
            &format!("operator-admin-{i}"),
            operator,
            registration.admin_message(context).unwrap(),
        );
        let consensus_pop = sign(
            &format!("consensus-pop-{i}"),
            &consensus,
            registration.pop_message(context).unwrap(),
        );
        plan.registrations.push(gp::SignedRegistration {
            admin_signature,
            consensus_pop,
            registration,
        });
    }
    plan.registrations.sort_by_key(|p| p.registration.pool);
    let owners = gp::OwnerArtifacts::derive().unwrap();
    let context = plan
        .instruction_context(state, base.artifacts.identity(), policy.id().unwrap())
        .unwrap();
    // The financial fixtures need separate delegation/self-bond owners. The
    // successor fixture needs just one owner instruction with four equal bonds.
    let mut bond_instructions = if let Some(keys) = operational {
        vec![(2, keys.bond_secret, Role::SelfBond, [10u64; 4])]
    } else {
        vec![
            (1, field(77), Role::Delegation, [69u64, 0, 9, 9]),
            (2, field(88), Role::SelfBond, [1, 10, 1, 1]),
        ]
    };
    if let Some(secret) = delegator_secret {
        assert!(operational.is_some());
        assert!(FieldBytes::from_field(note::owner(secret.field()).unwrap()) != financial_owner);
        bond_instructions.push((1, secret, Role::Delegation, [69u64, 0, 9, 9]));
        bond_instructions.sort_by_key(|(ordinal, _, _, _)| *ordinal);
    }
    for (ordinal, secret, role, amounts) in bond_instructions {
        let instruction = gp::Instruction {
            allocation: AllocationKey {
                asset: NATIVE,
                ordinal,
            },
            revision: 1,
            legs: plan
                .registrations
                .iter()
                .zip(amounts)
                .filter(|(_, amount)| *amount > 0)
                .map(|(p, amount)| gp::Leg {
                    pool: p.registration.pool,
                    amount: amount.checked_mul(scale).unwrap(),
                    role,
                })
                .collect(),
        };
        let message = instruction.message(context).unwrap();
        let public_owner = FieldBytes::from_field(note::owner(secret.field()).unwrap()).bytes();
        let purpose = format!("owner-proof-{ordinal}");
        if let Some(sink) = sign_sink.as_mut() {
            sink(&purpose, public_owner, &message, None);
        }
        let evidence = owners.prove(secret.field(), message).unwrap();
        if let Some(sink) = sign_sink.as_mut() {
            sink(&purpose, public_owner, &message, Some(&evidence.proof));
        }
        plan.instructions.push(gp::SignedInstruction {
            evidence,
            instruction,
        });
    }
    let final_message = plan
        .manifest_message(state, base.artifacts.identity(), policy.id().unwrap())
        .unwrap();
    let final_public = finalizer.verifying_key().to_bytes();
    if let Some(sink) = sign_sink.as_mut() {
        sink("genesis-finalizer", final_public, &final_message, None);
    }
    plan.finalizer_signature = finalizer.sign(&final_message).to_bytes();
    if let Some(sink) = sign_sink.as_mut() {
        sink(
            "genesis-finalizer",
            final_public,
            &final_message,
            Some(&plan.finalizer_signature),
        );
    }
    let bootstrap = state.bootstrap().encode().unwrap();
    let registry = supply::encode_registry(state.native(), state.tokens()).unwrap();
    let allocations = supply::encode_allocations(state.allocations()).unwrap();
    let bytes = genesis::build_partitioned(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        base.artifacts.identity(),
        policy.id().unwrap(),
        &plan.encode().unwrap(),
    )
    .unwrap();
    let mut f = Fixture::complete(public[0], base.artifacts, base.prover, bytes, policy);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s05-p4-core-v1");
    descriptor["roster"] = json!(
        f.genesis
            .partition()
            .pools()
            .iter()
            .zip(public)
            .enumerate()
            .map(|(i, (p, key))| {
                let transport = if operational.is_some() { Keypair::generate_ed25519() }
                    else { Keypair::ed25519_from_bytes([131+i as u8;32]).unwrap() };
                if let Some(sink) = sign_sink.as_mut() {
                    sink(&format!("transport-key-{i}"), transport.public().try_into_ed25519().unwrap().to_bytes(),
                        &transport.to_protobuf_encoding().unwrap(), None);
                }
                json!({"cec_public_key_hex":hex::encode(key),"comet_public_key_hex":hex::encode(p.registration.consensus),
                    "transport_peer_id":transport.public().to_peer_id().to_string()})
            })
            .collect::<Vec<_>>()
    );
    descriptor["staking"] = json!({
        "initial_height":1,"protocol_minimum":prospective.as_ref().map_or(1, |p| p.self_bond_minimum),
        "trust_seconds":5,"evidence_seconds":6,"unbonding_seconds":7,
        "local_profile_hex":hex::encode(cec_ledger::staking::financial_handover_core_profile())
    });
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    (f, plan)
}

pub(super) fn vote(outcome: VoteOutcome) -> Vote {
    match outcome {
        VoteOutcome::Vote(pending) => pending.vote,
        other => panic!("expected durable vote, got {other:?}"),
    }
}
pub(super) fn certificate(
    ledger: &Ledger,
    roster: &Roster,
    phase: Phase,
    votes: &[Vote],
) -> Certificate {
    assert!(!votes.is_empty());
    Certificate::collect(&ledger.context(), roster, phase, votes[0].tx, votes).unwrap()
}
fn entry(payment: &[u8], reserve: &Certificate, publish: &Certificate) -> Vec<u8> {
    let receipt = Receipt::encode_selected(payment, reserve, publish, ReceiptProfile::Nam).unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
pub(super) fn certified_entry(writers: &[DurableWriter], bytes: &[u8]) -> Vec<u8> {
    let ledger = writers[0].snapshot().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let votes = writers
        .iter()
        .map(|w| vote(w.reserve(bytes).unwrap()))
        .collect::<Vec<_>>();
    let rc = certificate(&ledger, &roster, Phase::Reserve, &votes);
    let votes = writers
        .iter()
        .map(|w| vote(w.publish(bytes, &rc.encode().unwrap()).unwrap()))
        .collect::<Vec<_>>();
    let pc = certificate(&ledger, &roster, Phase::Publish, &votes);
    entry(bytes, &rc, &pc)
}
