//! Synthetic public configuration only. Exercises the maintained public boundary
//! with genuine Ed25519 signatures; no note/proof/genesis verification is claimed.
use cec_nam::{
    Id, Reject,
    note::{self, FieldBytes, NATIVE},
    operation::{Body, Candidate, Context, Kind},
    registry::{AllocationState, GenesisConfig, Registry},
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
use ed25519_dalek::{Signer, SigningKey};
use pasta_curves::Fp;

// Public deterministic test seeds, never production keys or wallet state.
fn team() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}
fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[2; 32])
}
fn owner(secret: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(Fp::from(secret)).unwrap())
}
fn token(asset: Id, policy: SupplyPolicy, issued: u128) -> TokenRecord {
    TokenRecord {
        asset,
        precision: 0,
        issuer: issuer().verifying_key().to_bytes(),
        policy,
        lifetime_issued: issued,
        burned: 0,
        authority_nonce: 0,
    }
}
struct Fixture {
    bootstrap: Bootstrap,
    native: NativeSupply,
    tokens: Vec<TokenRecord>,
    allocations: Vec<Allocation>,
}
impl Fixture {
    fn new() -> Self {
        Self {
            bootstrap: Bootstrap {
                network: [10; 32],
                native_precision: 0,
                admission_key: team().verifying_key().to_bytes(),
            },
            native: NativeSupply {
                precision: 0,
                genesis_issued: supply::GENESIS_CEC,
                future_issued: 0,
                burned: 0,
                eligible_rewards: 0,
            },
            tokens: vec![
                token([1; 32], SupplyPolicy::LifetimeCap(1000), 700),
                token([2; 32], SupplyPolicy::IssuerManaged, 900),
            ],
            allocations: vec![
                Allocation {
                    ordinal: 0,
                    asset: NATIVE,
                    owner: owner(3),
                    amount: 120_000_000_000_000,
                },
                Allocation {
                    ordinal: 1,
                    asset: NATIVE,
                    owner: owner(4),
                    amount: 80_000_000_000_000,
                },
                Allocation {
                    ordinal: 0,
                    asset: [1; 32],
                    owner: owner(3),
                    amount: 350,
                },
                // Same asset/recipient/amount is legitimate at a distinct ordinal.
                Allocation {
                    ordinal: 1,
                    asset: [1; 32],
                    owner: owner(3),
                    amount: 350,
                },
                Allocation {
                    ordinal: 0,
                    asset: [2; 32],
                    owner: owner(3),
                    amount: 900,
                },
            ],
        }
    }
    fn bytes(&self) -> Bytes {
        Bytes {
            bootstrap: self.bootstrap.encode().unwrap(),
            registry: supply::encode_registry(&self.native, &self.tokens).unwrap(),
            allocations: supply::encode_allocations(&self.allocations).unwrap(),
        }
    }
    fn state(&self) -> AllocationState {
        let bytes = self.bytes();
        AllocationState::initialize(&bytes.config(), &bytes.config()).unwrap()
    }
    fn context(&self) -> Context {
        // Explicit synthetic descriptor IDs, not fabricated commitments or roots.
        Context {
            bootstrap: self.bootstrap.identity().unwrap(),
            genesis: [20; 32],
            proof: [30; 32],
            policy: [40; 32],
        }
    }
    fn registry(&self) -> Registry {
        self.state().registry(self.context()).unwrap()
    }
}
#[derive(Clone)]
struct Bytes {
    bootstrap: Vec<u8>,
    registry: Vec<u8>,
    allocations: Vec<u8>,
}
impl Bytes {
    fn config(&self) -> GenesisConfig<'_> {
        GenesisConfig {
            bootstrap: &self.bootstrap,
            registry: &self.registry,
            allocations: &self.allocations,
        }
    }
}
fn sign(c: &mut Candidate, key: &SigningKey) {
    c.signature = Some(key.sign(&c.authorization_message().unwrap()).to_bytes());
}
fn admission(f: &Fixture, asset: Id, policy: SupplyPolicy) -> Candidate {
    let mut c = Candidate {
        body: Body {
            admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            context: f.context(),
            root: FieldBytes::from_field(Fp::from(0)),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind: Kind::Register {
                asset,
                precision: 0,
                policy,
                issuer: issuer().verifying_key().to_bytes(),
                nonce: 0,
            },
        },
        proof: vec![],
        signature: Some([0; 64]),
    };
    sign(&mut c, &team());
    c
}
fn unchanged(registry: &mut Registry, candidate: &Candidate) {
    let before = registry.clone();
    assert!(registry.register(candidate).is_err());
    assert!(*registry == before, "refusal changed registry state");
}

#[test]
fn authenticated_allocations_exact_initial_accounting_and_owned_records() {
    let f = Fixture::new();
    let mut bytes = f.bytes();
    let state = AllocationState::initialize(&bytes.config(), &bytes.config()).unwrap();
    assert_eq!(state.bootstrap(), &f.bootstrap);
    assert_eq!(state.native(), &f.native);
    assert_eq!(state.tokens(), &f.tokens);
    assert!(state.allocations() == f.allocations);
    assert_eq!(state.native().outstanding(), Ok(supply::GENESIS_CEC));
    assert_eq!(state.native().future_issued, 0);
    assert_eq!(
        supply::atoms(supply::FUTURE_CEC, 0),
        Ok(800_000_000_000_000)
    );
    assert_eq!(state.tokens()[0].remaining(), Ok(Some(300)));
    assert_eq!(state.tokens()[0].outstanding(), Ok(700));
    assert_eq!(state.tokens()[1].remaining(), Ok(None));
    assert_eq!(state.tokens()[1].outstanding(), Ok(900));
    assert_ne!(team().verifying_key(), issuer().verifying_key());
    assert_ne!(owner(3).bytes(), issuer().verifying_key().to_bytes());
    for record in state.tokens() {
        assert_eq!(record.authority_nonce, 0);
        assert_eq!(record.burned, 0);
    }
    bytes.allocations.fill(0);
    bytes.registry.fill(0);
    bytes.bootstrap.fill(0);
    assert!(state == f.state());
    // Repeat construction returns the same declarations, never credits an account.
    let registry = state.registry(f.context()).unwrap();
    assert_eq!(registry.admission_key(), f.bootstrap.admission_key);
    assert_eq!(registry.tokens().len(), 2);
    assert!(!registry.tokens().contains_key(&NATIVE));
    assert_eq!(registry.registration_id(&[1; 32]), None);
    let mut wrong = f.context();
    wrong.bootstrap[0] ^= 1;
    assert!(matches!(state.registry(wrong), Err(Reject::Context)));
}

#[test]
fn genuine_signed_admission_applies_once_without_issuing_value() {
    let f = Fixture::new();
    let mut r = f.registry();
    let native_before = r.native().clone();
    for (asset, policy) in [
        ([3; 32], SupplyPolicy::LifetimeCap(1000)),
        ([4; 32], SupplyPolicy::IssuerManaged),
    ] {
        let signed = admission(&f, asset, policy);
        // Exercise actual bounded candidate decoding before the authoritative path.
        let c = Candidate::decode(&signed.encode().unwrap()).unwrap();
        let id = c.identity().unwrap();
        assert_eq!(r.register(&c), Ok(id));
        assert_eq!(r.registration_id(&asset), Some(id));
        assert_eq!(r.tokens()[&asset], token(asset, policy, 0));
        assert_eq!(r.tokens()[&asset].outstanding(), Ok(0));
        unchanged(&mut r, &c);
    }
    assert_eq!(r.native(), &native_before);
    assert_eq!(r.tokens()[&[1; 32]], f.tokens[0]);
    assert_eq!(r.tokens()[&[2; 32]], f.tokens[1]);
}

#[test]
fn scaled_native_initialization_uses_u128_totals_and_u64_allocations() {
    let mut f = Fixture::new();
    // A separate synthetic precision exercises aggregate value above u64 without
    // a large note population. It selects no public deployment denomination.
    f.bootstrap.native_precision = 5;
    f.native.precision = 5;
    f.native.genesis_issued = supply::atoms(supply::GENESIS_CEC, 5).unwrap();
    f.allocations[0].amount = u64::MAX;
    f.allocations[1].amount =
        u64::try_from(f.native.genesis_issued - u128::from(u64::MAX)).unwrap();
    let state = f.state();
    let total: u128 = state.allocations()[..2]
        .iter()
        .map(|a| u128::from(a.amount))
        .sum();
    assert_eq!(total, 20_000_000_000_000_000_000);
    assert_eq!(state.native().outstanding(), Ok(total));
    assert_eq!(
        supply::atoms(supply::FUTURE_CEC, 5),
        Ok(80_000_000_000_000_000_000)
    );
    assert_eq!(state.native().future_issued, 0);
}

#[test]
fn admission_rejects_wrong_authority_and_tampered_authenticated_fields_atomically() {
    let f = Fixture::new();
    let valid = admission(&f, [3; 32], SupplyPolicy::LifetimeCap(1000));
    let mut cases = Vec::new();
    let mut c = valid.clone();
    sign(&mut c, &issuer()); // Issuer cannot admit itself.
    cases.push(c);
    let mut c = valid.clone();
    sign(&mut c, &SigningKey::from_bytes(&[9; 32]));
    cases.push(c);
    let mut c = valid.clone();
    c.signature.as_mut().unwrap()[0] ^= 1;
    cases.push(c);
    let mut c = valid.clone();
    c.signature = None;
    cases.push(c);
    for kind in [
        Kind::Register {
            asset: [4; 32],
            precision: 0,
            policy: SupplyPolicy::LifetimeCap(1000),
            issuer: issuer().verifying_key().to_bytes(),
            nonce: 0,
        },
        Kind::Register {
            asset: [3; 32],
            precision: 1,
            policy: SupplyPolicy::LifetimeCap(1000),
            issuer: issuer().verifying_key().to_bytes(),
            nonce: 0,
        },
        Kind::Register {
            asset: [3; 32],
            precision: 0,
            policy: SupplyPolicy::IssuerManaged,
            issuer: issuer().verifying_key().to_bytes(),
            nonce: 0,
        },
        Kind::Register {
            asset: [3; 32],
            precision: 0,
            policy: SupplyPolicy::LifetimeCap(999),
            issuer: issuer().verifying_key().to_bytes(),
            nonce: 0,
        },
        Kind::Register {
            asset: [3; 32],
            precision: 0,
            policy: SupplyPolicy::LifetimeCap(1000),
            issuer: SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(),
            nonce: 0,
        },
        Kind::Rotate {
            asset: [3; 32],
            new_issuer: issuer().verifying_key().to_bytes(),
            nonce: 1,
        },
    ] {
        let mut c = valid.clone();
        c.body.kind = kind;
        cases.push(c);
    }
    let mut r = f.registry();
    for c in cases {
        unchanged(&mut r, &c);
    }
    assert!(r.register(&valid).is_ok());
}

#[test]
fn admission_rejects_context_native_nonce_policy_and_control_shape() {
    let f = Fixture::new();
    let valid = admission(&f, [3; 32], SupplyPolicy::LifetimeCap(1000));
    let mut r = f.registry();
    for i in 0..4 {
        let mut c = valid.clone();
        match i {
            0 => c.body.context.bootstrap[0] ^= 1,
            1 => c.body.context.genesis[0] ^= 1,
            2 => c.body.context.proof[0] ^= 1,
            _ => c.body.context.policy[0] ^= 1,
        }
        sign(&mut c, &team()); // Even a genuine signature cannot select context.
        unchanged(&mut r, &c);
    }
    let mut invalid_kinds = vec![];
    for i in 0..5 {
        let mut kind = valid.body.kind.clone();
        if let Kind::Register {
            asset,
            precision,
            policy,
            issuer,
            nonce,
        } = &mut kind
        {
            match i {
                0 => *asset = NATIVE,
                1 => *precision = supply::MAX_PRECISION + 1,
                2 => *policy = SupplyPolicy::LifetimeCap(0),
                3 => *issuer = [0; 32],
                _ => *nonce = 1,
            }
        }
        invalid_kinds.push(kind);
    }
    for kind in invalid_kinds {
        let mut c = valid.clone();
        c.body.kind = kind;
        unchanged(&mut r, &c);
    }
    // Bypass the signing helper for malformed bodies: real boundary must reject
    // them itself, before any registry/index/nonce effect.
    for i in 0..5 {
        let mut c = valid.clone();
        match i {
            0 => c.body.fee = 1, // Offered fee has no funding at this boundary.
            1 => c.body.root = owner(5),
            2 => c.body.outputs.push(owner(6)),
            3 => c.body.nullifiers.push(owner(7)),
            _ => c.proof.push(1),
        }
        unchanged(&mut r, &c);
    }
}

#[test]
fn previously_valid_signature_does_not_bypass_current_duplicate_state() {
    let f = Fixture::new();
    let mut r = f.registry();
    let c = admission(&f, [3; 32], SupplyPolicy::LifetimeCap(1000));
    let mut conflict = admission(&f, [3; 32], SupplyPolicy::IssuerManaged);
    assert_eq!(
        conflict.check_registration(r.context(), r.admission_key()),
        Ok(())
    );
    assert!(r.register(&c).is_ok());
    unchanged(&mut r, &conflict);
    unchanged(&mut r, &c);
    if let Kind::Register { issuer, .. } = &mut conflict.body.kind {
        *issuer = team().verifying_key().to_bytes();
    }
    sign(&mut conflict, &team());
    unchanged(&mut r, &conflict);
    // Genesis definitions are equally protected from re-registration/reset.
    unchanged(&mut r, &admission(&f, [1; 32], SupplyPolicy::IssuerManaged));
    assert_eq!(r.tokens()[&[1; 32]].lifetime_issued, 700);
    assert_eq!(r.tokens()[&[3; 32]].policy, SupplyPolicy::LifetimeCap(1000));
}

#[test]
fn allocation_authorization_rejects_changed_keys_context_assets_recipients_and_value() {
    let f = Fixture::new();
    let trusted = f.bytes();
    for i in 0..8 {
        let mut bad = Fixture::new();
        match i {
            0 => bad.bootstrap.admission_key = issuer().verifying_key().to_bytes(),
            1 => bad.bootstrap.network[0] ^= 1,
            2 => bad.allocations[2].owner = owner(8),
            3 => {
                // Correct sums and shape still do not authorize another value.
                bad.allocations[2].amount += 1;
                bad.tokens[0].lifetime_issued += 1;
            }
            4 => {
                bad.tokens[0].asset = [2; 32];
                bad.tokens.remove(1);
                bad.allocations[2].asset = [2; 32];
                bad.allocations[3].asset = [2; 32];
                bad.allocations.pop();
            }
            5 => bad.tokens[0].issuer = team().verifying_key().to_bytes(),
            6 => bad.tokens[0].policy = SupplyPolicy::IssuerManaged,
            _ => {
                bad.bootstrap.native_precision = 1;
                bad.native.precision = 1;
                bad.native.genesis_issued *= 10;
                bad.allocations[0].amount *= 10;
                bad.allocations[1].amount *= 10;
            }
        }
        let supplied = bad.bytes();
        assert!(matches!(
            AllocationState::initialize(&trusted.config(), &supplied.config()),
            Err(Reject::Authorization)
        ));
    }
    assert!(f.state().allocations() == f.allocations);
}

#[test]
fn even_selected_configuration_must_satisfy_all_genesis_invariants() {
    // Trust does not bypass accounting, shape, initial nonces/counters or codecs.
    for i in 0..8 {
        let mut f = Fixture::new();
        match i {
            0 => f.allocations[2].amount += 1,
            1 => f.tokens[0].burned = 1,
            2 => f.tokens[0].authority_nonce = 1,
            3 => {
                // Rewards may be valid supply snapshots, never initial supply.
                f.native.eligible_rewards = 1;
                f.native.future_issued = supply::REWARD_CEC;
            }
            4 => f.native.burned = 1,
            5 => f.bootstrap.native_precision = 1,
            6 => f.allocations[4].asset = [9; 32],
            _ => f.allocations[0].amount -= 1,
        }
        let bytes = f.bytes();
        assert!(AllocationState::initialize(&bytes.config(), &bytes.config()).is_err());
    }
    let good = Fixture::new().bytes();
    let mut bad_bytes = Vec::new();
    let mut b = good.clone();
    b.allocations[9..13].copy_from_slice(&1u32.to_le_bytes()); // Wrong first ordinal.
    bad_bytes.push(b);
    let mut b = good.clone();
    b.allocations[9 + 3 * 76..13 + 3 * 76].copy_from_slice(&0u32.to_le_bytes());
    bad_bytes.push(b); // Duplicate (asset, ordinal), not duplicate recipient.
    let mut b = good.clone();
    b.allocations[9 + 36..9 + 68].fill(0); // Zero owner.
    bad_bytes.push(b);
    let mut b = good.clone();
    b.allocations[9 + 68..9 + 76].fill(0); // Zero amount.
    bad_bytes.push(b);
    let mut b = good.clone();
    b.allocations[9 + 36..9 + 68].fill(255); // Noncanonical field.
    bad_bytes.push(b);
    let mut b = good.clone();
    b.allocations.push(0); // Trailing data.
    bad_bytes.push(b);
    let mut b = good.clone();
    b.registry.pop();
    bad_bytes.push(b);
    let mut b = good.clone();
    b.bootstrap = b"old-genesis".to_vec();
    bad_bytes.push(b);
    for b in bad_bytes {
        assert!(AllocationState::initialize(&b.config(), &b.config()).is_err());
    }
}

#[test]
fn capped_excess_and_issuer_managed_finite_domain_refuse() {
    let mut f = Fixture::new();
    f.tokens[0].lifetime_issued = 1001;
    f.allocations[2].amount = 651;
    // Malformed cap record cannot even be encoded as a valid selected config.
    assert_eq!(
        supply::encode_registry(&f.native, &f.tokens),
        Err(Reject::Bounds)
    );
    // Exercise the initializer against the malformed wire record too.
    let mut bytes = Fixture::new().bytes();
    // NAMG1 + native (62) + count (2) + length (2) + token's issued offset (87).
    let issued_offset = 5 + 62 + 2 + 2 + 87;
    bytes.registry[issued_offset..issued_offset + 16].copy_from_slice(&1001u128.to_le_bytes());
    assert!(AllocationState::initialize(&bytes.config(), &bytes.config()).is_err());
    let mut t = token([5; 32], SupplyPolicy::IssuerManaged, u128::MAX);
    assert_eq!(t.remaining(), Ok(None));
    assert_eq!(t.check_mint_amount(1), Err(Reject::Overflow));
    t.authority_nonce = u64::MAX;
    assert_eq!(t.next_nonce(), Err(Reject::Overflow));
    let state = Fixture::new().state();
    assert_eq!(
        state.tokens()[0].check_mint_amount(301),
        Err(Reject::Bounds)
    );
    assert_eq!(state.tokens()[1].check_mint_amount(1001), Ok(()));
}

#[test]
fn ordered_replay_and_existing_record_codecs_have_equal_continuation() {
    let f = Fixture::new();
    let bytes = f.bytes();
    let (native, tokens) = supply::decode_registry(&bytes.registry).unwrap();
    let allocations = supply::decode_allocations(&bytes.allocations).unwrap();
    let roundtrip = Bytes {
        bootstrap: Bootstrap::decode(&bytes.bootstrap)
            .unwrap()
            .encode()
            .unwrap(),
        registry: supply::encode_registry(&native, &tokens).unwrap(),
        allocations: supply::encode_allocations(&allocations).unwrap(),
    };
    let state = AllocationState::initialize(&bytes.config(), &roundtrip.config()).unwrap();
    let mut left = f.registry();
    let mut right = state.registry(f.context()).unwrap();
    for c in [
        admission(&f, [3; 32], SupplyPolicy::LifetimeCap(2000)),
        admission(&f, [4; 32], SupplyPolicy::IssuerManaged),
    ] {
        assert_eq!(left.register(&c), right.register(&c));
        assert!(left == right);
        let encoded = left.encode_records().unwrap();
        let (native, tokens) = supply::decode_registry(&encoded).unwrap();
        assert_eq!(native, *left.native());
        assert_eq!(tokens, left.tokens().values().cloned().collect::<Vec<_>>());
        assert_eq!(encoded, right.encode_records().unwrap());
        unchanged(&mut left, &c);
        unchanged(&mut right, &c);
    }
    let next = admission(&f, [5; 32], SupplyPolicy::LifetimeCap(500));
    assert_eq!(left.register(&next), right.register(&next));
    assert!(left == right);
}

#[test]
fn full_registry_refuses_admission_without_changing_indexes() {
    let mut f = Fixture::new();
    f.tokens = (1..=supply::MAX_TOKENS)
        .map(|n| {
            let mut asset = [0; 32];
            asset[..8].copy_from_slice(&(n as u64).to_be_bytes());
            token(asset, SupplyPolicy::IssuerManaged, 0)
        })
        .collect();
    f.allocations.truncate(2); // All token genesis allocations are explicitly zero.
    let mut r = f.registry();
    let candidate = admission(&f, [255; 32], SupplyPolicy::IssuerManaged);
    assert_eq!(r.tokens().len(), supply::MAX_TOKENS);
    let before = r.clone();
    assert_eq!(r.register(&candidate), Err(Reject::Bounds));
    assert!(r == before);
}
