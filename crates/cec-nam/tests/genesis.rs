//! Synthetic public allocations and spending secrets only.
use cec_nam::{
    Id, Reject, digest,
    genesis::{self, Genesis, Trust},
    note::{self, FieldBytes, NATIVE},
    proof::NoteTree,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
use ed25519_dalek::SigningKey;
use pasta_curves::Fp;

struct Config {
    bootstrap: Vec<u8>,
    registry: Vec<u8>,
    allocations: Vec<u8>,
}
impl Config {
    fn public_fixture() -> Self {
        let key = SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes();
        let bootstrap = Bootstrap {
            network: [9; 32],
            native_precision: 0,
            admission_key: key,
        };
        let native = NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let owner = FieldBytes::from_field(note::owner(Fp::from(11)).unwrap());
        let tokens = [
            TokenRecord {
                asset: [1; 32],
                precision: 0,
                issuer: key,
                policy: SupplyPolicy::LifetimeCap(2000),
                lifetime_issued: 1400,
                burned: 0,
                authority_nonce: 0,
            },
            TokenRecord {
                asset: [2; 32],
                precision: 0,
                issuer: key,
                policy: SupplyPolicy::IssuerManaged,
                lifetime_issued: 1800,
                burned: 0,
                authority_nonce: 0,
            },
        ];
        let allocations = [
            (NATIVE, 0, 1000),
            (NATIVE, 1, supply::GENESIS_CEC as u64 - 1000),
            ([1; 32], 0, 700),
            ([1; 32], 1, 700),
            ([2; 32], 0, 1800),
        ]
        .map(|(asset, ordinal, amount)| Allocation {
            asset,
            ordinal,
            amount,
            owner,
        });
        Self {
            bootstrap: bootstrap.encode().unwrap(),
            registry: supply::encode_registry(&native, &tokens).unwrap(),
            allocations: supply::encode_allocations(&allocations).unwrap(),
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
const PROOF: Id = [3; 32];
const POLICY: Id = [4; 32];
fn trust(bytes: &[u8]) -> Trust {
    Trust {
        artifact: genesis::artifact_identity(bytes),
        proof: PROOF,
        policy: POLICY,
    }
}

#[test]
fn complete_public_genesis_reconstructs_exact_notes_registry_root_and_identity() {
    let config = Config::public_fixture();
    let bytes = genesis::build(&config.config(), PROOF, POLICY).unwrap();
    assert_eq!(
        bytes,
        genesis::build(&config.config(), PROOF, POLICY).unwrap()
    );
    let genesis = Genesis::authenticate(&bytes, &trust(&bytes)).unwrap();
    let replayed = Genesis::authenticate(genesis.bytes(), &trust(&bytes)).unwrap();
    assert!(genesis == replayed);
    assert_eq!(
        genesis.context().bootstrap,
        genesis.allocations().bootstrap().identity().unwrap()
    );
    assert!(genesis.registry().context() == genesis.context());
    assert_eq!(
        genesis.registry().encode_records().unwrap(),
        config.registry
    );
    assert_eq!(genesis.registry().native().future_issued, 0);
    assert_eq!(genesis.registry().native().burned, 0);
    assert_eq!(genesis.registry().native().eligible_rewards, 0);
    assert_eq!(
        genesis
            .registry()
            .tokens()
            .get(&[1; 32])
            .unwrap()
            .remaining(),
        Ok(Some(600))
    );
    assert_eq!(
        genesis
            .registry()
            .tokens()
            .get(&[2; 32])
            .unwrap()
            .remaining(),
        Ok(None)
    );
    let tree = NoteTree::new(genesis.commitments()).unwrap();
    assert!(tree.root() == genesis.root());
    for (position, allocation) in genesis.allocations().allocations().iter().enumerate() {
        let opening = genesis.opening(position).unwrap();
        assert_eq!(opening.asset, allocation.asset);
        assert_eq!(opening.amount, allocation.amount);
        assert!(opening.owner == allocation.owner);
        assert!(opening == replayed.opening(position).unwrap());
        let commitment = opening.commitment().unwrap();
        assert!(commitment == genesis.commitments()[position]);
        assert!(tree.membership(position as u32).unwrap().root(commitment) == genesis.root());
        assert!(opening.nullifier(Fp::from(11)).is_ok());
        assert!(opening.nullifier(Fp::from(12)).is_err());
    }
    // Distinct authorized allocations with identical asset/owner/amount remain
    // separate notes; there is no recipient-based duplicate heuristic.
    assert!(genesis.commitments()[2] != genesis.commitments()[3]);
    assert!(genesis.opening(genesis.commitments().len()).is_err());
    // Independently selected proof/policy identities bind construction before
    // the final genesis identity; changing them selects different genesis notes.
    let other_bytes = genesis::build(&config.config(), [7; 32], [8; 32]).unwrap();
    let other = Genesis::authenticate(
        &other_bytes,
        &Trust {
            artifact: genesis::artifact_identity(&other_bytes),
            proof: [7; 32],
            policy: [8; 32],
        },
    )
    .unwrap();
    assert_ne!(genesis.context().genesis, other.context().genesis);
    assert!(genesis.commitments() != other.commitments());
    assert_ne!(genesis.artifact_identity(), other.artifact_identity());
}

#[test]
fn external_trust_and_complete_association_refuse_substitution() {
    let config = Config::public_fixture();
    let bytes = genesis::build(&config.config(), PROOF, POLICY).unwrap();
    let trusted = trust(&bytes);
    let mut wrong = trusted;
    wrong.artifact[0] ^= 1;
    assert!(matches!(
        Genesis::authenticate(&bytes, &wrong),
        Err(Reject::Authorization)
    ));
    wrong = trusted;
    wrong.proof[0] ^= 1;
    assert!(matches!(
        Genesis::authenticate(&bytes, &wrong),
        Err(Reject::Context)
    ));
    wrong = trusted;
    wrong.policy[0] ^= 1;
    assert!(matches!(
        Genesis::authenticate(&bytes, &wrong),
        Err(Reject::Context)
    ));
    let leaves = 5
        + 4
        + config.bootstrap.len()
        + 4
        + config.registry.len()
        + 4
        + config.allocations.len()
        + 64
        + 4; // Mandatory framed empty partition in the current NAMI2 fixture.
    assert_eq!(&bytes[..5], b"NAMI2");
    assert_eq!(&bytes[leaves - 4..leaves], &0u32.to_le_bytes());
    let commitment = leaves + 9;
    // Re-anchor intentionally malformed test data so refusal exercises exact
    // reconstruction rather than only the external artifact digest.
    for offset in [
        commitment,
        commitment + 32,
        bytes.len() - 64,
        bytes.len() - 32,
    ] {
        let mut changed = bytes.clone();
        changed[offset..offset + 32].copy_from_slice(&FieldBytes::from_field(Fp::from(19)).bytes());
        assert!(Genesis::authenticate(&changed, &trust(&changed)).is_err());
    }
    let mut duplicated = bytes.clone();
    duplicated[commitment + 32..commitment + 64]
        .copy_from_slice(&bytes[commitment..commitment + 32]);
    assert!(Genesis::authenticate(&duplicated, &trust(&duplicated)).is_err());
    // A fully self-consistent replacement tree and final hash still cannot
    // detach commitments from the authenticated allocation-to-opening relation.
    let original = Genesis::authenticate(&bytes, &trusted).unwrap();
    let mut unrelated = original.commitments().to_vec();
    unrelated[0] = FieldBytes::from_field(Fp::from(19));
    let mut detached = bytes.clone();
    detached[commitment..commitment + 32].copy_from_slice(&unrelated[0].bytes());
    let root_offset = detached.len() - 64;
    detached[root_offset..root_offset + 32]
        .copy_from_slice(&NoteTree::new(&unrelated).unwrap().root().bytes());
    let identity = digest(
        b"NAM/genesis",
        &[
            &original.context().bootstrap,
            &config.registry,
            &config.allocations,
            &[], // Empty ordinary-NAM partition, still part of the preimage.
            &PROOF,
            &POLICY,
            &detached[leaves..detached.len() - 32],
        ],
    );
    let final_offset = detached.len() - 32;
    detached[final_offset..].copy_from_slice(&identity);
    assert!(matches!(
        Genesis::authenticate(&detached, &trust(&detached)),
        Err(Reject::Context)
    ));
    for count in [0u32, 4, 6, u32::MAX] {
        let mut changed = bytes.clone();
        changed[leaves + 5..leaves + 9].copy_from_slice(&count.to_le_bytes());
        assert!(Genesis::authenticate(&changed, &trust(&changed)).is_err());
    }
    let mut changed = Config::public_fixture();
    let mut allocations = supply::decode_allocations(&changed.allocations).unwrap();
    for field in 0..4 {
        let mut substituted = allocations.clone();
        match field {
            0 => substituted[2].asset = [2; 32],
            1 => substituted[2].amount += 1,
            2 => substituted[2].owner = FieldBytes::from_field(note::owner(Fp::from(12)).unwrap()),
            3 => substituted[2].ordinal += 1,
            _ => unreachable!(),
        }
        if let Ok(encoded) = supply::encode_allocations(&substituted) {
            changed.allocations = encoded;
            if let Ok(artifact) = genesis::build(&changed.config(), PROOF, POLICY) {
                assert!(Genesis::authenticate(&artifact, &trusted).is_err());
            }
        }
    }
    allocations.pop();
    changed.allocations = supply::encode_allocations(&allocations).unwrap();
    assert!(genesis::build(&changed.config(), PROOF, POLICY).is_err());
}

#[test]
fn strict_bounded_current_only_artifact() {
    let config = Config::public_fixture();
    let bytes = genesis::build(&config.config(), PROOF, POLICY).unwrap();
    for cut in [0, 4, 5, 9, 70, bytes.len() - 1] {
        let truncated = &bytes[..cut];
        assert!(Genesis::authenticate(truncated, &trust(truncated)).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(Genesis::authenticate(&extra, &trust(&extra)).is_err());
    let mut predecessor = bytes.clone();
    predecessor[..5].copy_from_slice(b"NAMI1");
    assert!(Genesis::authenticate(&predecessor, &trust(&predecessor)).is_err());
    let mut oversized = bytes.clone();
    oversized[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Genesis::authenticate(&oversized, &trust(&oversized)),
        Err(Reject::Bounds)
    ));
    for old in [b"CECPAY02".as_slice(), b"PNDRND1E", b"NAMG1"] {
        assert!(Genesis::authenticate(old, &trust(old)).is_err());
    }
}
