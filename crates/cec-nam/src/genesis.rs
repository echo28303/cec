//! Complete direct current genesis. Public allocation declarations determine
//! public genesis rho; ordinary notes retain the random private constructor.
//! Spending secrets never enter this artifact. Construction is not authority:
//! only an independently selected complete-artifact anchor authenticates it.
use crate::{
    Id, Reader, Reject, Result, digest,
    note::{FieldBytes, Opening},
    operation::Context,
    proof::NoteTree,
    registry::{AllocationState, GenesisConfig, Registry},
    supply,
};

const TAG: &[u8; 5] = b"NAMI1";
const LEAVES_TAG: &[u8; 5] = b"NAML1";
const MAX_BOOTSTRAP: usize = 70;
const MAX_REGISTRY: usize = 5 + 62 + 2 + supply::MAX_TOKENS * 129;
const MAX_ALLOCATIONS: usize = 9 + supply::MAX_ALLOCATIONS * 76;
pub const MAX_ARTIFACT_BYTES: usize = 5
    + 12
    + MAX_BOOTSTRAP
    + MAX_REGISTRY
    + MAX_ALLOCATIONS
    + 64
    + 5
    + 4
    + supply::MAX_ALLOCATIONS * 32
    + 64;

/// All three values come from independently authenticated configuration. An
/// anchor copied out of the supplied artifact does not grant initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    pub artifact: Id,
    pub proof: Id,
    pub policy: Id,
}

/// Complete immutable authenticated initialization, ready for the common ledger
/// to install atomically. It contains no spent/applied state or fee entitlement;
/// those indexes begin empty and the conserved fee holding begins at zero.
#[derive(Clone, PartialEq, Eq)]
pub struct Genesis {
    bytes: Vec<u8>,
    artifact: Id,
    context: Context,
    allocations: AllocationState,
    registry: Registry,
    commitments: Vec<FieldBytes>,
    root: FieldBytes,
    construction: Id,
}

/// Construct the canonical *untrusted* artifact. S03's whole declared allocation
/// is mandatory; there is exactly one real note for every explicit bounded-note
/// record, in canonical asset/ordinal order, and no appended dummy leaves.
pub fn build(config: &GenesisConfig<'_>, proof: Id, policy: Id) -> Result<Vec<u8>> {
    let state = AllocationState::initialize(config, config)?;
    let construction = construction_identity(config);
    let commitments = state
        .allocations()
        .iter()
        .enumerate()
        .map(|(position, allocation)| opening(construction, position, allocation)?.commitment())
        .collect::<Result<Vec<_>>>()?;
    let root = NoteTree::new(&commitments)?.root();
    let leaves = encode_leaves(&commitments, root)?;
    let genesis = genesis_identity(&state, config, &leaves)?;
    let mut bytes = TAG.to_vec();
    crate::put_bytes(&mut bytes, config.bootstrap)?;
    crate::put_bytes(&mut bytes, config.registry)?;
    crate::put_bytes(&mut bytes, config.allocations)?;
    bytes.extend(proof);
    bytes.extend(policy);
    bytes.extend(leaves);
    bytes.extend(genesis);
    Ok(bytes)
}

pub fn artifact_identity(bytes: &[u8]) -> Id {
    digest(b"NAM/genesis-artifact", &[bytes])
}

impl Genesis {
    /// Authenticate before selecting any state. Reconstructing canonical bytes
    /// checks every allocation/opening/commitment/position/root and final identity;
    /// signed runtime registration is not a substitute for this direct genesis.
    pub fn authenticate(bytes: &[u8], trusted: &Trust) -> Result<Self> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(Reject::Bounds);
        }
        if artifact_identity(bytes) != trusted.artifact {
            return Err(Reject::Authorization);
        }
        let mut reader = Reader::new(bytes);
        if &reader.array::<5>()? != TAG {
            return Err(Reject::Encoding);
        }
        let bootstrap = reader.bytes(MAX_BOOTSTRAP)?;
        let records = reader.bytes(MAX_REGISTRY)?;
        let allocations = reader.bytes(MAX_ALLOCATIONS)?;
        let proof = reader.array()?;
        let policy = reader.array()?;
        if proof != trusted.proof || policy != trusted.policy {
            return Err(Reject::Context);
        }
        if &reader.array::<5>()? != LEAVES_TAG {
            return Err(Reject::Encoding);
        }
        let count = reader.u32()? as usize;
        if count > supply::MAX_ALLOCATIONS {
            return Err(Reject::Bounds);
        }
        let mut commitments = Vec::with_capacity(count);
        for _ in 0..count {
            commitments.push(FieldBytes::new(reader.array()?)?);
        }
        let root = FieldBytes::new(reader.array()?)?;
        let genesis = reader.array()?;
        reader.end()?;
        let config = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &records,
            allocations: &allocations,
        };
        // Rebuild independently; an unrelated leaf list cannot pass merely by
        // being internally consistent or matching its own claimed root/hash.
        if build(&config, proof, policy)? != bytes {
            return Err(Reject::Context);
        }
        let allocation_state = AllocationState::initialize(&config, &config)?;
        let context = Context {
            bootstrap: allocation_state.bootstrap().identity()?,
            genesis,
            proof,
            policy,
        };
        let registry = allocation_state.registry(context.clone())?;
        Ok(Self {
            bytes: bytes.to_vec(),
            artifact: trusted.artifact,
            context,
            allocations: allocation_state,
            registry,
            commitments,
            root,
            construction: construction_identity(&config),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn artifact_identity(&self) -> Id {
        self.artifact
    }
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn allocations(&self) -> &AllocationState {
        &self.allocations
    }
    pub fn registry(&self) -> &Registry {
        &self.registry
    }
    pub fn commitments(&self) -> &[FieldBytes] {
        &self.commitments
    }
    pub fn root(&self) -> FieldBytes {
        self.root
    }

    /// Reconstruct public genesis note data only. Membership, secret knowledge
    /// and current-state eligibility remain required for an ordinary transfer.
    pub fn opening(&self, position: usize) -> Result<Opening> {
        let allocation = self
            .allocations
            .allocations()
            .get(position)
            .ok_or(Reject::Bounds)?;
        opening(self.construction, position, allocation)
    }
}

fn construction_identity(config: &GenesisConfig<'_>) -> Id {
    digest(
        b"NAM/genesis-construction",
        &[config.bootstrap, config.registry, config.allocations],
    )
}

fn opening(construction: Id, position: usize, allocation: &supply::Allocation) -> Result<Opening> {
    let position = u32::try_from(position).map_err(|_| Reject::Bounds)?;
    // Rejection sampling preserves canonical full-width Fp encoding. The
    // public derivation includes the complete configuration and exact position,
    // so distinct authorized allocations to one recipient remain distinct.
    let mut attempt = 0u32;
    let rho = loop {
        let bytes = digest(
            b"NAM/genesis-rho",
            &[
                &construction,
                &position.to_le_bytes(),
                &attempt.to_le_bytes(),
            ],
        );
        if let Ok(rho) = FieldBytes::new(bytes) {
            if !rho.is_zero() {
                break rho;
            }
        }
        attempt = attempt.checked_add(1).ok_or(Reject::Overflow)?;
    };
    let note = Opening {
        asset: allocation.asset,
        amount: allocation.amount,
        owner: allocation.owner,
        rho,
    };
    note.validate()?;
    Ok(note)
}

fn encode_leaves(commitments: &[FieldBytes], root: FieldBytes) -> Result<Vec<u8>> {
    let count = u32::try_from(commitments.len()).map_err(|_| Reject::Bounds)?;
    let mut bytes = LEAVES_TAG.to_vec();
    bytes.extend(count.to_le_bytes());
    for commitment in commitments {
        bytes.extend(commitment.bytes());
    }
    bytes.extend(root.bytes());
    Ok(bytes)
}

fn genesis_identity(
    state: &AllocationState,
    config: &GenesisConfig<'_>,
    leaves: &[u8],
) -> Result<Id> {
    Ok(digest(
        b"NAM/genesis",
        &[
            &state.bootstrap().identity()?,
            config.registry,
            config.allocations,
            leaves,
        ],
    ))
}
