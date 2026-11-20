//! Deterministic, native-verified CEC genesis and checkpoint transitions.
//! Retained public pages are authenticated DATA; storage never supplies native
//! authority, a clock, private reservations or a trusted replay checkpoint.
pub mod admission;
pub mod descriptor;
pub mod evidence_verifier;
pub mod fee_market;
pub mod lifetime;
pub mod native_context;
#[doc(hidden)]
pub mod native_verifier;
pub mod retained_lifetime;
/// Canonical registry bound for callers reserving durable checkpoint capacity.
pub const MAX_REGISTRY_STATE_BYTES: usize = cec_nam::registry::MAX_STATE_BYTES;
mod checked_entry;
pub mod genesis_import_observation;
pub mod genesis_publication;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod local_authorization;
mod native_history;
mod native_history_index;
pub use native_history::PublicHistoryRecord;
pub mod page_store;
pub mod paged_state;
pub use cec_core::block_context::{BlockContext, ConsensusTime};
pub mod history_work;
pub mod staking;
pub mod state_view;
use cec_core::{
    Id,
    certificate::Receipt,
    wire::{Context, Reader, hash, put_bytes},
};
use cec_crypto::{
    CheckedPayment as VerifiedPayment, CommitmentTree, NativeCrypto, RootMembership, TREE_CAPACITY,
};
pub use descriptor::{Limits, NetworkDescriptor, RosterMember};
/// Actual authenticated operation conflict identity; never a monetary nullifier.
pub fn authority_claim(payment: &VerifiedPayment) -> Option<cec_core::protocol::AuthorityClaim> {
    use cec_core::protocol::AuthorityClaim;
    use cec_nam::operation::Kind;
    payment.nam_candidate().and_then(|c| match c.body.kind {
        Kind::DposClaim { ref statement } => cec_nam::dpos::Statement::decode(statement)
            .ok()
            .filter(|s| {
                matches!(
                    s.action,
                    cec_nam::dpos::Action::Adopt
                        | cec_nam::dpos::Action::AdoptCommission
                        | cec_nam::dpos::Action::CaptureReserve
                        | cec_nam::dpos::Action::RealizeReserve
                )
            })
            .map(|s| AuthorityClaim::Entitlement {
                identity: s
                    .reserve_selection
                    .map(|selection| selection.source(s.binding))
                    .or_else(|| {
                        s.commission_selection
                            .map(|selection| selection.source(s.binding, s.outputs[0].1.pool))
                    })
                    .unwrap_or(s.entitlement),
            }),
        Kind::DposAdmin { ref statement } => {
            cec_nam::dpos::admin::ControlRequest::decode(statement)
                .ok()
                .map(|r| AuthorityClaim::Staking {
                    pool: r.pool,
                    sequence: r.sequence,
                })
        }
        Kind::Vesting { ref statement } => {
            cec_nam::vesting::Statement::decode(statement)
                .ok()
                .map(|s| AuthorityClaim::Entitlement {
                    identity: s.source(),
                })
        }
        Kind::Register { asset, .. } => Some(AuthorityClaim::Admission { asset }),
        Kind::Mint { asset, nonce, .. }
        | Kind::Burn { asset, nonce, .. }
        | Kind::Rotate { asset, nonce, .. } => Some(AuthorityClaim::Issuer { asset, nonce }),
        _ => None,
    })
}

pub use checked_entry::ValidatedEntry;
use im::{OrdMap, OrdSet, Vector};
use state_view::StateView;
use std::{collections::BTreeSet, ops::Index, sync::Arc};

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("RESERVATION_ADMISSION_EXPIRED")]
    AdmissionExpired,
    #[error("COMMITTED_RESERVATION_ADMISSION_REQUIRED")]
    AdmissionRequired,
    #[error("EVIDENCE_VERIFIER: {0}")]
    NativeEvidence(#[from] native_verifier::NativeError),
    #[error("NAM_REJECT: {0:?}")]
    Nam(cec_nam::Reject),
    #[error("STAKING_REJECT: {0:?}")]
    Staking(cec_nam::dpos::Reject),
    #[error("UNSUPPORTED_NAM_RUNTIME_KIND")]
    UnsupportedKind,
    #[error("INVALID_DESCRIPTOR")]
    Descriptor,
    /// An authenticated B03 native set has no complete supported financial
    /// authority. This closes financial emission without invalidating its block.
    #[error("FINANCIAL_AUTHORITY_UNAVAILABLE")]
    FinancialAuthorityUnavailable,
    #[error("PUBLIC_STATE_IO")]
    PublicStateIo,
    #[error("PUBLIC_STATE_CORRUPT")]
    PublicStateCorrupt,
    #[error("WRONG_PROFILE")]
    Profile,
    #[error("INVALID_GENESIS")]
    Genesis,
    #[error("INVALID_HEIGHT_OR_REPLAY")]
    Height,
    #[error("INVALID_TRANSACTION_ORDER")]
    Order,
    #[error("INVALID_PROPOSAL_SELECTION")]
    Selection,
    #[error("ALREADY_CHECKPOINTED")]
    Spent,
    #[error("CHECKPOINT_CAPACITY_EXCEEDED")]
    Capacity,
    #[error("ARITHMETIC_OVERFLOW")]
    Arithmetic,
    #[error("LOCAL_RESOURCE_LIMIT")]
    ResourceLimit,
    #[error("RETAINED_EXECUTION_AUTHORIZATION_REQUIRED")]
    RetainedExecutionAuthorizationRequired,
    #[error(transparent)]
    Core(#[from] cec_core::Error),
    #[error(transparent)]
    Crypto(#[from] cec_crypto::CryptoError),
}
pub type Result<T> = std::result::Result<T, LedgerError>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePower {
    pub consensus: Id,
    pub power: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeBlockInput {
    pub current: Vec<NativePower>,
    pub next: Vec<NativePower>,
    pub evidence_hash: Id,
    pub evidence: Vec<staking::ObservedEvidence>,
}
impl NativeBlockInput {
    const MAX_ROSTER_MEMBERS: usize = 1024;
    const MAX_EVIDENCE_RECORD_BYTES: usize = 32 + 1 + 32 + 4 * 8 + 2 * 4 + 4;
    /// Outer parsing envelope. Canonical emitted bytes have the tighter
    /// structural bound below; this limit remains unchanged.
    pub const MAX_ENCODED_BYTES: usize = 1024 * 1024;
    /// Current encoder's complete field maximum, including both largest
    /// rosters and every evidence row's optional validator identifier.
    pub const MAX_CANONICAL_ENCODED_BYTES: usize = 7
        + 2 * (4 + Self::MAX_ROSTER_MEMBERS * (32 + 8))
        + 32
        + 4
        + staking::MAX_CLAIMS * Self::MAX_EVIDENCE_RECORD_BYTES;
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = b"CECNI\x01\x00".to_vec();
        self.encode_authorities(&mut bytes)?;
        if self.evidence_hash == [0; 32] || self.evidence.len() > staking::MAX_CLAIMS {
            return Err(LedgerError::PublicStateCorrupt);
        }
        bytes.extend(self.evidence_hash);
        bytes.extend((self.evidence.len() as u32).to_le_bytes());
        let mut seen = BTreeSet::new();
        for e in &self.evidence {
            if e.identity == [0; 32]
                || !seen.insert(e.identity)
                || e.validator == Some([0; 32])
                || e.offense_height == 0
                || e.offense_height > e.finalized_height
                || e.offense_nanos >= 1_000_000_000
                || e.finalized_nanos >= 1_000_000_000
                || (e.offense_seconds, e.offense_nanos) > (e.finalized_seconds, e.finalized_nanos)
            {
                return Err(LedgerError::PublicStateCorrupt);
            }
            bytes.extend(e.identity);
            bytes.push(u8::from(e.validator.is_some()));
            if let Some(v) = e.validator {
                bytes.extend(v);
            }
            for n in [
                e.offense_height,
                e.offense_seconds,
                e.finalized_height,
                e.finalized_seconds,
            ] {
                bytes.extend(n.to_le_bytes());
            }
            bytes.extend(e.offense_nanos.to_le_bytes());
            bytes.extend(e.finalized_nanos.to_le_bytes());
            bytes.extend(e.kind.to_le_bytes());
        }
        if bytes.len() > Self::MAX_CANONICAL_ENCODED_BYTES {
            return Err(LedgerError::Capacity);
        }
        Ok(bytes)
    }
    fn encode_authorities(&self, bytes: &mut Vec<u8>) -> Result<()> {
        for roster in [&self.current, &self.next] {
            if roster.is_empty() || roster.len() > Self::MAX_ROSTER_MEMBERS {
                return Err(LedgerError::PublicStateCorrupt);
            }
            bytes.extend((roster.len() as u32).to_le_bytes());
            let mut seen = BTreeSet::new();
            let mut total = 0u64;
            for p in roster {
                if p.consensus == [0; 32] || !seen.insert(p.consensus) || p.power == 0 {
                    return Err(LedgerError::PublicStateCorrupt);
                }
                total = total
                    .checked_add(p.power)
                    .filter(|v| *v <= i64::MAX as u64 / 8)
                    .ok_or(LedgerError::Arithmetic)?;
                bytes.extend(p.consensus);
                bytes.extend(p.power.to_le_bytes());
            }
        }
        Ok(())
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, Self::MAX_ENCODED_BYTES)?;
        if r.take(7)? != b"CECNI\x01\x00" {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let mut rosters = Vec::new();
        for _ in 0..2 {
            let count = r.u32()? as usize;
            if count > Self::MAX_ROSTER_MEMBERS {
                return Err(LedgerError::Capacity);
            }
            let mut powers = Vec::with_capacity(count);
            for _ in 0..count {
                powers.push(NativePower {
                    consensus: r.fixed()?,
                    power: r.u64()?,
                });
            }
            rosters.push(powers);
        }
        let evidence_hash = r.fixed()?;
        let count = r.u32()? as usize;
        if count > staking::MAX_CLAIMS {
            return Err(LedgerError::Capacity);
        }
        let mut evidence = Vec::with_capacity(count);
        for _ in 0..count {
            let identity = r.fixed()?;
            let validator = match r.u8()? {
                0 => None,
                1 => Some(r.fixed()?),
                _ => return Err(LedgerError::PublicStateCorrupt),
            };
            evidence.push(staking::ObservedEvidence {
                identity,
                validator,
                offense_height: r.u64()?,
                offense_seconds: r.u64()?,
                finalized_height: r.u64()?,
                finalized_seconds: r.u64()?,
                offense_nanos: r.u32()?,
                finalized_nanos: r.u32()?,
                kind: r.u32()?,
            });
        }
        r.finish()?;
        let input = Self {
            current: rosters.remove(0),
            next: rosters.remove(0),
            evidence_hash,
            evidence,
        };
        if input.encode()? != raw {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(input)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/DPoS/native-finalized-input/v1",
            &[&self.encode()?],
        ))
    }
    fn retained_candidate_authority_identity(&self) -> Result<Id> {
        let mut bytes = Vec::new();
        self.encode_authorities(&mut bytes)?;
        Ok(cec_nam::digest(
            b"CEC/DPoS/S01/retained-segment-authorities/v1",
            &[&bytes],
        ))
    }
}
const _: () =
    assert!(NativeBlockInput::MAX_CANONICAL_ENCODED_BYTES <= NativeBlockInput::MAX_ENCODED_BYTES);

#[cfg(test)]
mod native_input_codec_tests {
    use super::*;

    fn id(value: usize, domain: u8) -> Id {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&(value as u64 + 1).to_le_bytes());
        id[31] = domain;
        id
    }

    #[test]
    fn native_input_canonical_maximum_roundtrip_and_structural_refusals() {
        // Codec DATA only: these dimensions do not appoint native authority or
        // establish a verified misconduct verdict.
        let roster = (0..NativeBlockInput::MAX_ROSTER_MEMBERS)
            .map(|i| NativePower {
                consensus: id(i, 1),
                power: 1,
            })
            .collect::<Vec<_>>();
        let input = NativeBlockInput {
            current: roster.clone(),
            next: roster,
            evidence_hash: [2; 32],
            evidence: (0..staking::MAX_CLAIMS)
                .map(|i| staking::ObservedEvidence {
                    identity: id(i, 3),
                    validator: Some([4; 32]),
                    offense_height: 1,
                    offense_seconds: 1,
                    offense_nanos: 999_999_999,
                    finalized_height: 2,
                    finalized_seconds: 2,
                    finalized_nanos: 999_999_999,
                    kind: u32::MAX,
                })
                .collect(),
        };
        let raw = input.encode().unwrap();
        assert_eq!(NativeBlockInput::MAX_CANONICAL_ENCODED_BYTES, 528_435);
        assert_eq!(NativeBlockInput::MAX_ENCODED_BYTES, 1_048_576);
        assert_eq!(raw.len(), NativeBlockInput::MAX_CANONICAL_ENCODED_BYTES);
        assert_eq!(NativeBlockInput::decode(&raw).unwrap(), input);

        let mut bad = input.clone();
        bad.current.push(NativePower {
            consensus: id(1024, 1),
            power: 1,
        });
        assert!(bad.encode().is_err());
        let mut malformed = raw.clone();
        malformed[7..11].copy_from_slice(&1025_u32.to_le_bytes());
        assert!(matches!(
            NativeBlockInput::decode(&malformed),
            Err(LedgerError::Capacity)
        ));

        bad = input.clone();
        let mut extra = bad.evidence[0].clone();
        extra.identity = id(staking::MAX_CLAIMS, 3);
        bad.evidence.push(extra);
        assert!(bad.encode().is_err());
        let evidence_count = 7 + 2 * (4 + NativeBlockInput::MAX_ROSTER_MEMBERS * 40) + 32;
        malformed = raw.clone();
        malformed[evidence_count..evidence_count + 4]
            .copy_from_slice(&((staking::MAX_CLAIMS + 1) as u32).to_le_bytes());
        assert!(matches!(
            NativeBlockInput::decode(&malformed),
            Err(LedgerError::Capacity)
        ));

        malformed = raw.clone();
        malformed.push(0);
        assert!(NativeBlockInput::decode(&malformed).is_err());
        malformed = raw;
        malformed[evidence_count + 4 + 32] = 2;
        assert!(NativeBlockInput::decode(&malformed).is_err());
    }
}
/// Preserve descriptor signer indices while assigning the actual financial powers.
pub fn cec_roster(
    descriptor: &NetworkDescriptor,
    staking: Option<&staking::State>,
    height: u64,
) -> Result<cec_core::certificate::Roster> {
    let Some(staking) = staking else {
        return Ok(descriptor.roster().clone());
    };
    let snapshot = staking
        .authority_snapshot(height)
        .map_err(LedgerError::Staking)?;
    let slots = if staking.config().rotation_history() || staking.config().emergency_removal() {
        Some(descriptor.financial_pool_slots()?)
    } else {
        None
    };
    if descriptor.dpos_authority_continuity() {
        let origin_slots = descriptor.financial_pool_slots()?;
        let genesis = origin_slots
            .into_iter()
            .zip(descriptor.members().iter().map(|m| m.cec_public_key))
            .collect::<Vec<_>>();
        // A promised snapshot freezes its slot inventory at emission H=E-2.
        // Later enrollment cannot change an old authority tag or vote index.
        let mapping_height = if snapshot.effective_height <= staking.config().initial_height {
            staking.config().initial_height - 1
        } else {
            snapshot
                .effective_height
                .checked_sub(2)
                .ok_or(LedgerError::Descriptor)?
        };
        let mapping = staking
            .financial_mapping(&genesis, mapping_height)
            .map_err(LedgerError::Staking)?;
        let mut matched = std::collections::BTreeSet::new();
        let keys = mapping
            .iter()
            .map(|(pool, key)| {
                let power = snapshot
                    .powers
                    .iter()
                    .find(|p| p.pool == *pool)
                    .map(|p| {
                        matched.insert(*pool);
                        p.power
                    })
                    .unwrap_or(0);
                (*key, power)
            })
            .collect::<Vec<_>>();
        if matched.len() != snapshot.powers.len()
            || keys.iter().filter(|(_, power)| *power > 0).count() < 3
        {
            return Err(LedgerError::FinancialAuthorityUnavailable);
        }
        return Ok(cec_core::certificate::Roster::from_weighted_keys(
            &keys,
            snapshot.effective_height,
            snapshot.identity,
        )?);
    }
    let mut matched = std::collections::BTreeSet::new();
    let keys = descriptor
        .members()
        .iter()
        .enumerate()
        .map(|(slot, member)| {
            let power = snapshot
                .powers
                .iter()
                .find(|p| {
                    slots
                        .as_ref()
                        .map_or(p.consensus == member.comet_public_key, |pools| {
                            p.pool == pools[slot]
                        })
                })
                .map(|p| {
                    matched.insert(p.pool);
                    p.power
                })
                .unwrap_or(0);
            (member.cec_public_key, power)
        })
        .collect::<Vec<_>>();
    if matched.len() != snapshot.powers.len() {
        return Err(LedgerError::Descriptor);
    }
    Ok(cec_core::certificate::Roster::from_weighted_keys(
        &keys,
        snapshot.effective_height,
        snapshot.identity,
    )?)
}
/// Bind all live staking money/authority and the full authenticated native timestamp.
pub(crate) fn staking_hash(
    base: Id,
    staking: Option<&staking::State>,
    block: BlockContext,
    native: Option<Id>,
) -> Result<Id> {
    staking_hash_checked(
        base,
        staking
            .map(staking::State::state_hash)
            .transpose()
            .map_err(LedgerError::Staking)?,
        block,
        native,
    )
}
fn staking_hash_checked(
    base: Id,
    staking: Option<Id>,
    block: BlockContext,
    native: Option<Id>,
) -> Result<Id> {
    let Some(staking) = staking else {
        return Ok(base);
    };
    let time = block
        .time
        .map(|t| t.encode())
        .transpose()?
        .unwrap_or([0; 12]);
    Ok(hash(
        "CEC-DPOS-STATE-v1",
        &[&base, &staking, &time, &native.unwrap_or([0; 32])],
    )?)
}
/// Persistent committed nullifier-to-transaction index.
pub type SpendMap = OrdMap<Id, Id>;
/// Bounded reference startup decoding, unrelated to native tree capacity.
pub const MAX_BOOTSTRAP_BYTES: usize = 64 * 1024 * 1024;

/// Include already promised staking terminal appends in the same native tree.
pub(crate) fn ensure_capacity_with_reserve(
    current: u64,
    leaves: usize,
    reserved: usize,
) -> Result<()> {
    let total = leaves.checked_add(reserved).ok_or(LedgerError::Capacity)?;
    ensure_capacity(current, total)
}

fn ensure_capacity(current: u64, leaves: usize) -> Result<()> {
    let next = u64::try_from(leaves)
        .ok()
        .and_then(|n| current.checked_add(n));
    if next.is_none_or(|n| n > TREE_CAPACITY) {
        return Err(LedgerError::Capacity);
    }
    Ok(())
}

/// Independent pins for the complete current initialization. A descriptor may
/// not appoint its own finality roster or consensus limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializationTrust {
    pub genesis: cec_nam::genesis::Trust,
    pub descriptor: Id,
}
pub fn descriptor_digest(raw: &[u8]) -> Id {
    cec_nam::digest(b"NAM/descriptor", &[raw])
}
/// Conserved protocol-owned CEC, attributed to a finalized engine block.
/// Authenticated native economics consumes the exact source atomically in the
/// same prepared transition; this record is not a wallet spending capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeHolding {
    pub height: u64,
    pub block: Id,
    pub amount: u128,
}
pub fn empty_fee_digest() -> Id {
    cec_nam::digest(b"NAM/fee-holdings", &[])
}
pub(crate) fn credit_fees(
    total: u128,
    previous: Id,
    height: u64,
    block: Id,
    amount: u128,
) -> Result<(u128, Id)> {
    let total = total.checked_add(amount).ok_or(LedgerError::Arithmetic)?;
    let digest = cec_nam::digest(
        b"NAM/fee-holdings",
        &[
            &previous,
            &height.to_le_bytes(),
            &block,
            &amount.to_le_bytes(),
        ],
    );
    Ok((total, digest))
}

/// Each result retains its input index. All scoped workers are joined before
/// return; scheduling and completion order cannot change serial error priority.
fn parallel_indexed<T: Send, F: Fn(usize) -> T + Sync>(
    count: usize,
    workers: usize,
    check: F,
) -> Vec<T> {
    let width = workers.max(1).min(count);
    if width <= 1 {
        return (0..count).map(check).collect();
    }
    std::thread::scope(|scope| {
        let chunk = count.div_ceil(width);
        let handles = (0..count)
            .step_by(chunk)
            .map(|start| {
                let check = &check;
                let end = start.saturating_add(chunk).min(count);
                scope.spawn(move || (start..end).map(check).collect::<Vec<_>>())
            })
            .collect::<Vec<_>>();
        let mut results = Vec::with_capacity(count);
        for handle in handles {
            match handle.join() {
                Ok(chunk) => results.extend(chunk),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        results
    })
}

#[derive(Clone)]
pub struct GenesisArtifacts {
    pub metadata: Vec<u8>,
    pub bundles: Vec<u8>,
}

fn amount128(v: &serde_json::Value) -> Result<u128> {
    let s = descriptor::text(v)?;
    if s.is_empty()
        || s.len() > 39
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(LedgerError::Genesis);
    }
    s.parse().map_err(|_| LedgerError::Arithmetic)
}

#[derive(Clone)]
pub struct CommittedPayment {
    height: u64,
    index: u32,
    first_position: u64,
    payment: VerifiedPayment,
}
impl CommittedPayment {
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn index(&self) -> u32 {
        self.index
    }
    pub fn first_position(&self) -> u64 {
        self.first_position
    }
    pub fn payment(&self) -> &VerifiedPayment {
        &self.payment
    }
}

/// Ordered committed root history, including repeated roots after empty blocks.
/// The persistent membership index is derived in memory and never prunes history.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RootHistory {
    ordered: Vector<Id>,
    membership: OrdSet<Id>,
}
impl RootHistory {
    fn push(&mut self, root: Id) {
        self.ordered.push_back(root);
        if !self.membership.contains(&root) {
            self.membership.insert(root);
        }
    }
    pub fn len(&self) -> usize {
        self.ordered.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ordered.is_empty()
    }
    pub fn iter(&self) -> im::vector::Iter<'_, Id> {
        self.ordered.iter()
    }
    pub fn get(&self, index: usize) -> Option<&Id> {
        self.ordered.get(index)
    }
    pub fn contains(&self, root: &Id) -> bool {
        self.membership.contains(root)
    }
    /// Explicit linear export for wire/storage boundaries, never verification.
    pub fn to_vec(&self) -> Vec<Id> {
        self.iter().copied().collect()
    }
}
impl Index<usize> for RootHistory {
    type Output = Id;
    fn index(&self, index: usize) -> &Id {
        &self.ordered[index]
    }
}
impl RootMembership for RootHistory {
    fn contains_root(&self, root: &Id) -> bool {
        self.contains(root)
    }
}
impl<'a> IntoIterator for &'a RootHistory {
    type Item = &'a Id;
    type IntoIter = im::vector::Iter<'a, Id>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
impl PartialEq<Vec<Id>> for RootHistory {
    fn eq(&self, other: &Vec<Id>) -> bool {
        self.iter().eq(other.iter())
    }
}
impl PartialEq<RootHistory> for Vec<Id> {
    fn eq(&self, other: &RootHistory) -> bool {
        self.iter().eq(other.iter())
    }
}

/// Ledger effects built only by complete checkpoint verification. Each group
/// preserves the reference record order: positions, sorted nullifiers, sorted IDs.
#[derive(Clone)]
pub struct CheckpointDelta {
    first_commitment_position: u64,
    commitments: Vec<Id>,
    spends: Vec<(Id, Id)>,
    applied: Vec<(Id, (u64, u32))>,
    root_history_index: usize,
    root: Id,
}
impl CheckpointDelta {
    pub fn first_commitment_position(&self) -> u64 {
        self.first_commitment_position
    }
    pub fn commitments(&self) -> &[Id] {
        &self.commitments
    }
    pub fn spends(&self) -> &[(Id, Id)] {
        &self.spends
    }
    pub fn applied(&self) -> &[(Id, (u64, u32))] {
        &self.applied
    }
    pub fn root_history_index(&self) -> usize {
        self.root_history_index
    }
    pub fn root(&self) -> Id {
        self.root
    }
}

#[derive(Clone)]
struct State {
    registry: cec_nam::registry::Registry,
    // Immutable selected snapshots share retained history; overlays own mutation.
    staking: Option<Arc<staking::State>>,
    native_context: Option<Id>,
    height: u64,
    tree: CommitmentTree,
    commitments: Vector<Id>,
    spends: SpendMap,
    applied: OrdMap<Id, (u64, u32)>,
    roots: RootHistory,
    history: Id,
    hash: Id,
    issued: u128,
    // Canonical protected backing, owner entitlements and vesting counters.
    // I1 installs these rights once; ordinary payment effects cannot mutate them.
    genesis_rights: Arc<Vec<u8>>,
    genesis_rights_digest: Id,
    fees: u128,
    fee_digest: Id,
    fee_holdings: OrdMap<Id, FeeHolding>,
    commitment_membership: OrdSet<Id>,
    payments: Vector<CommittedPayment>,
    block_context: BlockContext,
    native_history: Option<Arc<std::sync::Mutex<paged_state::PagedLedger>>>,
    native_summary: Option<state_view::StateSummary>,
    native_index: Option<native_history_index::NativeHistoryIndex>,
    native_directory: Option<Arc<std::path::PathBuf>>,
}
#[derive(Clone)]
pub struct Ledger {
    descriptor: Arc<NetworkDescriptor>,
    context: Context,
    genesis_hash: Id,
    genesis_artifacts: Arc<GenesisArtifacts>,
    // Process-local authority, never decoded from state or public exports.
    evidence_verifier: Option<Arc<evidence_verifier::EvidenceVerifier>>,
    state: State,
    operational_extension: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
}

/// Independently checked offers for one proposal, inseparably paired with their
/// exact owned bytes and their originating immutable ledger and block context.
/// This is local, consuming evidence: it is neither cloneable nor serializable,
/// and cannot be supplied to another ledger or a different block context.
/// Read-only checked metadata is useful for selection but grants no prepare API.
///
/// External code cannot construct or replace checked evidence:
/// ```compile_fail
/// use cec_ledger::ProposalCandidates;
/// fn forge() { let _ = ProposalCandidates { ledger: todo!(), block: todo!(), entries: vec![] }; }
/// ```
/// Exact bytes are immutable while retained by the batch:
/// ```compile_fail
/// use cec_ledger::ProposalCandidates;
/// fn alter(batch: &ProposalCandidates<'_>) { batch.iter().next().unwrap().1[0] ^= 1; }
/// ```
/// Preparation consumes the batch, so it cannot become a reusable cache:
/// ```compile_fail
/// use cec_ledger::ProposalCandidates;
/// fn reuse(batch: ProposalCandidates<'_>) {
///     let _ = batch.prepare_selected(&[]);
///     let _ = batch.prepare_selected(&[]);
/// }
/// ```
/// The originating ledger cannot be activated while checked evidence borrows it:
/// ```compile_fail
/// use cec_ledger::{Ledger, BlockContext};
/// use cec_crypto::NativeCrypto;
/// fn change(ledger: &mut Ledger, crypto: &NativeCrypto) {
///     let batch = ledger.proposal_candidates_with_context(crypto, BlockContext::legacy(1), vec![]);
///     let prepared = ledger.prepare(crypto, 1, &[]).unwrap();
///     ledger.activate(&prepared).unwrap();
///     let _ = batch.prepare_selected(&[]);
/// }
/// ```
/// No foreign ledger, context, replacement raw bytes or checked results can be
/// passed when selecting:
/// ```compile_fail
/// use cec_ledger::{ProposalCandidates, Ledger, BlockContext};
/// fn rebind(batch: ProposalCandidates<'_>, other: &Ledger) {
///     let _ = batch.prepare_selected(other, BlockContext::legacy(2), &[vec![0]], &[]);
/// }
/// ```
pub struct ProposalCandidates<'ledger> {
    ledger: &'ledger Ledger,
    block: BlockContext,
    entries: Vec<(Vec<u8>, Result<state_view::CheckedEntry>)>,
}
impl ProposalCandidates<'_> {
    /// Input-order metadata. Indices always address this batch; an integer from
    /// another batch cannot import that batch's bytes or validation authority.
    pub fn iter(
        &self,
    ) -> impl ExactSizeIterator<
        Item = (
            usize,
            &[u8],
            std::result::Result<&state_view::CheckedEntry, &LedgerError>,
        ),
    > {
        self.entries
            .iter()
            .enumerate()
            .map(|(i, (raw, checked))| (i, raw.as_slice(), checked.as_ref()))
    }

    /// Enumerate at most 2^8 subsets using already verified members. Retain the
    /// best feasible fee-rate option and target alone, without another proof
    /// verification or unbounded duplicated envelope storage.
    pub fn with_fee_options(
        mut self,
        native_limit: u64,
        optional_budget: Option<(u64, u128)>,
    ) -> Result<Self> {
        let mut output = Vec::with_capacity(self.entries.len() * 2);
        for (raw, result) in std::mem::take(&mut self.entries) {
            let checked = match result {
                Ok(c) => c,
                Err(e) => {
                    output.push((raw, Err(e)));
                    continue;
                }
            };
            let Some(group) = checked.fee_group.as_ref() else {
                output.push((raw, Ok(checked)));
                continue;
            };
            if group.additions.is_empty() {
                output.push((raw, Ok(checked)));
                continue;
            }
            let mut best: Option<(u128, u128, usize, Vec<u8>, state_view::CheckedEntry)> = None;
            let mut alone = None;
            for mask in 0usize..(1usize << group.additions.len()) {
                let mut option = group.clone();
                option.additions = group
                    .additions
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, a)| a.clone())
                    .collect();
                let mut candidate = checked.clone();
                candidate.payments = std::iter::once(checked.payments[0].clone())
                    .chain(
                        checked
                            .payments
                            .iter()
                            .skip(1)
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .map(|(_, p)| p.clone()),
                    )
                    .collect();
                candidate.fee_group = Some(option.clone());
                let mut bytes = Vec::new();
                put_bytes(&mut bytes, &option.encode()?)?;
                let mut view = state_view::MemoryView {
                    ledger: self.ledger,
                };
                let evaluator = state_view::Evaluator::new(
                    &mut view,
                    self.ledger.descriptor(),
                    self.ledger.context(),
                );
                let usage = evaluator.entry_resources(&bytes, &candidate)?;
                let policy = self.ledger.descriptor().resource_policy();
                let work = policy.work(usage).map_err(LedgerError::Nam)?;
                let fee = candidate.offered_fee()?;
                if mask == 0 {
                    alone = Some((bytes.clone(), Ok(candidate.clone())));
                }
                let mut native = bytes.len();
                let mut varint = 1usize;
                while native >= 128 {
                    varint += 1;
                    native >>= 7;
                }
                if bytes
                    .len()
                    .checked_add(1 + varint)
                    .is_none_or(|n| n as u128 > native_limit as u128)
                    || bytes.len() > self.ledger.descriptor().limits().max_checkpoint_bytes
                    || policy.check_capacity(usage).is_err()
                    || (!candidate.mandatory()
                        && optional_budget.is_some_and(|(bytes, limit)| {
                            usage.public_bytes > bytes || work > limit
                        }))
                {
                    continue;
                }
                let replace = if let Some((old_fee, old_work, old_mask, _, _)) = &best {
                    cec_nam::fee_selection::compare_rates(fee, work, *old_fee, *old_work)
                        .map_err(LedgerError::Nam)?
                        .then_with(|| old_mask.cmp(&mask))
                        .is_gt()
                } else {
                    true
                };
                if replace {
                    best = Some((fee, work, mask, bytes, candidate));
                }
            }
            if let Some((_, _, mask, bytes, candidate)) = best {
                output.push((bytes, Ok(candidate)));
                if mask != 0 {
                    if let Some(alone) = alone {
                        output.push(alone);
                    }
                }
            } else if let Some(alone) = alone {
                output.push(alone);
            }
        }
        self.entries = output;
        Ok(self)
    }
    fn selected(self, indices: &[usize]) -> Result<Self> {
        let mut seen = BTreeSet::new();
        for &index in indices {
            if index >= self.entries.len() || !seen.insert(index) {
                return Err(LedgerError::Selection);
            }
        }
        let Self {
            ledger,
            block,
            entries,
        } = self;
        let mut slots: Vec<_> = entries.into_iter().map(Some).collect();
        let mut selected = Vec::with_capacity(indices.len());
        for &index in indices {
            selected.push(slots[index].take().ok_or(LedgerError::Selection)?);
        }
        // Release unselected raw and checked payloads before the final fold and
        // materialization allocations. Selected bytes move into the checkpoint.
        drop(slots);
        Ok(Self {
            ledger,
            block,
            entries: selected,
        })
    }

    /// Prepare an ordered subset without independently verifying its entries
    /// again. Bounds and uniqueness are checked before consuming any entries;
    /// the complete selected-block preflight and ordered state fold still run.
    pub fn prepare_selected(self, indices: &[usize]) -> Result<PreparedCheckpoint> {
        let Self {
            ledger,
            block,
            entries,
        } = self.selected(indices)?;
        let (raw, checked): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let mut view = state_view::MemoryView { ledger };
        let evaluation =
            state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context())
                .with_block_context(block)
                .evaluate_checked(block.height, &raw, checked)?;
        ledger.materialize_checkpoint(raw, evaluation)
    }

    /// B10 advisory proposal validation, including live admin effects, using
    /// this batch's immutable checked entries. Return only bytes, never a
    /// prepared checkpoint or permission that could bypass native Finalize.
    pub fn validate_continuity_selected(self, indices: &[usize]) -> Result<Vec<Vec<u8>>> {
        if !self.ledger.descriptor().admission_deadlines_enabled() {
            return Err(LedgerError::UnsupportedKind);
        }
        let Self {
            ledger,
            block,
            entries,
        } = self.selected(indices)?;
        let (raw, checked): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let mut view = state_view::MemoryView { ledger };
        state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context())
            .with_block_context(block)
            .validate_checked_continuity_proposal(block.height, &raw, checked)?;
        Ok(raw)
    }
}

/// Only complete proposal verification constructs this token. Persistence may
/// inspect its effects, but cannot replace them with an arbitrary state hash.
#[derive(Clone)]
pub struct PreparedCheckpoint {
    resource_usage: cec_nam::fees::ResourceUsage,
    fee_rates: Vec<[u128; 2]>,
    context: Context,
    previous_hash: Id,
    input_hash: Id,
    entries: Arc<Vec<Vec<u8>>>,
    payments: Arc<Vec<VerifiedPayment>>,
    delta: Arc<CheckpointDelta>,
    next: State,
    // Canonical bytes from the same complete durable validation that produced
    // next.hash. Only this opaque checkpoint may carry them to persistence.
    staking_bytes: Option<Arc<Vec<u8>>>,
    native_authenticated: bool,
    validator_update: Option<Vec<staking::Power>>,
}
impl PreparedCheckpoint {
    pub fn resource_usage(&self) -> cec_nam::fees::ResourceUsage {
        self.resource_usage
    }
    pub fn fee_rates(&self) -> &[[u128; 2]] {
        &self.fee_rates
    }
    pub fn staking(&self) -> Option<&staking::State> {
        self.next.staking.as_deref()
    }
    pub fn staking_bytes(&self) -> Option<&[u8]> {
        self.staking_bytes.as_ref().map(|bytes| bytes.as_slice())
    }
    pub fn native_authenticated(&self) -> bool {
        self.native_authenticated
    }
    pub fn native_block_input(&self) -> Result<Option<NativeBlockInput>> {
        if !self.native_authenticated {
            return Ok(None);
        }
        self.staking()
            .map(|s| {
                s.finalized_native_input(self.height())
                    .map_err(LedgerError::Staking)
            })
            .transpose()
    }

    pub fn validator_update(&self) -> Option<Vec<staking::Power>> {
        self.validator_update.clone()
    }

    pub fn block_context(&self) -> BlockContext {
        self.next.block_context
    }
    pub fn context(&self) -> Context {
        self.context
    }
    pub fn height(&self) -> u64 {
        self.next.height
    }
    pub fn input_hash(&self) -> Id {
        self.input_hash
    }
    pub fn previous_hash(&self) -> Id {
        self.previous_hash
    }
    pub fn state_hash(&self) -> Id {
        self.next.hash
    }
    pub fn root(&self) -> Id {
        self.next
            .native_summary
            .map_or_else(|| self.next.tree.root().to_bytes(), |s| s.root)
    }
    pub fn tree_size(&self) -> u64 {
        self.next
            .native_summary
            .map_or_else(|| self.next.tree.len(), |s| s.tree_size)
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
    }
    /// Exact prepared scope: the checked new-block overlay precedes its
    /// immutable public-history base. Raw proposed entries are never receipts.
    pub fn applied_checked(&self, id: &Id) -> Result<Option<(u64, u32)>> {
        if let Some((_, position)) = self.delta.applied().iter().find(|(tx, _)| tx == id) {
            return Ok(Some(*position));
        }
        match &self.next.native_history {
            Some(history) => state_view::StateView::applied(
                &mut *history
                    .lock()
                    .map_err(|_| LedgerError::PublicStateCorrupt)?,
                id,
            ),
            None => Ok(self.next.applied.get(id).copied()),
        }
    }
    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }
    pub fn commitments(&self) -> &[Id] {
        self.delta.commitments()
    }
    pub fn delta(&self) -> &CheckpointDelta {
        &self.delta
    }
    pub fn history(&self) -> Id {
        self.next.history
    }
    pub fn collected_fees(&self) -> u128 {
        self.next.fees
    }
    pub fn spent_count(&self) -> u64 {
        self.next
            .native_summary
            .map_or(self.next.spends.len() as u64, |s| s.spent_count)
    }
}

fn check_evidence_verifier_binding(
    descriptor: &NetworkDescriptor,
    verifier: &evidence_verifier::EvidenceVerifier,
) -> Result<()> {
    if !descriptor.dpos_s07_core()
        || descriptor.dpos_operational_entry() != verifier.operational_entry()
        || descriptor.dpos_native_lifecycle() != verifier.native_lifecycle()
        || descriptor.dpos_authority_continuity() != verifier.authority_continuity()
    {
        return Err(LedgerError::Profile);
    }
    if descriptor.native_genesis_sha() != Some(verifier.genesis_sha()) {
        return Err(LedgerError::Genesis);
    }
    Ok(())
}

fn verify_native_evidence(
    descriptor: &NetworkDescriptor,
    verifier: Option<&evidence_verifier::EvidenceVerifier>,
    context: Context,
    parent_hash: Id,
    block: BlockContext,
    native: &NativeBlockInput,
    staking: Option<&staking::State>,
) -> Result<Option<evidence_verifier::CheckedEvidenceBatch>> {
    // B02 is a separately selected offline application domain. DATA coordinates
    // provide no evidence/native authority; no verifier or supplied evidence is
    // admitted, and it cannot be selected for network admission.
    if descriptor
        .staking_config()
        .is_some_and(|c| c.live_registry() && !c.authority_continuity())
    {
        if descriptor.network_admission_allowed()
            || descriptor.native_genesis_sha().is_some()
            || verifier.is_some()
            || !native.evidence.is_empty()
        {
            return Err(LedgerError::UnsupportedKind);
        }
        return Ok(None);
    }
    // An empty caller list cannot suppress evidence in the signed block.
    if !descriptor.dpos_s07_core() {
        return Ok(None);
    }
    let verifier = verifier.ok_or(LedgerError::PublicStateCorrupt)?;
    check_evidence_verifier_binding(descriptor, verifier)?;
    verifier
        .verify(
            context,
            descriptor
                .native_genesis_sha()
                .ok_or(LedgerError::Genesis)?,
            parent_hash,
            block,
            native,
            staking,
        )
        .map(Some)
}

impl Ledger {
    /// Independent retained replay cannot borrow another history root as fallback.
    pub fn evidence_history_matches(&self, path: &std::path::Path) -> bool {
        self.evidence_verifier
            .as_ref()
            .is_some_and(|v| v.history_matches(path))
    }
    /// Live finalization cannot silently use an offline replay verifier.
    pub fn evidence_rpc_matches(&self, rpc: &str) -> bool {
        self.evidence_verifier
            .as_ref()
            .is_some_and(|v| v.rpc_matches(rpc))
    }
    /// Derive a retained-replay source from this authenticated live binding.
    /// Neither this ledger nor checkpoints prepared from it change source.
    pub fn replay_history_verifier(
        &self,
        history: &std::path::Path,
    ) -> Result<evidence_verifier::ReplayHistoryVerifier> {
        let live = self
            .evidence_verifier
            .as_ref()
            .ok_or(LedgerError::PublicStateCorrupt)?;
        check_evidence_verifier_binding(self.descriptor(), live)?;
        live.replay_history(history)
    }
    /// Refuse a history source derived from a different live application.
    pub fn check_replay_history_verifier(
        &self,
        replay: &evidence_verifier::ReplayHistoryVerifier,
    ) -> Result<()> {
        if !self
            .evidence_verifier
            .as_ref()
            .is_some_and(|live| replay.matches_live(live))
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        check_evidence_verifier_binding(self.descriptor(), &replay.history)
    }
    pub fn initialize_nam(
        _crypto: &NativeCrypto,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        descriptor_bytes: &[u8],
        genesis_bytes: &[u8],
        trust: &InitializationTrust,
    ) -> Result<Self> {
        let genesis = cec_nam::genesis::Genesis::authenticate(genesis_bytes, &trust.genesis)
            .map_err(LedgerError::Nam)?;
        Self::initialize_checked_nam(artifacts, descriptor_bytes, genesis, trust)
    }
    /// Fresh retained-history genesis. Storage location is operational data;
    /// exact descriptor/genesis pins still select all canonical semantics.
    pub fn initialize_nam_retained(
        _crypto: &NativeCrypto,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        descriptor_bytes: &[u8],
        genesis_bytes: &[u8],
        trust: &InitializationTrust,
        retained_directory: &std::path::Path,
    ) -> Result<Self> {
        let genesis = cec_nam::genesis::Genesis::authenticate(genesis_bytes, &trust.genesis)
            .map_err(LedgerError::Nam)?;
        Self::initialize_checked_nam_with_retained(
            artifacts,
            descriptor_bytes,
            genesis,
            trust,
            Some(retained_directory),
        )
    }
    /// Reuse only the opaque immutable result of the ordinary NAM verifier.
    /// The receiving initialization still owns its independently selected pins
    /// and all descriptor, staking, commitment-tree and initial-state checks.
    fn initialize_checked_nam(
        artifacts: Arc<cec_nam::proof::Artifacts>,
        descriptor_bytes: &[u8],
        genesis: cec_nam::genesis::Genesis,
        trust: &InitializationTrust,
    ) -> Result<Self> {
        Self::initialize_checked_nam_with_retained(
            artifacts,
            descriptor_bytes,
            genesis,
            trust,
            None,
        )
    }
    fn initialize_checked_nam_with_retained(
        artifacts: Arc<cec_nam::proof::Artifacts>,
        descriptor_bytes: &[u8],
        genesis: cec_nam::genesis::Genesis,
        trust: &InitializationTrust,
        retained_directory: Option<&std::path::Path>,
    ) -> Result<Self> {
        if genesis.artifact_identity() != trust.genesis.artifact
            || genesis.context().proof != trust.genesis.proof
            || genesis.context().policy != trust.genesis.policy
        {
            return Err(LedgerError::Genesis);
        }
        let descriptor =
            NetworkDescriptor::parse_nam(descriptor_bytes, &genesis, artifacts, trust.descriptor)?;
        let context = Context {
            network: descriptor.network_id(),
            config: descriptor.configuration_id(),
            profile: genesis.context().proof,
        };
        if descriptor.dpos_b10_retained_local() != retained_directory.is_some() {
            return Err(LedgerError::Descriptor);
        }
        let commitments: Vec<Id> = genesis.commitments().iter().map(|v| v.bytes()).collect();
        let tree = CommitmentTree::from_commitments(&commitments)?;
        if tree.root().to_bytes() != genesis.root().bytes() {
            return Err(LedgerError::Genesis);
        }
        let mut roots = RootHistory::default();
        roots.push(tree.root().to_bytes());
        let genesis_hash = genesis.context().genesis;
        let mut state = State {
            registry: genesis.registry().clone(),
            staking: descriptor
                .staking_config()
                .map(|config| {
                    let state = if let Some(path) = retained_directory {
                        staking::State::initialize_retained(
                            &genesis,
                            &trust.genesis,
                            config,
                            path,
                            staking::State::retained_page_context(&genesis, config),
                        )
                    } else {
                        staking::State::initialize(&genesis, &trust.genesis, config)
                    };
                    state.map(Arc::new)
                })
                .transpose()
                .map_err(LedgerError::Staking)?,
            native_context: None,
            height: 0,
            tree,
            commitment_membership: commitments.iter().copied().collect(),
            commitments: commitments.into_iter().collect(),
            spends: OrdMap::new(),
            applied: OrdMap::new(),
            roots,
            history: hash("NAM-HISTORY", &[&genesis_hash])?,
            hash: [0; 32],
            issued: genesis.registry().native().genesis_issued,
            genesis_rights: Arc::new(genesis.partition().state_bytes().to_vec()),
            genesis_rights_digest: genesis.partition().state_digest(),
            fees: 0,
            fee_digest: empty_fee_digest(),
            fee_holdings: OrdMap::new(),
            payments: Vector::new(),
            native_history: None,
            native_summary: None,
            native_index: None,
            native_directory: None,
            block_context: BlockContext::legacy(0),
        };
        let summary = state_view::StateSummary {
            height: 0,
            tree_size: state.tree.len(),
            root: state.tree.root().to_bytes(),
            history: state.history,
            state_hash: [0; 32],
            issued: state.issued,
            genesis_rights_digest: state.genesis_rights_digest,
            registry_digest: state.registry.digest().map_err(LedgerError::Nam)?,
            fees: 0,
            fee_digest: state.fee_digest,
            spent_count: 0,
            applied_count: 0,
            root_count: 1,
            genesis_leaves: state.tree.len(),
        };
        state.hash = state_view::canonical_state_hash(
            context,
            summary,
            0,
            summary.root,
            summary.tree_size,
            0,
            summary.history,
            0,
            state.fee_digest,
        )?;
        state.hash = staking_hash(
            state.hash,
            state.staking.as_deref(),
            state.block_context,
            None,
        )?;
        Ok(Self {
            descriptor: Arc::new(descriptor),
            context,
            genesis_hash,
            genesis_artifacts: Arc::new(GenesisArtifacts {
                metadata: vec![],
                bundles: genesis.bytes().to_vec(),
            }),
            evidence_verifier: None,
            operational_extension: None,
            state,
        })
    }
    /// Attach checked historical DATA without changing the original genesis or state.
    pub fn with_operational_extension(
        mut self,
        extension: cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<Self> {
        let c = extension.original_context();
        use sha2::{Digest, Sha256};
        let descriptor_sha: Id = Sha256::digest(self.descriptor.bytes()).into();
        if !extension.matches_context(
            self.context.network,
            self.context.config,
            self.context.profile,
            self.genesis_hash,
        ) || descriptor_sha != c.descriptor_sha256
            || crate::descriptor_digest(self.descriptor.bytes()) != c.descriptor_identity
            || self.descriptor.native_genesis_sha() != Some(extension.engine_genesis_sha256())
            || *self.descriptor.nam_genesis().context() != c.nam.operation_context()
            || self
                .operational_extension
                .as_ref()
                .is_some_and(|old| !extension.permits_history(old))
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        self.operational_extension = Some(extension);
        Ok(self)
    }
    pub fn operational_extension(
        &self,
    ) -> Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.operational_extension.as_ref()
    }
    /// The anchor is checked before arming; its bytes remain the old encoding.
    pub fn arm_operational_extension(
        &mut self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        if self
            .operational_extension
            .as_ref()
            .is_none_or(|selected| !selected.permits_history(extension))
            || self.height() != extension.anchor().height
            || self.state_hash() != extension.anchor().state_hash
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let staking = Arc::make_mut(
            self.state
                .staking
                .as_mut()
                .ok_or(LedgerError::PublicStateCorrupt)?,
        );
        let before = staking.encode().map_err(LedgerError::Staking)?;
        staking
            .arm_operational_extension(extension)
            .map_err(LedgerError::Staking)?;
        if staking.encode().map_err(LedgerError::Staking)? != before {
            return Err(LedgerError::PublicStateCorrupt);
        }
        Ok(())
    }
    /// Bind the pinned evidence verifier to this exact component genesis.
    pub fn bind_evidence_verifier(
        &mut self,
        verifier: Arc<evidence_verifier::EvidenceVerifier>,
    ) -> Result<()> {
        check_evidence_verifier_binding(self.descriptor(), &verifier)?;
        if let Some(pages) = &self.state.native_history {
            pages
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .bind_evidence_verifier(verifier.clone())?;
        }
        self.evidence_verifier = Some(verifier);
        Ok(())
    }
    pub fn descriptor(&self) -> &NetworkDescriptor {
        &self.descriptor
    }
    pub fn context(&self) -> Context {
        self.context
    }
    pub fn genesis_hash(&self) -> Id {
        self.genesis_hash
    }
    pub fn genesis_artifacts(&self) -> &GenesisArtifacts {
        &self.genesis_artifacts
    }
    pub fn committed_payments(&self) -> &Vector<CommittedPayment> {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.payments
    }
    pub fn height(&self) -> u64 {
        self.state.height
    }
    pub fn state_hash(&self) -> Id {
        self.state.hash
    }
    pub fn history(&self) -> Id {
        self.state.history
    }
    pub fn root(&self) -> Id {
        self.state
            .native_summary
            .map_or_else(|| self.state.tree.root().to_bytes(), |s| s.root)
    }
    pub fn tree(&self) -> &CommitmentTree {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.tree
    }
    pub fn tree_size(&self) -> u64 {
        self.state
            .native_summary
            .map_or_else(|| self.state.tree.len(), |s| s.tree_size)
    }
    pub fn commitments(&self) -> &Vector<Id> {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.commitments
    }
    pub fn spends(&self) -> &SpendMap {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.spends
    }
    pub fn accepted_roots(&self) -> &RootHistory {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.roots
    }
    pub fn issued(&self) -> u128 {
        self.state.issued
    }
    /// Persisted initial rights against protocol backing, never ordinary notes.
    /// No consumer or setter is exposed until the separately scoped transition.
    pub fn genesis_rights_bytes(&self) -> &[u8] {
        self.state.genesis_rights.as_slice()
    }
    pub fn genesis_rights_digest(&self) -> Id {
        self.state.genesis_rights_digest
    }
    pub fn fees(&self) -> u128 {
        self.state.fees
    }
    pub fn collected_fees(&self) -> u128 {
        self.state.fees
    }
    pub fn fee_holding(&self, block: &Id) -> Option<&FeeHolding> {
        assert!(
            self.state.native_history.is_none(),
            "use fee_holding_checked"
        );
        self.state.fee_holdings.get(block)
    }
    pub fn fee_digest(&self) -> Id {
        self.state.fee_digest
    }
    pub fn fee_holdings(&self) -> &OrdMap<Id, FeeHolding> {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.fee_holdings
    }
    pub fn staking(&self) -> Option<&staking::State> {
        self.state.staking.as_deref()
    }
    pub fn financial_mapping_at(&self, height: u64) -> Result<Vec<(Id, Id)>> {
        let slots = self.descriptor().financial_pool_slots()?;
        let genesis = slots
            .into_iter()
            .zip(self.descriptor().members().iter().map(|m| m.cec_public_key))
            .collect::<Vec<_>>();
        self.staking()
            .ok_or(LedgerError::Descriptor)?
            .financial_mapping(&genesis, height)
            .map_err(LedgerError::Staking)
    }
    pub fn financial_signer_slot_at(&self, key: Id, height: u64) -> Result<u32> {
        self.financial_mapping_at(height)?
            .iter()
            .position(|(_, k)| *k == key)
            .map(|n| n as u32)
            .ok_or(LedgerError::Descriptor)
    }
    pub fn cec_roster_at(&self, height: u64) -> Result<cec_core::certificate::Roster> {
        cec_roster(self.descriptor(), self.staking(), height)
    }

    pub fn registry(&self) -> &cec_nam::registry::Registry {
        &self.state.registry
    }
    pub fn applied(&self) -> &OrdMap<Id, (u64, u32)> {
        assert!(
            self.state.native_history.is_none(),
            "use checked native history point or streaming API"
        );
        &self.state.applied
    }
    pub fn chain_id(&self) -> String {
        format!("cec0-{}", &hex::encode(self.context.config)[..40])
    }

    fn entry_payment<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8]> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context()).entry_payment(raw)
    }
    pub fn entry_id(&self, raw: &[u8]) -> Result<Id> {
        let mut reader = Reader::new(raw, self.descriptor.limits().max_checkpoint_bytes)?;
        let body = reader.bytes(self.descriptor.limits().max_checkpoint_bytes)?;
        reader.finish()?;
        if body.starts_with(retained_lifetime::TAG) {
            if !self.descriptor().dpos_b10_retained_local() {
                return Err(LedgerError::UnsupportedKind);
            }
            return retained_lifetime::Transition::decode_body(body)?.identity();
        }
        if body.starts_with(lifetime::TAG) {
            return lifetime::Transition::decode_body(body)?.identity();
        }
        if admission::is_body(body) {
            if !self.descriptor.admission_deadlines_enabled() {
                return Err(LedgerError::UnsupportedKind);
            }
            let candidate = cec_nam::operation::Candidate::decode(admission::decode_body(body)?)
                .map_err(LedgerError::Nam)?;
            self.descriptor.check_payment_kind(&candidate)?;
            return admission::identity(&candidate);
        }
        if cec_nam::dpos::admin::Retire::is_request(body) {
            if !self
                .descriptor
                .staking_config()
                .is_some_and(|c| c.retirement())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            return cec_nam::dpos::admin::Retire::decode(body)
                .and_then(|r| r.identity())
                .map_err(LedgerError::Nam);
        }
        if cec_nam::dpos::admin::EmergencyRemove::is_request(body) {
            if !self
                .descriptor
                .staking_config()
                .is_some_and(|c| c.emergency_removal())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            return cec_nam::dpos::admin::EmergencyRemove::decode(body)
                .and_then(|r| r.identity())
                .map_err(LedgerError::Nam);
        }
        if cec_nam::dpos::admin::RemoveAfterRotation::is_request(body) {
            if !self
                .descriptor
                .staking_config()
                .is_some_and(|c| c.rotation_removal())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            return cec_nam::dpos::admin::RemoveAfterRotation::decode(body)
                .and_then(|r| r.identity())
                .map_err(LedgerError::Nam);
        }
        if cec_nam::dpos::admin::Rotate::is_request(body) {
            if !self
                .descriptor
                .staking_config()
                .is_some_and(|c| c.rotation_history())
            {
                return Err(LedgerError::UnsupportedKind);
            }
            return cec_nam::dpos::admin::Rotate::decode(body)
                .and_then(|r| r.identity())
                .map_err(LedgerError::Nam);
        }
        let payment = self.entry_payment(raw)?;
        self.descriptor.payment_id(payment)
    }
    /// Verify exact public bytes against this committed snapshot, without effects.
    pub fn verify_payment(&self, crypto: &NativeCrypto, bytes: &[u8]) -> Result<VerifiedPayment> {
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(LedgerError::Nam)?;
        self.descriptor.check_payment_kind(&candidate)?;
        if self.descriptor.dpos_authority_continuity()
            && matches!(
                candidate.body.kind,
                cec_nam::operation::Kind::DposAdmin { .. }
            )
        {
            let staking = self.staking().ok_or(LedgerError::UnsupportedKind)?;
            staking
                .check_live_control(&candidate, self.descriptor.retirement_context(staking))
                .map_err(LedgerError::Staking)?;
        }
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::FeeContribution { .. }
        ) {
            return Err(LedgerError::UnsupportedKind);
        }
        if let Some(p) = self
            .state
            .payments
            .iter()
            .find(|p| p.payment.bytes() == bytes)
        {
            return Ok(p.payment.clone());
        }
        if matches!(candidate.body.kind, cec_nam::operation::Kind::Swap { .. }) {
            return Ok(crypto.verify_nam_swap_operation(
                bytes,
                self.descriptor.nam_context(),
                self.descriptor.nam_artifacts(),
                &self.proof_root(&candidate)?,
                self.registry(),
                self.descriptor.swap_native_bindings()?,
                false,
            )?);
        }
        Ok(crypto.verify_nam_operation(
            bytes,
            self.descriptor.nam_context(),
            self.descriptor.nam_artifacts(),
            &self.proof_root(&candidate)?,
            self.registry(),
        )?)
    }
    pub fn verify_payment_admission(
        &self,
        crypto: &NativeCrypto,
        bytes: &[u8],
    ) -> Result<VerifiedPayment> {
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(LedgerError::Nam)?;
        self.descriptor.check_payment_kind(&candidate)?;
        if let cec_nam::operation::Kind::Vesting { statement } = &candidate.body.kind {
            // An already-applied exact retry may return its retained result;
            // every fresh promise must own an unconsumed eligible original.
            if !self
                .applied_checked(&candidate.identity().map_err(LedgerError::Nam)?)?
                .is_some()
            {
                self.staking()
                    .ok_or(LedgerError::UnsupportedKind)?
                    .check_vesting(
                        &cec_nam::vesting::Statement::decode(statement)
                            .map_err(LedgerError::Nam)?,
                        self.height(),
                    )
                    .map_err(LedgerError::Staking)?;
            }
        }
        if self.descriptor.dpos_authority_continuity()
            && matches!(
                candidate.body.kind,
                cec_nam::operation::Kind::DposAdmin { .. }
            )
        {
            let staking = self.staking().ok_or(LedgerError::UnsupportedKind)?;
            staking
                .check_live_control(&candidate, self.descriptor.retirement_context(staking))
                .map_err(LedgerError::Staking)?;
        }
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::FeeContribution { .. }
        ) {
            return Err(LedgerError::UnsupportedKind);
        }
        if let Some(p) = self
            .state
            .payments
            .iter()
            .find(|p| p.payment.bytes() == bytes)
        {
            return Ok(p.payment.clone());
        }
        if matches!(candidate.body.kind, cec_nam::operation::Kind::Swap { .. }) {
            let checked = crypto.verify_nam_swap_operation(
                bytes,
                self.descriptor.nam_context(),
                self.descriptor.nam_artifacts(),
                &self.proof_root(&candidate)?,
                self.registry(),
                self.descriptor.swap_native_bindings()?,
                true,
            )?;
            self.check_swap_eligibility(&checked)?;
            return Ok(checked);
        }
        Ok(crypto.verify_nam_operation_admission(
            bytes,
            self.descriptor.nam_context(),
            self.descriptor.nam_artifacts(),
            &self.proof_root(&candidate)?,
            self.registry(),
        )?)
    }
    pub fn check_swap_eligibility(&self, payment: &VerifiedPayment) -> Result<()> {
        if payment
            .nam_candidate()
            .is_some_and(|p| matches!(p.body.kind, cec_nam::operation::Kind::Swap { .. }))
        {
            // Fresh promises must still be executable under committed state.
            // Exact applied retries return their terminal result before this
            // check. The common fold independently owns final application.
            for nf in payment.nullifiers() {
                if self.spend_checked(nf)?.is_some() {
                    return Err(LedgerError::Spent);
                }
            }
            for cm in payment.commitments() {
                if self.commitment_exists_checked(cm)? {
                    return Err(LedgerError::Spent);
                }
            }
        }
        state_view::check_swap_eligibility(
            &state_view::MemoryView { ledger: self },
            self.descriptor(),
            payment,
        )
    }
    /// Current full-envelope capacity check for the financial writer's locked
    /// admission boundary, using opaque genuinely verified operations.
    pub fn check_conditional_capacity(
        &self,
        target: &VerifiedPayment,
        addition: &VerifiedPayment,
    ) -> Result<()> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .check_conditional_capacity(target, addition)
    }
    /// Explicit immutable conditional funding lane. Ordinary payment/receipt
    /// methods deliberately retain their refusal of a bare contribution.
    pub fn verify_conditional_payment(
        &self,
        crypto: &NativeCrypto,
        bytes: &[u8],
    ) -> Result<VerifiedPayment> {
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(LedgerError::Nam)?;
        self.descriptor.check_payment_kind(&candidate)?;
        Ok(crypto.verify_nam_conditional_operation(
            bytes,
            self.descriptor.nam_context(),
            self.descriptor.nam_artifacts(),
            &self.proof_root(&candidate)?,
            self.registry(),
        )?)
    }
    pub fn verify_conditional_payment_admission(
        &self,
        crypto: &NativeCrypto,
        bytes: &[u8],
    ) -> Result<VerifiedPayment> {
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(LedgerError::Nam)?;
        self.descriptor.check_payment_kind(&candidate)?;
        Ok(crypto.verify_nam_conditional_operation_admission(
            bytes,
            self.descriptor.nam_context(),
            self.descriptor.nam_artifacts(),
            &self.proof_root(&candidate)?,
            self.registry(),
        )?)
    }
    pub fn checkpoint_entry_resources(
        &self,
        raw: &[u8],
        checked: &state_view::CheckedEntry,
    ) -> Result<cec_nam::fees::ResourceUsage> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .entry_resources(raw, checked)
    }
    /// Read-only eligibility for exact raw candidate bytes at this committed
    /// state. This does not supply a receipt or authorize checkpoint application.
    pub fn validate_retained_payment(&self, crypto: &NativeCrypto, raw: &[u8]) -> Result<Id> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .validate_candidate(crypto, raw)
    }
    /// Bounded admission against committed state; no reservation or mutation.
    pub fn validate_entry(&self, crypto: &NativeCrypto, raw: &[u8]) -> Result<VerifiedPayment> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .validate_payment(crypto, raw)
    }
    fn check_entry_bounds(&self, entries: &[Vec<u8>]) -> Result<()> {
        let limits = self.descriptor.limits();
        if entries.len() > limits.max_checkpoint_transactions {
            return Err(cec_core::Error::LimitExceeded.into());
        }
        let bytes = entries.iter().try_fold(0usize, |sum, e| {
            sum.checked_add(e.len()).ok_or(LedgerError::Arithmetic)
        })?;
        if bytes > limits.max_checkpoint_bytes {
            return Err(cec_core::Error::LimitExceeded.into());
        }
        Ok(())
    }
    /// Parallel complete entry validation against this committed snapshot.
    /// Results are in input order; block ordering/conflicts remain prepare's job.
    /// Aggregate bounds are checked before any cryptographic worker is scheduled.
    pub fn validate_entries(
        &self,
        crypto: &NativeCrypto,
        entries: &[Vec<u8>],
    ) -> Vec<Result<VerifiedPayment>> {
        if let Err(error) = self.check_entry_bounds(entries) {
            let arithmetic = matches!(error, LedgerError::Arithmetic);
            return (0..entries.len())
                .map(|_| {
                    Err(if arithmetic {
                        LedgerError::Arithmetic
                    } else {
                        cec_core::Error::LimitExceeded.into()
                    })
                })
                .collect();
        }
        parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
            self.validate_entry(crypto, &entries[i])
        })
    }
    /// Validate the bounded offered set for PrepareProposal, before selection.
    /// Offered candidates may exceed a selected block's count or aggregate byte
    /// limit. Each entry still receives its ordinary individual framing/receipt
    /// and payment checks; selection enforces the final block limits separately.
    pub fn validate_candidates(
        &self,
        crypto: &NativeCrypto,
        entries: &[Vec<u8>],
    ) -> Vec<Result<VerifiedPayment>> {
        let offered_limit = self
            .descriptor
            .limits()
            .max_checkpoint_transactions
            .saturating_mul(4);
        if entries.len() > offered_limit {
            return (0..entries.len())
                .map(|_| Err(cec_core::Error::LimitExceeded.into()))
                .collect();
        }
        parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
            self.validate_entry(crypto, &entries[i])
        })
    }
    /// Check offers once against this exact immutable snapshot and context.
    /// The batch owns immutable raw bytes and one complete checked outcome per
    /// offer. The ordinary 4x offer bound applies; selected-block limits remain
    /// the final fold's job. No crypto handle or mutable state is retained.
    pub fn proposal_candidates_with_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: Vec<Vec<u8>>,
    ) -> ProposalCandidates<'_> {
        let offered_limit = self
            .descriptor
            .limits()
            .max_checkpoint_transactions
            .saturating_mul(4);
        let checked = if entries.len() > offered_limit {
            (0..entries.len())
                .map(|_| Err(cec_core::Error::LimitExceeded.into()))
                .collect()
        } else {
            parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
                let mut view = state_view::MemoryView { ledger: self };
                state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
                    .with_block_context(block)
                    .validate_checkpoint_entry(crypto, &entries[i])
            })
        };
        ProposalCandidates {
            ledger: self,
            block,
            entries: entries.into_iter().zip(checked).collect(),
        }
    }
    pub fn block_context(&self) -> BlockContext {
        self.state.block_context
    }
    pub fn prepare(
        &self,
        crypto: &NativeCrypto,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Result<PreparedCheckpoint> {
        self.prepare_with_context(crypto, BlockContext::legacy(height), entries)
    }
    pub fn prepare_with_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
    ) -> Result<PreparedCheckpoint> {
        let height = block.height;
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .with_block_context(block)
            .preflight(height, entries)?;
        let checked = parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
            let mut entry_view = state_view::MemoryView { ledger: self };
            state_view::Evaluator::new(&mut entry_view, self.descriptor(), self.context())
                .with_block_context(block)
                .validate_checkpoint_entry(crypto, &entries[i])
        });
        let evaluation = state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .with_block_context(block)
            .evaluate_checked(height, entries, checked)?;
        self.materialize_checkpoint(entries.to_vec(), evaluation)
    }
    pub fn prepare_with_native_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
        native: &NativeBlockInput,
    ) -> Result<PreparedCheckpoint> {
        self.prepare_with_native_verifier(
            crypto,
            block,
            entries,
            native,
            self.evidence_verifier.as_deref(),
        )
    }
    /// Prepare against this immutable ledger while the owning writer schedules
    /// bounded exact-history steps outside its mutable signing/store lock.
    pub fn prepare_with_native_context_with_history_scheduler<F>(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
        native: &NativeBlockInput,
        scheduler: F,
    ) -> Result<PreparedCheckpoint>
    where
        F: for<'s> FnMut(
            staking::HistoricalPreparation<'s>,
        ) -> Result<staking::CheckedHistoricalRead>,
    {
        self.prepare_with_native_verifier_and_history(
            crypto,
            block,
            entries,
            native,
            self.evidence_verifier.as_deref(),
            scheduler,
        )
    }
    /// Authenticate one retained Stage using explicit signed history. The
    /// ordinary native callback continues to use the original live RPC source.
    pub fn prepare_replay_with_native_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
        native: &NativeBlockInput,
        replay: &evidence_verifier::ReplayHistoryVerifier,
    ) -> Result<PreparedCheckpoint> {
        self.check_replay_history_verifier(replay)?;
        self.prepare_with_native_verifier(crypto, block, entries, native, Some(&replay.history))
    }
    fn prepare_with_native_verifier(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
        native: &NativeBlockInput,
        verifier: Option<&evidence_verifier::EvidenceVerifier>,
    ) -> Result<PreparedCheckpoint> {
        self.prepare_with_native_verifier_and_history(
            crypto,
            block,
            entries,
            native,
            verifier,
            |mut preparation| {
                while !preparation
                    .step(staking::HISTORY_WORK_ROWS)
                    .map_err(LedgerError::Staking)?
                {
                    std::thread::yield_now();
                }
                preparation.finish().map_err(LedgerError::Staking)
            },
        )
    }
    fn prepare_with_native_verifier_and_history<F>(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
        native: &NativeBlockInput,
        verifier: Option<&evidence_verifier::EvidenceVerifier>,
        scheduler: F,
    ) -> Result<PreparedCheckpoint>
    where
        F: for<'s> FnMut(
            staking::HistoricalPreparation<'s>,
        ) -> Result<staking::CheckedHistoricalRead>,
    {
        let checked = verify_native_evidence(
            self.descriptor(),
            verifier,
            self.context(),
            self.state_hash(),
            block,
            native,
            self.staking(),
        )?;
        let mut view = state_view::MemoryView { ledger: self };
        let evaluation = state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .with_block_context(block)
            .with_native_context(native)
            .with_checked_evidence(checked)
            .with_history_scheduler(scheduler)
            .evaluate(crypto, block.height, entries)?;
        self.materialize_checkpoint(entries.to_vec(), evaluation)
    }
    /// One materialization path for strict and same-proposal preparation.
    fn materialize_checkpoint(
        &self,
        entries: Vec<Vec<u8>>,
        evaluation: state_view::Evaluation,
    ) -> Result<PreparedCheckpoint> {
        if let Some(history) = &self.state.native_history {
            return history
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .materialize_native(self, entries, evaluation);
        }
        let height = evaluation.height;
        let view = state_view::MemoryView { ledger: self };
        let mut effects = evaluation.effects;
        let mut next = self.state.clone();
        next.height = height;
        next.staking = effects.staking.take().map(Arc::new).or(next.staking);
        next.native_context = evaluation.native_context.or(next.native_context);
        next.issued = effects
            .registry
            .as_ref()
            .map(|r| r.native().genesis_issued + r.native().future_issued)
            .unwrap_or(next.issued);
        next.block_context = evaluation.block_context;
        if let Some(registry) = &effects.registry {
            next.registry = registry.clone();
        }
        next.tree.append(&effects.commitments)?;
        next.commitments.extend(effects.commitments.iter().copied());
        next.commitment_membership
            .extend(effects.commitments.iter().copied());
        next.fees = effects.fees;
        next.fee_digest = effects.fee_digest;
        if let Some(holding) = effects.fee_holding {
            next.fee_holdings.insert(holding.block, holding);
        }
        for (nf, id) in &effects.spends {
            next.spends.insert(*nf, *id);
        }
        for (id, pos) in &effects.applied {
            next.applied.insert(*id, *pos);
        }
        for (i, p) in effects.payments.iter().enumerate() {
            next.payments.push_back(CommittedPayment {
                height,
                index: i as u32,
                first_position: effects.payment_positions[i],
                payment: p.clone(),
            });
        }
        next.history = evaluation.history;
        let root = next.tree.root().to_bytes();
        next.hash = state_view::canonical_state_hash(
            self.context,
            state_view::StateSummary {
                registry_digest: next.registry.digest().map_err(LedgerError::Nam)?,
                issued: next.issued,
                ..view.summary()
            },
            height,
            root,
            next.tree.len(),
            next.spends.len() as u64,
            next.history,
            next.fees,
            next.fee_digest,
        )?;
        // Preview may contain hypothetical claim effects but never native finality.
        let mut staking_bytes = None;
        if evaluation.native_authenticated || next.staking.is_none() {
            let checked = next
                .staking
                .as_deref()
                .map(staking::State::encode_with_hash)
                .transpose()
                .map_err(LedgerError::Staking)?;
            next.hash = staking_hash_checked(
                next.hash,
                checked.as_ref().map(|(_, hash)| *hash),
                next.block_context,
                next.native_context,
            )?;
            staking_bytes = checked.map(|(bytes, _)| Arc::new(bytes));
        }
        let delta = CheckpointDelta {
            first_commitment_position: self.tree_size(),
            commitments: effects.commitments,
            spends: effects.spends.into_iter().collect(),
            applied: effects.applied.into_iter().collect(),
            root_history_index: self.accepted_roots().len(),
            root,
        };
        next.roots.push(root);
        Ok(PreparedCheckpoint {
            resource_usage: evaluation.resource_usage,
            fee_rates: evaluation.fee_rates,
            context: self.context,
            previous_hash: self.state_hash(),
            input_hash: evaluation.input_hash,
            entries: Arc::new(entries),
            payments: Arc::new(effects.payments),
            delta: Arc::new(delta),
            next,
            staking_bytes,
            native_authenticated: evaluation.native_authenticated,
            validator_update: evaluation.validator_update,
        })
    }
    pub fn activate(&mut self, prepared: &PreparedCheckpoint) -> Result<()> {
        if self.staking().is_some() && !prepared.native_authenticated {
            return Err(LedgerError::Height);
        }
        if prepared
            .block_context()
            .engine_hash
            .is_none_or(|h| h == [0; 32])
        {
            return Err(LedgerError::Height);
        }
        if prepared.context() != self.context
            || prepared.previous_hash() != self.state_hash()
            || self.height().checked_add(1) != Some(prepared.height())
        {
            return Err(LedgerError::Height);
        }
        self.state = prepared.next.clone();
        Ok(())
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    #[test]
    fn conserved_fee_overflow_refuses_without_a_partial_credit() {
        let old = empty_fee_digest();
        assert!(credit_fees(u128::MAX, old, 1, [1; 32], 1).is_err());
        let (amount, digest) = credit_fees(u128::MAX - 7, old, 1, [1; 32], 7).unwrap();
        assert_eq!(amount, u128::MAX);
        assert_ne!(digest, old);
        assert_ne!(
            digest,
            credit_fees(u128::MAX - 7, old, 1, [2; 32], 7).unwrap().1
        );
    }
    #[test]
    fn native_capacity_checked_boundary_without_allocating_a_test_depth_tree() {
        assert!(ensure_capacity(TREE_CAPACITY - 2, 1).is_ok());
        assert!(ensure_capacity(TREE_CAPACITY - 2, 3).is_err());
        assert!(ensure_capacity(TREE_CAPACITY, 0).is_ok());
        assert!(ensure_capacity(TREE_CAPACITY, 1).is_err());
        assert!(ensure_capacity(u64::MAX, 1).is_err());
        assert!(ensure_capacity(0, usize::MAX).is_err());
    }
}

#[cfg(test)]
#[test]
fn s06_p3_native_tree_preserves_mixed_completion_headroom() {
    // Synthetic occupancy only: 3/2/1 remaining Exit/Resolved/Mature claim
    // appends and pending Reserve share the native budget, without new quotas.
    let mixed = 3 + 2 + 1 + 2;
    let exact = TREE_CAPACITY - mixed as u64 - 1;
    assert!(ensure_capacity_with_reserve(exact, 1, mixed).is_ok());
    assert!(ensure_capacity_with_reserve(exact + 1, 1, mixed).is_err());
    assert!(ensure_capacity_with_reserve(exact, 2, mixed).is_err());
    assert!(ensure_capacity_with_reserve(TREE_CAPACITY - mixed as u64, 0, mixed).is_ok());
    assert!(ensure_capacity_with_reserve(u64::MAX, 0, mixed).is_err());
}
