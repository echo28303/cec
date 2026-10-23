//! Deterministic, native-verified CEC genesis and checkpoint transitions.
//! No network, database, clock, local reservations, worker cache or peer fetch.
pub mod descriptor;
pub mod genesis_import_observation;
#[cfg(feature = "pndr-local-network-candidate")]
pub mod local_authorization;
pub mod page_store;
pub mod paged_state;
mod recovery_v2;
mod swap;
pub use cec_core::block_context::{BlockContext, ConsensusTime};
pub use swap::{SwapRecord, SwapStatus};
pub mod state_view;
use cec_core::{
    Id,
    certificate::Receipt,
    cj,
    wire::{Context, Reader, hash, put_bytes},
};
use cec_crypto::{
    CheckedPayment as VerifiedPayment, CommitmentTree, GENESIS_BYTES, NativeCrypto, PaymentContext,
    PaymentOutput, RootMembership, TREE_CAPACITY, VerifiedGenesis,
};
pub use descriptor::{Limits, Mode, NetworkDescriptor, RosterMember};
pub use descriptor::{RECOVERY_CONTRACT, RECOVERY_V2_CONTRACT};
use im::{OrdMap, OrdSet, Vector};
pub use recovery_v2::{SealRecord, ValidatedEntry};
use serde_json::json;
use sha2::{Digest, Sha256};
use state_view::StateView;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Index,
    sync::Arc,
};

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("INVALID_DESCRIPTOR")]
    Descriptor,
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
    #[error(transparent)]
    Core(#[from] cec_core::Error),
    #[error(transparent)]
    Crypto(#[from] cec_crypto::CryptoError),
}
pub type Result<T> = std::result::Result<T, LedgerError>;
/// Persistent committed nullifier-to-transaction index.
pub type SpendMap = OrdMap<Id, Id>;
/// Bounded reference startup decoding, unrelated to native tree capacity.
pub const MAX_BOOTSTRAP_BYTES: usize = 64 * 1024 * 1024;

fn ensure_capacity(current: u64, transactions: usize) -> Result<()> {
    let result = u64::try_from(transactions)
        .ok()
        .and_then(|n| n.checked_mul(2))
        .and_then(|n| n.checked_add(current));
    if result.is_none_or(|n| n > TREE_CAPACITY) {
        return Err(LedgerError::Capacity);
    }
    Ok(())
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

/// The generator uses exactly the same native verifier as every node. Receiver
/// details are inputs held only by the generator/wallet, never metadata fields.
pub fn generate_genesis(
    crypto: &NativeCrypto,
    descriptor: &NetworkDescriptor,
    outputs: &[PaymentOutput],
) -> Result<GenesisArtifacts> {
    let count = u32::try_from(outputs.len().div_ceil(2)).map_err(|_| LedgerError::Capacity)?;
    let mut bundles = count.to_le_bytes().to_vec();
    let mut entries = Vec::new();
    let mut issued = 0u128;
    for (i, outputs) in outputs.chunks(2).enumerate() {
        let amount = outputs.iter().try_fold(0u64, |sum, o| {
            sum.checked_add(o.value).ok_or(LedgerError::Arithmetic)
        })?;
        let g = crypto.build_genesis(&descriptor.boot_id(), i as u32, outputs)?;
        let verified = crypto.verify_genesis(&g, &descriptor.boot_id(), i as u32, amount)?;
        issued = issued
            .checked_add(u128::from(amount))
            .ok_or(LedgerError::Arithmetic)?;
        entries.push(json!({"index":i,"entry_id_hex":hex::encode(verified.entry_id()),"issued_atomic":amount.to_string()}));
        put_bytes(&mut bundles, &g)?;
        if bundles.len() > MAX_BOOTSTRAP_BYTES {
            return Err(LedgerError::ResourceLimit);
        }
    }
    let metadata = cj::encode(
        &json!({"schema_version":"cec-genesis-v0","boot_id_hex":hex::encode(descriptor.boot_id()),"entries":entries,"issued_total_atomic":issued.to_string()}),
    )?;
    Ok(GenesisArtifacts { metadata, bundles })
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
    sealed_nullifiers: Vec<(Id, Id)>,
    recovery_seals: Vec<SealRecord>,
    recovery_controls: Vec<(Id, (u64, u32))>,
    ordinary_outcome_count: u64,
    swap_records: Vec<SwapRecord>,
    reserved_swap_leaves: u64,
}
impl CheckpointDelta {
    pub fn swap_records(&self) -> &[SwapRecord] {
        &self.swap_records
    }
    pub fn reserved_swap_leaves(&self) -> u64 {
        self.reserved_swap_leaves
    }
    pub fn sealed_nullifiers(&self) -> &[(Id, Id)] {
        &self.sealed_nullifiers
    }
    pub fn recovery_seals(&self) -> &[SealRecord] {
        &self.recovery_seals
    }
    pub fn recovery_controls(&self) -> &[(Id, (u64, u32))] {
        &self.recovery_controls
    }
    pub fn ordinary_outcome_count(&self) -> u64 {
        self.ordinary_outcome_count
    }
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
    height: u64,
    tree: CommitmentTree,
    commitments: Vector<Id>,
    spends: SpendMap,
    applied: OrdMap<Id, (u64, u32)>,
    roots: RootHistory,
    history: Id,
    hash: Id,
    issued: u128,
    burned: u128,
    payments: Vector<CommittedPayment>,
    recovery: recovery_v2::RecoveryState,
    recovery_v2_enabled: bool,
    swaps: OrdMap<Id, SwapRecord>,
    swaps_enabled: bool,
    block_context: BlockContext,
}
#[derive(Clone)]
pub struct Ledger {
    descriptor: Arc<NetworkDescriptor>,
    context: Context,
    genesis_hash: Id,
    genesis: Arc<Vec<VerifiedGenesis>>,
    genesis_artifacts: Arc<GenesisArtifacts>,
    state: State,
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

    /// Prepare an ordered subset without independently verifying its entries
    /// again. Bounds and uniqueness are checked before consuming any entries;
    /// the complete selected-block preflight and ordered state fold still run.
    pub fn prepare_selected(self, indices: &[usize]) -> Result<PreparedCheckpoint> {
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
        let mut raw = Vec::with_capacity(indices.len());
        let mut checked = Vec::with_capacity(indices.len());
        for &index in indices {
            let (bytes, result) = slots[index].take().ok_or(LedgerError::Selection)?;
            raw.push(bytes);
            checked.push(result);
        }
        // Release unselected raw and checked payloads before the final fold and
        // materialization allocations. Selected bytes move into the checkpoint.
        drop(slots);
        let mut view = state_view::MemoryView { ledger };
        let evaluation =
            state_view::Evaluator::new(&mut view, ledger.descriptor(), ledger.context())
                .with_block_context(block)
                .evaluate_checked(block.height, &raw, checked)?;
        ledger.materialize_checkpoint(raw, evaluation)
    }
}

/// Only complete proposal verification constructs this token. Persistence may
/// inspect its effects, but cannot replace them with an arbitrary state hash.
#[derive(Clone)]
pub struct PreparedCheckpoint {
    context: Context,
    previous_hash: Id,
    input_hash: Id,
    entries: Arc<Vec<Vec<u8>>>,
    payments: Arc<Vec<VerifiedPayment>>,
    delta: Arc<CheckpointDelta>,
    next: State,
}
impl PreparedCheckpoint {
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
        self.next.tree.root().to_bytes()
    }
    pub fn tree_size(&self) -> u64 {
        self.next.tree.len()
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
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
    pub fn burned(&self) -> u128 {
        self.next.burned
    }
    pub fn spent_count(&self) -> u64 {
        self.next.spends.len() as u64
    }
}

fn state_hash(context: Context, state: &State) -> Result<Id> {
    let recovery_digest = recovery_v2::state_digest(&state.recovery);
    let height = state.height.to_le_bytes();
    let root = state.tree.root().to_bytes();
    let tree_size = state.tree.len().to_le_bytes();
    let spent_count = (state.spends.len() as u64).to_le_bytes();
    let issued = state.issued.to_string();
    let burned = state.burned.to_string();
    let mut fields: Vec<&[u8]> = vec![
        &context.config,
        &height,
        &root,
        &tree_size,
        &spent_count,
        issued.as_bytes(),
        burned.as_bytes(),
        &state.history,
    ];
    // Bind the additional authority only on explicit v2 networks. Legacy hash
    // fields, domains and byte identities remain unchanged.
    if state.recovery_v2_enabled {
        fields.push(&recovery_digest);
    }
    let base = hash("STATE", &fields)?;
    if state.swaps_enabled {
        let mut h = Sha256::new();
        h.update(b"CEC-SWAP-STATE-v1\0");
        h.update((state.swaps.len() as u64).to_le_bytes());
        for r in state.swaps.values() {
            h.update(r.digest()?);
        }
        let digest: Id = h.finalize().into();
        let time = state
            .block_context
            .time
            .map(|t| t.encode())
            .transpose()?
            .unwrap_or([0; 12]);
        Ok(hash("SWAP-TIMED-STATE-v1", &[&base, &digest, &time])?)
    } else {
        Ok(base)
    }
}

impl Ledger {
    pub fn initialize(
        crypto: &NativeCrypto,
        descriptor_bytes: &[u8],
        metadata: &[u8],
        encoded_bundles: &[u8],
    ) -> Result<Self> {
        Self::initialize_selected(
            crypto,
            NetworkDescriptor::parse(descriptor_bytes)?,
            metadata,
            encoded_bundles,
        )
    }
    #[cfg(feature = "pndr-ledger-candidate")]
    pub fn initialize_pndr_evaluation(
        crypto: &NativeCrypto,
        descriptor_bytes: &[u8],
        metadata: &[u8],
        encoded_bundles: &[u8],
    ) -> Result<Self> {
        Self::initialize_selected(
            crypto,
            NetworkDescriptor::parse_pndr_evaluation(descriptor_bytes)?,
            metadata,
            encoded_bundles,
        )
    }
    fn initialize_selected(
        crypto: &NativeCrypto,
        descriptor: NetworkDescriptor,
        metadata: &[u8],
        encoded_bundles: &[u8],
    ) -> Result<Self> {
        crypto.check_payment_profile(descriptor.payment_profile())?;
        if metadata.len() > MAX_BOOTSTRAP_BYTES || encoded_bundles.len() > MAX_BOOTSTRAP_BYTES {
            return Err(LedgerError::ResourceLimit);
        }
        let value = cj::parse(metadata, MAX_BOOTSTRAP_BYTES)?;
        let m = cj::exact_fields(
            &value,
            &[
                "schema_version",
                "boot_id_hex",
                "entries",
                "issued_total_atomic",
            ],
        )?;
        if m["schema_version"] != "cec-genesis-v0"
            || descriptor::hex_id(&m["boot_id_hex"])? != descriptor.boot_id()
        {
            return Err(LedgerError::Genesis);
        }
        let entries = m["entries"].as_array().ok_or(LedgerError::Genesis)?;
        let mut reader = Reader::new(encoded_bundles, MAX_BOOTSTRAP_BYTES)?;
        let count = reader.u32()? as usize;
        if count != entries.len()
            || count > (encoded_bundles.len().saturating_sub(4) / (GENESIS_BYTES + 4))
            || (count as u64).checked_mul(2).ok_or(LedgerError::Capacity)? > TREE_CAPACITY
        {
            return Err(LedgerError::Genesis);
        }
        let mut genesis = Vec::with_capacity(count);
        let mut commitments = Vec::new();
        let mut spends = OrdMap::new();
        let mut issued = 0u128;
        for (i, entry) in entries.iter().enumerate() {
            let e = cj::exact_fields(entry, &["index", "entry_id_hex", "issued_atomic"])?;
            if e["index"].as_u64() != Some(i as u64) {
                return Err(LedgerError::Genesis);
            }
            let amount = cj::decimal_amount(descriptor::text(&e["issued_atomic"])?, u64::MAX)?;
            let g = crypto.verify_genesis(
                reader.bytes(GENESIS_BYTES)?,
                &descriptor.boot_id(),
                i as u32,
                amount,
            )?;
            if descriptor::hex_id(&e["entry_id_hex"])? != *g.entry_id() {
                return Err(LedgerError::Genesis);
            }
            issued = issued
                .checked_add(u128::from(amount))
                .ok_or(LedgerError::Arithmetic)?;
            for nf in g.nullifiers() {
                if spends.insert(*nf, *g.entry_id()).is_some() {
                    return Err(LedgerError::Genesis);
                }
            }
            commitments.extend_from_slice(g.commitments());
            genesis.push(g);
        }
        reader.finish()?;
        if amount128(&m["issued_total_atomic"])? != issued {
            return Err(LedgerError::Genesis);
        }
        let genesis_hash = hash("GENESIS", &[metadata, encoded_bundles])?;
        let context = Context {
            network: descriptor.network_id(),
            config: hash("CONFIG", &[&descriptor.boot_id(), &genesis_hash])?,
            profile: descriptor.profile_id(),
        };
        let tree = CommitmentTree::from_commitments(&commitments)?;
        let root = tree.root().to_bytes();
        let mut roots = RootHistory::default();
        roots.push(root);
        let mut state = State {
            height: 0,
            tree,
            commitments: commitments.into_iter().collect(),
            spends,
            applied: OrdMap::new(),
            roots,
            history: hash("HISTORY", &[&genesis_hash])?,
            hash: [0; 32],
            issued,
            burned: 0,
            payments: Vector::new(),
            recovery: recovery_v2::RecoveryState::default(),
            recovery_v2_enabled: descriptor.recovery_v2_enabled(),
            swaps: OrdMap::new(),
            swaps_enabled: descriptor.swaps_enabled(),
            block_context: BlockContext::legacy(0),
        };
        state.hash = state_hash(context, &state)?;
        Ok(Self {
            descriptor: Arc::new(descriptor),
            context,
            genesis_hash,
            genesis: Arc::new(genesis),
            genesis_artifacts: Arc::new(GenesisArtifacts {
                metadata: metadata.to_vec(),
                bundles: encoded_bundles.to_vec(),
            }),
            state,
        })
    }
    pub fn descriptor(&self) -> &NetworkDescriptor {
        &self.descriptor
    }
    pub fn context(&self) -> Context {
        self.context
    }
    pub fn payment_context(&self) -> PaymentContext {
        PaymentContext {
            network_id: self.context.network,
            config_hash: self.context.config,
            profile_id: self.context.profile,
            fee: self.descriptor.fee(),
        }
    }
    pub fn genesis_hash(&self) -> Id {
        self.genesis_hash
    }
    pub fn genesis_entries(&self) -> &[VerifiedGenesis] {
        &self.genesis
    }
    pub fn genesis_artifacts(&self) -> &GenesisArtifacts {
        &self.genesis_artifacts
    }
    pub fn committed_payments(&self) -> &Vector<CommittedPayment> {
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
        self.state.tree.root().to_bytes()
    }
    pub fn tree(&self) -> &CommitmentTree {
        &self.state.tree
    }
    pub fn tree_size(&self) -> u64 {
        self.state.tree.len()
    }
    pub fn commitments(&self) -> &Vector<Id> {
        &self.state.commitments
    }
    pub fn spends(&self) -> &SpendMap {
        &self.state.spends
    }
    pub fn accepted_roots(&self) -> &RootHistory {
        &self.state.roots
    }
    pub fn issued(&self) -> u128 {
        self.state.issued
    }
    pub fn burned(&self) -> u128 {
        self.state.burned
    }
    pub fn applied(&self) -> &OrdMap<Id, (u64, u32)> {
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
        if let Some(id) = self.control_entry_id(raw)? {
            return Ok(id);
        }
        let payment = self.entry_payment(raw)?;
        #[cfg(feature = "pndr-ledger-candidate")]
        if self.descriptor.is_pndr_public_candidate() {
            return Ok(cec_crypto::pndr_public::transaction_id(payment));
        }
        Ok(hash("TX-ID", &[payment])?)
    }
    /// Verify exact public bytes against this committed snapshot, without effects.
    pub fn verify_payment(&self, crypto: &NativeCrypto, bytes: &[u8]) -> Result<VerifiedPayment> {
        Ok(crypto.verify_checked_payment(
            bytes,
            &self.payment_context(),
            &self.genesis_hash(),
            self.accepted_roots(),
            self.descriptor.payment_profile(),
        )?)
    }
    pub fn verify_payment_admission(
        &self,
        crypto: &NativeCrypto,
        bytes: &[u8],
    ) -> Result<VerifiedPayment> {
        Ok(crypto.verify_checked_payment_admission(
            bytes,
            &self.payment_context(),
            &self.genesis_hash(),
            self.accepted_roots(),
            self.descriptor.payment_profile(),
        )?)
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
        if self.descriptor.swaps_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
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
    /// One materialization path for strict and same-proposal preparation.
    fn materialize_checkpoint(
        &self,
        entries: Vec<Vec<u8>>,
        evaluation: state_view::Evaluation,
    ) -> Result<PreparedCheckpoint> {
        let height = evaluation.height;
        let mut view = state_view::MemoryView { ledger: self };
        let effects = evaluation.effects;
        let mut next = self.state.clone();
        next.height = height;
        next.block_context = evaluation.block_context;
        for (id, r) in &effects.swaps {
            next.swaps.insert(*id, r.clone());
        }
        next.tree.append(&effects.commitments)?;
        next.commitments.extend(effects.commitments.iter().copied());
        for (nf, id) in &effects.spends {
            next.spends.insert(*nf, *id);
        }
        for (id, pos) in &effects.applied {
            next.applied.insert(*id, *pos);
        }
        for (nf, id) in &effects.sealed {
            next.recovery.sealed.insert(*nf, *id);
        }
        for (id, pos) in &effects.controls {
            next.recovery.controls.insert(*id, *pos);
        }
        for (id, data) in &effects.seals {
            let verified = effects
                .seal_verified
                .get(id)
                .cloned()
                .or_else(|| self.recovery_seal(id).map(|s| s.verified.clone()))
                .ok_or(cec_core::Error::InvalidState)?;
            next.recovery.seals.insert(
                *id,
                SealRecord {
                    seal_id: data.seal_id,
                    payment: data.payment.clone(),
                    recovery_id: data.recovery_id,
                    scope: data.scope,
                    first_height: data.first_height,
                    resolve_applied: data.resolve_applied,
                    disposition: data.disposition,
                    selected: data.selected.clone(),
                    verified,
                },
            );
        }
        for (i, p) in effects.payments.iter().enumerate() {
            next.payments.push_back(CommittedPayment {
                height,
                index: i as u32,
                first_position: effects.payment_positions[i],
                payment: p.clone(),
            });
        }
        next.recovery.ordinary_outcomes = effects.ordinary_outcomes;
        next.burned = effects.burned;
        next.history = evaluation.history;
        let root = next.tree.root().to_bytes();
        let recovery = if self.descriptor.recovery_v2_enabled() {
            state_view::recovery_digest(&mut state_view::MemoryView { ledger: self }, &effects)?
        } else {
            recovery_v2::state_digest(&next.recovery)
        };
        next.hash = state_view::canonical_state_hash(
            self.context,
            view.summary(),
            height,
            root,
            next.tree.len(),
            next.spends.len() as u64,
            next.history,
            next.burned,
            self.descriptor.recovery_v2_enabled(),
            recovery,
        )?;
        if self.descriptor.swaps_enabled() {
            let digest = swap::swap_digest(&mut view, &effects)?;
            let time = next
                .block_context
                .time
                .ok_or(cec_core::Error::InvalidState)?
                .encode()?;
            next.hash = hash("SWAP-TIMED-STATE-v1", &[&next.hash, &digest, &time])?;
        }
        let delta = CheckpointDelta {
            swap_records: effects.swaps.values().cloned().collect(),
            reserved_swap_leaves: next.swaps.values().map(SwapRecord::reserved_leaves).sum(),
            first_commitment_position: self.tree_size(),
            commitments: effects.commitments,
            spends: effects.spends.into_iter().collect(),
            applied: effects.applied.into_iter().collect(),
            root_history_index: self.accepted_roots().len(),
            root,
            sealed_nullifiers: effects.sealed.into_iter().collect(),
            recovery_seals: effects
                .seals
                .keys()
                .map(|id| {
                    next.recovery
                        .seals
                        .get(id)
                        .expect("common folded seal")
                        .clone()
                })
                .collect(),
            recovery_controls: effects.controls.into_iter().collect(),
            ordinary_outcome_count: effects.ordinary_outcomes,
        };
        next.roots.push(root);
        Ok(PreparedCheckpoint {
            context: self.context,
            previous_hash: self.state_hash(),
            input_hash: evaluation.input_hash,
            entries: Arc::new(entries),
            payments: Arc::new(effects.payments),
            delta: Arc::new(delta),
            next,
        })
    }
    pub fn activate(&mut self, prepared: &PreparedCheckpoint) -> Result<()> {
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
    fn native_capacity_checked_boundary_without_allocating_a_test_depth_tree() {
        assert!(ensure_capacity(TREE_CAPACITY - 2, 1).is_ok());
        assert!(ensure_capacity(TREE_CAPACITY - 2, 2).is_err());
        assert!(ensure_capacity(TREE_CAPACITY, 0).is_ok());
        assert!(ensure_capacity(TREE_CAPACITY, 1).is_err());
        assert!(ensure_capacity(u64::MAX, 1).is_err());
        assert!(ensure_capacity(0, usize::MAX).is_err());
    }
}

#[cfg(test)]
mod optimization_tests;

#[cfg(test)]
mod efficiency_02_tests;

#[cfg(test)]
mod recovery_v2_tests;

#[cfg(test)]
mod swap_tests;
