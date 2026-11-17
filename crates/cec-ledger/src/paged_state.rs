//! Paged complete PUBLIC ledger state. Selected descriptors are DATA, not
//! independently authenticated native history. Only the observer's protected
//! joint head may supply this state to a wallet's verified replay capability.
use crate::genesis_import_observation::{GenesisImportObservation, Stage, measure};
use crate::page_store::{self, Budget, Change, Coverage, Cursor, PageStore, Root};
use crate::state_view::{self, Evaluation, Evaluator, MemoryView, StateSummary, StateView};
use crate::{
    Context, Id, Ledger, LedgerError, NativeCrypto, NetworkDescriptor, Result, VerifiedPayment,
};
use cec_core::cj;
use cec_crypto::tree_pages::{
    MAX_PAGED_APPEND, PagedCommitmentTree, TreePageDescriptor, TreePageWork,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const NAMES: [&str; 8] = [
    "spends",
    "applied",
    "root_membership",
    "commitments",
    "root_history",
    "payments",
    "fee_holdings",
    "commitment_membership",
];
const SPENDS: usize = 0;
const APPLIED: usize = 1;
const MEMBERSHIP: usize = 2;
const COMMITMENTS: usize = 3;
const ROOTS: usize = 4;
const PAYMENTS: usize = 5;
const FEES: usize = 6;
const COMMITMENT_MEMBERSHIP: usize = 7;
const MAX_GENESIS_BYTES: usize = cec_nam::genesis::MAX_ARTIFACT_BYTES;
const MAX_GENESIS_RIGHTS_BYTES: usize = cec_nam::genesis_partition::MAX_STATE_BYTES;
fn storage(error: page_store::Error) -> LedgerError {
    match error {
        page_store::Error::Io => LedgerError::PublicStateIo,
        page_store::Error::Budget => LedgerError::ResourceLimit,
        _ => LedgerError::PublicStateCorrupt,
    }
}
fn tree_error(error: cec_crypto::tree_pages::TreePageError) -> LedgerError {
    match error {
        cec_crypto::tree_pages::TreePageError::Io(_) => LedgerError::PublicStateIo,
        cec_crypto::tree_pages::TreePageError::Limit => LedgerError::ResourceLimit,
        cec_crypto::tree_pages::TreePageError::TreeFull => LedgerError::Capacity,
        _ => LedgerError::PublicStateCorrupt,
    }
}
fn corrupt<T>() -> Result<T> {
    Err(LedgerError::PublicStateCorrupt)
}
fn id(v: &Value) -> Result<Id> {
    let s = v.as_str().ok_or(LedgerError::PublicStateCorrupt)?;
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return corrupt();
    }
    hex::decode(s)
        .map_err(|_| LedgerError::PublicStateCorrupt)?
        .try_into()
        .map_err(|_| LedgerError::PublicStateCorrupt)
}
fn number(v: &Value) -> Result<u64> {
    v.as_u64().ok_or(LedgerError::PublicStateCorrupt)
}
fn amount(v: &Value) -> Result<u128> {
    let s = v.as_str().ok_or(LedgerError::PublicStateCorrupt)?;
    if s.is_empty()
        || s.len() > 39
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return corrupt();
    }
    s.parse().map_err(|_| LedgerError::PublicStateCorrupt)
}
fn bytes(v: &Value, maximum: usize) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or(LedgerError::PublicStateCorrupt)?;
    if s.len() > maximum.checked_mul(2).ok_or(LedgerError::Arithmetic)?
        || s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return corrupt();
    }
    hex::decode(s).map_err(|_| LedgerError::PublicStateCorrupt)
}
fn fields<'a>(v: &'a Value, names: &[&str]) -> Result<&'a serde_json::Map<String, Value>> {
    cj::exact_fields(v, names).map_err(|_| LedgerError::PublicStateCorrupt)
}
fn decode(raw: &[u8], max: usize) -> Result<Value> {
    cj::parse(raw, max).map_err(|_| LedgerError::PublicStateCorrupt)
}
fn encode(value: &Value) -> Result<Vec<u8>> {
    cj::encode(value).map_err(Into::into)
}
fn key_u64(n: u64) -> Vec<u8> {
    n.to_be_bytes().to_vec()
}
fn decode_position(raw: &[u8]) -> Result<(u64, u32)> {
    if raw.len() != 12 {
        return corrupt();
    }
    Ok((
        u64::from_le_bytes(
            raw[..8]
                .try_into()
                .map_err(|_| LedgerError::PublicStateCorrupt)?,
        ),
        u32::from_le_bytes(
            raw[8..]
                .try_into()
                .map_err(|_| LedgerError::PublicStateCorrupt)?,
        ),
    ))
}
fn position(height: u64, index: u32) -> Vec<u8> {
    [
        height.to_le_bytes().as_slice(),
        index.to_le_bytes().as_slice(),
    ]
    .concat()
}
fn decode_id(raw: &[u8]) -> Result<Id> {
    raw.try_into().map_err(|_| LedgerError::PublicStateCorrupt)
}
/// Raw verified-at-commit proof bytes are retained for bounded recipient scans.
/// Reading this row returns DATA and requires genuine verification before reuse.
pub struct PublicPaymentRow {
    pub height: u64,
    pub index: u32,
    pub first_position: u64,
    pub tx: Id,
    pub nullifiers: Vec<Id>,
    pub output_positions: Vec<u64>,
    pub payment: Vec<u8>,
}
fn fee_encode(holding: &crate::FeeHolding) -> Result<Vec<u8>> {
    if holding.height == 0 || holding.block == [0; 32] {
        return corrupt();
    }
    Ok([
        holding.height.to_le_bytes().as_slice(),
        holding.block.as_slice(),
        holding.amount.to_le_bytes().as_slice(),
    ]
    .concat())
}
fn fee_decode(raw: &[u8]) -> Result<crate::FeeHolding> {
    if raw.len() != 56 {
        return corrupt();
    }
    let holding = crate::FeeHolding {
        height: u64::from_le_bytes(
            raw[..8]
                .try_into()
                .map_err(|_| LedgerError::PublicStateCorrupt)?,
        ),
        block: decode_id(&raw[8..40])?,
        amount: u128::from_le_bytes(
            raw[40..]
                .try_into()
                .map_err(|_| LedgerError::PublicStateCorrupt)?,
        ),
    };
    if fee_encode(&holding)? != raw {
        return corrupt();
    }
    Ok(holding)
}
#[path = "b08_snapshot.rs"]
mod b08_snapshot;
mod payment_row;
pub use b08_snapshot::B08SnapshotFormat;

#[derive(Clone)]
pub struct PagedStateDescriptor {
    context: Context,
    genesis: Id,
    nam_genesis: Vec<u8>,
    registry: Vec<u8>,
    staking: Option<Vec<u8>>,
    operational_extension: Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    native_context: Option<Id>,
    native_genesis_sha: Option<Id>,
    genesis_rights: Vec<u8>,
    summary: StateSummary,
    tree: TreePageDescriptor,
    roots: [Root; 8],
    block_context: crate::BlockContext,
}
impl PagedStateDescriptor {
    /// Present only in the authenticated successor staking encoding.
    pub fn operational_extension(
        &self,
    ) -> Option<&cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.operational_extension.as_ref()
    }
    /// Check a protected current target before replay. This is a DATA binding
    /// check only; the observer supplies authentication and selection authority.
    pub fn check_reconstruction_target(&self, target: &PagedStateDescriptor) -> Result<()> {
        target.check_shape()?;
        if self.context != target.context
            || self.genesis != target.genesis
            || self.height() >= target.height()
            || self.native_genesis_sha != target.native_genesis_sha
            || self.nam_genesis != target.nam_genesis
            || self.genesis_rights != target.genesis_rights
            || self.summary.genesis_rights_digest != target.summary.genesis_rights_digest
            || self.summary.fees > target.summary.fees
            || self.summary.applied_count > target.summary.applied_count
        {
            return corrupt();
        }
        Ok(())
    }
    pub fn nam_genesis_bytes(&self) -> &[u8] {
        &self.nam_genesis
    }
    pub fn genesis_rights_bytes(&self) -> &[u8] {
        &self.genesis_rights
    }
    pub fn genesis_rights_digest(&self) -> Id {
        self.summary.genesis_rights_digest
    }
    pub fn collected_fees(&self) -> u128 {
        self.summary.fees
    }
    pub fn fee_digest(&self) -> Id {
        self.summary.fee_digest
    }
    pub fn block_context(&self) -> crate::BlockContext {
        self.block_context
    }
    pub fn context(&self) -> Context {
        self.context
    }
    pub fn genesis(&self) -> Id {
        self.genesis
    }
    pub fn height(&self) -> u64 {
        self.summary.height
    }
    pub fn state_hash(&self) -> Id {
        self.summary.state_hash
    }
    pub fn root(&self) -> Id {
        self.summary.root
    }
    pub fn tree_size(&self) -> u64 {
        self.summary.tree_size
    }
    pub fn index_names() -> &'static [&'static str; 8] {
        &NAMES
    }
    pub fn index_roots(&self) -> &[Root; 8] {
        &self.roots
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let s = self.summary;
        let mut value = json!({"schema":"cec-paged-ledger-nam-v4","context":{"network":hex::encode(self.context.network),"config":hex::encode(self.context.config),"profile":hex::encode(self.context.profile)},"genesis":hex::encode(self.genesis),"nam_genesis":hex::encode(&self.nam_genesis),"genesis_rights":hex::encode(&self.genesis_rights),"genesis_rights_digest":hex::encode(s.genesis_rights_digest),"registry":hex::encode(&self.registry),"registry_digest":hex::encode(s.registry_digest),
        "height":s.height,"root":hex::encode(s.root),"tree_size":s.tree_size,"history":hex::encode(s.history),"state_hash":hex::encode(s.state_hash),"issued":s.issued.to_string(),"fees":s.fees.to_string(),"fee_digest":hex::encode(s.fee_digest),"spent_count":s.spent_count,"applied_count":s.applied_count,"root_count":s.root_count,"genesis_leaves":s.genesis_leaves,"tree":hex::encode(self.tree.encode()),"indexes":self.roots.iter().map(|r|hex::encode(r.encode())).collect::<Vec<_>>() });
        if let Some(staking) = &self.staking {
            value["schema"] = json!("cec-paged-ledger-dpos-p2-v2");
            value["staking"] = json!(hex::encode(staking));
            value["native_context"] = json!(hex::encode(self.native_context.unwrap_or([0; 32])));
        }
        if let Some(pin) = self.native_genesis_sha {
            value["native_genesis_sha256"] = json!(hex::encode(pin));
        }
        value["block_context"] = serde_json::to_value(self.block_context)
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        encode(&value)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let v = decode(
            raw,
            (MAX_GENESIS_BYTES
                + MAX_GENESIS_RIGHTS_BYTES
                + cec_nam::registry::MAX_STATE_BYTES
                + crate::staking::MAX_STATE_BYTES)
                * 2
                + 128 * 1024,
        )?;
        let mut names = vec![
            "schema",
            "context",
            "genesis",
            "nam_genesis",
            "genesis_rights",
            "genesis_rights_digest",
            "registry",
            "registry_digest",
            "height",
            "root",
            "tree_size",
            "history",
            "state_hash",
            "issued",
            "fees",
            "fee_digest",
            "spent_count",
            "applied_count",
            "root_count",
            "genesis_leaves",
            "tree",
            "indexes",
            "block_context",
        ];
        if v.get("native_genesis_sha256").is_some() {
            names.push("native_genesis_sha256");
        }
        let dpos = v["schema"] == "cec-paged-ledger-dpos-p2-v2";
        if !dpos && v["schema"] != "cec-paged-ledger-nam-v4" {
            return corrupt();
        }
        if dpos {
            names.extend(["staking", "native_context"]);
        }
        fields(&v, &names)?;
        fields(&v["context"], &["network", "config", "profile"])?;
        let context = Context {
            network: id(&v["context"]["network"])?,
            config: id(&v["context"]["config"])?,
            profile: id(&v["context"]["profile"])?,
        };
        let summary = StateSummary {
            height: number(&v["height"])?,
            root: id(&v["root"])?,
            tree_size: number(&v["tree_size"])?,
            history: id(&v["history"])?,
            state_hash: id(&v["state_hash"])?,
            issued: amount(&v["issued"])?,
            genesis_rights_digest: id(&v["genesis_rights_digest"])?,
            registry_digest: id(&v["registry_digest"])?,
            fees: amount(&v["fees"])?,
            fee_digest: id(&v["fee_digest"])?,
            spent_count: number(&v["spent_count"])?,
            applied_count: number(&v["applied_count"])?,
            root_count: number(&v["root_count"])?,
            genesis_leaves: number(&v["genesis_leaves"])?,
        };
        let tree = TreePageDescriptor::decode(&bytes(&v["tree"], 81)?).map_err(tree_error)?;
        let roots = v["indexes"]
            .as_array()
            .ok_or(LedgerError::PublicStateCorrupt)?;
        if roots.len() != NAMES.len() {
            return corrupt();
        }
        let roots = roots
            .iter()
            .map(|value| Root::decode(&bytes(value, 16 * 1024)?).map_err(storage))
            .collect::<Result<Vec<_>>>()?
            .try_into()
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        let mut result = Self {
            operational_extension: None,
            context,
            native_genesis_sha: v.get("native_genesis_sha256").map(id).transpose()?,
            genesis: id(&v["genesis"])?,
            nam_genesis: bytes(&v["nam_genesis"], MAX_GENESIS_BYTES)?,
            registry: bytes(&v["registry"], cec_nam::registry::MAX_STATE_BYTES)?,
            staking: if dpos {
                Some(bytes(&v["staking"], crate::staking::MAX_STATE_BYTES)?)
            } else {
                None
            },
            native_context: if dpos {
                let id = id(&v["native_context"])?;
                if id == [0; 32] { None } else { Some(id) }
            } else {
                None
            },
            genesis_rights: bytes(&v["genesis_rights"], MAX_GENESIS_RIGHTS_BYTES)?,
            summary,
            block_context: serde_json::from_value(v["block_context"].clone())
                .map_err(|_| LedgerError::PublicStateCorrupt)?,
            tree,
            roots,
        };
        if let Some(raw) = &result.staking {
            if let Some(staking) =
                crate::staking::State::decode_operational_data(&result.nam_genesis, raw)
                    .map_err(LedgerError::Staking)?
            {
                let extension = staking
                    .operational_extension()
                    .ok_or(LedgerError::PublicStateCorrupt)?;
                if staking.height() != result.height()
                    || result.genesis != extension.original_context().genesis
                    || !extension.matches_context(
                        result.context.network,
                        result.context.config,
                        result.context.profile,
                        result.genesis,
                    )
                    || result.native_genesis_sha != Some(extension.engine_genesis_sha256())
                {
                    return corrupt();
                }
                result.operational_extension = Some(extension.clone());
            }
        }
        result.check_shape()?;
        if result.encode()? != raw {
            return corrupt();
        }
        Ok(result)
    }
    fn check_shape(&self) -> Result<()> {
        let s = self.summary;
        let registry = cec_nam::registry::Registry::decode(&self.registry)
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        if s.issued
            != registry
                .native()
                .genesis_issued
                .checked_add(registry.native().future_issued)
                .ok_or(LedgerError::Arithmetic)?
            || self
                .staking
                .as_ref()
                .is_some_and(|b| b.len() > crate::staking::MAX_STATE_BYTES || b.is_empty())
            || self.staking.is_none() && self.native_context.is_some()
        {
            return corrupt();
        }
        if registry
            .digest()
            .map_err(|_| LedgerError::PublicStateCorrupt)?
            != s.registry_digest
        {
            return corrupt();
        }
        if let Some(time) = self.block_context.time {
            time.validate()?;
        }
        if s.tree_size != self.tree.len()
            || s.root != self.tree.root().map_err(tree_error)?.to_bytes()
            || s.height.checked_add(1) != Some(s.root_count)
            || s.genesis_leaves > s.tree_size
            || self.nam_genesis.is_empty()
            || self.nam_genesis.len() > MAX_GENESIS_BYTES
            || self.genesis_rights.len() > MAX_GENESIS_RIGHTS_BYTES
            || cec_nam::genesis_partition::state_digest(&self.genesis_rights)
                != s.genesis_rights_digest
            || s.fees > s.issued
            || self.block_context.height != s.height
            || self.block_context.engine_hash == Some([0; 32])
        {
            return corrupt();
        }
        for (index, expected) in [
            (SPENDS, s.spent_count),
            (APPLIED, s.applied_count),
            (COMMITMENTS, s.tree_size),
            (ROOTS, s.root_count),
            (PAYMENTS, s.applied_count),
            (COMMITMENT_MEMBERSHIP, s.tree_size),
        ] {
            if self.roots[index].count() != expected {
                return corrupt();
            }
        }
        if self.roots[FEES].count() > s.height {
            return corrupt();
        }
        if self.roots[MEMBERSHIP].count() == 0 || self.roots[MEMBERSHIP].count() > s.root_count {
            return corrupt();
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct PreparedPagedCheckpoint {
    resource_usage: cec_nam::fees::ResourceUsage,
    fee_rates: Vec<[u128; 2]>,
    context: Context,
    previous_hash: Id,
    input_hash: Id,
    entries: Arc<Vec<Vec<u8>>>,
    payments: Arc<Vec<VerifiedPayment>>,
    next: PagedStateDescriptor,
    staking: Option<Arc<crate::staking::State>>,
    native_authenticated: bool,
    validator_update: Option<Vec<crate::staking::Power>>,
    commitments: Arc<Vec<Id>>,
}
impl PreparedPagedCheckpoint {
    pub fn resource_usage(&self) -> cec_nam::fees::ResourceUsage {
        self.resource_usage
    }
    pub fn fee_rates(&self) -> &[[u128; 2]] {
        &self.fee_rates
    }
    pub fn staking(&self) -> Option<&crate::staking::State> {
        self.staking.as_deref()
    }
    pub fn native_authenticated(&self) -> bool {
        self.native_authenticated
    }
    pub fn native_block_input(&self) -> Result<Option<crate::NativeBlockInput>> {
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

    pub fn validator_update(&self) -> Option<Vec<crate::staking::Power>> {
        self.validator_update.clone()
    }

    pub fn block_context(&self) -> crate::BlockContext {
        self.next.block_context
    }
    pub fn context(&self) -> Context {
        self.context
    }
    pub fn previous_hash(&self) -> Id {
        self.previous_hash
    }
    pub fn input_hash(&self) -> Id {
        self.input_hash
    }
    pub fn height(&self) -> u64 {
        self.next.height()
    }
    pub fn state_hash(&self) -> Id {
        self.next.state_hash()
    }
    pub fn root(&self) -> Id {
        self.next.root()
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
    }
    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }
    pub fn commitments(&self) -> &[Id] {
        &self.commitments
    }
    pub fn descriptor(&self) -> &PagedStateDescriptor {
        &self.next
    }
}
#[derive(Clone, Copy, Default)]
pub struct PagedLedgerWork {
    pub index_rows_loaded: u64,
    pub index_encoded_bytes_loaded: u64,
}
pub struct PagedLedger {
    b08_snapshot_format: Option<B08SnapshotFormat>,
    directory: PathBuf,
    descriptor: Arc<NetworkDescriptor>,
    head: PagedStateDescriptor,
    staking: Option<Arc<crate::staking::State>>,
    evidence_verifier: Option<Arc<crate::evidence_verifier::EvidenceVerifier>>,
    stores: Vec<PageStore>,
    work: PagedLedgerWork,
    tree: PagedCommitmentTree,
    read_access: page_store::ReadAccess,
    previous_selected_tree_work: TreePageWork,
    selected_tree_work_unknown_attempts: u64,
    last_candidate_tree_work: Option<TreePageWork>,
    publication_budget: Option<page_store::PublicationBudget>,
}
impl PagedLedger {
    /// Fork an already-owning checked process-local selection. No descriptor is
    /// decoded from a caller and no persisted checkpoint supplies authority.
    pub(crate) fn fork_native(&self) -> Result<Self> {
        let mut fork = Self {
            b08_snapshot_format: self.b08_snapshot_format,
            directory: self.directory.clone(),
            descriptor: self.descriptor.clone(),
            head: self.head.clone(),
            staking: self.staking.clone(),
            evidence_verifier: self.evidence_verifier.clone(),
            stores: Self::stores(
                &self.directory,
                self.context(),
                self.head.genesis,
                self.read_access,
            )?,
            work: PagedLedgerWork::default(),
            tree: PagedCommitmentTree::open_observed_with_access(
                &self.directory.join("orchard"),
                &self.head.tree,
                8,
                MAX_PAGED_APPEND,
                false,
                self.read_access,
            )
            .map_err(tree_error)?,
            read_access: self.read_access,
            previous_selected_tree_work: TreePageWork::default(),
            selected_tree_work_unknown_attempts: 0,
            last_candidate_tree_work: None,
            publication_budget: self.publication_budget.clone(),
        };
        fork.set_publication_budget(self.publication_budget.clone());
        Ok(fork)
    }
    pub(crate) fn materialize_native(
        &self,
        ledger: &Ledger,
        entries: Vec<Vec<u8>>,
        evaluation: Evaluation,
    ) -> Result<crate::PreparedCheckpoint> {
        let delta = crate::CheckpointDelta {
            first_commitment_position: ledger.tree_size(),
            commitments: evaluation.effects.commitments.clone(),
            spends: evaluation
                .effects
                .spends
                .iter()
                .map(|(k, v)| (*k, *v))
                .collect(),
            applied: evaluation
                .effects
                .applied
                .iter()
                .map(|(k, v)| (*k, *v))
                .collect(),
            root_history_index: usize::try_from(self.head.summary.root_count)
                .map_err(|_| LedgerError::Arithmetic)?,
            root: [0; 32],
        };
        let mut index = ledger
            .state
            .native_index
            .clone()
            .ok_or(LedgerError::PublicStateCorrupt)?;
        index.check_head(ledger.height(), ledger.state_hash())?;
        index.apply(&evaluation.effects.payments, &evaluation.effects.spends)?;
        let mut fork = self.fork_native()?;
        let prepared = fork.materialize(evaluation, &entries)?;
        if prepared.native_authenticated || fork.staking.is_none() {
            fork.activate(&prepared)?;
        } else {
            // Proposal previews retain their unselected data but grant no
            // activation. Ledger::activate still requires genuine finality.
            let mut tree = PagedCommitmentTree::open_observed_with_access(
                &fork.directory.join("orchard"),
                &prepared.next.tree,
                8,
                MAX_PAGED_APPEND,
                false,
                fork.read_access,
            )
            .map_err(tree_error)?;
            tree.set_publication_budget(fork.publication_budget.clone());
            fork.tree = tree;
            fork.head = prepared.next.clone();
            fork.staking = prepared.staking.clone();
        }
        let mut next = ledger.state.clone();
        next.height = fork.height();
        next.staking = fork.staking.clone();
        next.registry = fork.registry()?;
        next.native_context = fork.head.native_context;
        next.history = fork.head.summary.history;
        next.hash = fork.state_hash();
        next.issued = fork.head.summary.issued;
        next.fees = fork.head.summary.fees;
        next.fee_digest = fork.head.summary.fee_digest;
        next.block_context = fork.block_context();
        next.native_summary = Some(fork.head.summary);
        index.select_next(fork.height(), fork.state_hash(), fork.block_context())?;
        next.native_index = Some(index);
        next.native_history = Some(Arc::new(std::sync::Mutex::new(fork)));
        let mut delta = delta;
        delta.root = prepared.root();
        Ok(crate::PreparedCheckpoint {
            resource_usage: prepared.resource_usage,
            fee_rates: prepared.fee_rates,
            context: prepared.context,
            previous_hash: prepared.previous_hash,
            input_hash: prepared.input_hash,
            entries: Arc::new(entries),
            payments: prepared.payments,
            delta: Arc::new(delta),
            next,
            staking_bytes: prepared.next.staking.map(Arc::new),
            native_authenticated: prepared.native_authenticated,
            validator_update: prepared.validator_update,
        })
    }
    pub(crate) fn visit_native_records(
        &mut self,
        visitor: &mut dyn FnMut(crate::PublicHistoryRecord) -> Result<()>,
    ) -> Result<()> {
        use crate::PublicHistoryRecord as R;
        self.visit(FEES, &mut |_, v| visitor(R::Fee(fee_decode(v)?)))?;
        self.visit(COMMITMENTS, &mut |k, v| {
            visitor(R::Commitment(
                u64::from_be_bytes(k.try_into().map_err(|_| LedgerError::PublicStateCorrupt)?),
                decode_id(v)?,
            ))
        })?;
        self.visit(SPENDS, &mut |k, v| {
            visitor(R::Spend(decode_id(k)?, decode_id(v)?))
        })?;
        self.visit(APPLIED, &mut |k, v| {
            let (h, i) = decode_position(v)?;
            visitor(R::Applied(decode_id(k)?, h, i))
        })?;
        self.visit(ROOTS, &mut |k, v| {
            visitor(R::Root(
                u64::from_be_bytes(k.try_into().map_err(|_| LedgerError::PublicStateCorrupt)?),
                decode_id(v)?,
            ))
        })?;
        Ok(())
    }
    /// Process-local verifier binding; persisted records carry no trust token.
    pub fn bind_evidence_verifier(
        &mut self,
        verifier: Arc<crate::evidence_verifier::EvidenceVerifier>,
    ) -> Result<()> {
        crate::check_evidence_verifier_binding(&self.descriptor, &verifier)?;
        self.evidence_verifier = Some(verifier);
        Ok(())
    }
    pub fn set_publication_budget(&mut self, budget: Option<page_store::PublicationBudget>) {
        for store in &mut self.stores {
            store.set_publication_budget(budget.clone());
        }
        self.tree.set_publication_budget(budget.clone());
        self.publication_budget = budget;
    }

    pub fn block_context(&self) -> crate::BlockContext {
        self.head.block_context
    }
    fn stores(
        directory: &Path,
        context: Context,
        genesis: Id,
        access: page_store::ReadAccess,
    ) -> Result<Vec<PageStore>> {
        Self::stores_observed(directory, context, genesis, false, access)
    }
    fn stores_observed(
        directory: &Path,
        context: Context,
        genesis: Id,
        observed: bool,
        access: page_store::ReadAccess,
    ) -> Result<Vec<PageStore>> {
        let pcontext = page_store::Context {
            network: context.network,
            config: context.config,
            profile: context.profile,
            genesis,
        };
        NAMES
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let mut seed = Vec::from(b"CEC-PUBLIC-INDEX-v1\0".as_slice());
                seed.extend(context.config);
                seed.extend(name.as_bytes());
                let store: Id = sha2::Sha256::digest(&seed).into();
                PageStore::open_observed_with_access(
                    &directory.join(name),
                    store,
                    pcontext,
                    name,
                    if (COMMITMENTS..=PAYMENTS).contains(&index) {
                        Coverage::DenseU64 { first: 0 }
                    } else {
                        Coverage::Sparse
                    },
                    observed,
                    access,
                )
                .map_err(storage)
            })
            .collect()
    }
    pub fn import_genesis(directory: &Path, ledger: &Ledger) -> Result<Self> {
        Self::rebuild_genesis(
            directory,
            ledger,
            false,
            None,
            None,
            page_store::ReadAccess::SharedReadOnly,
        )
    }
    /// Explicit cold bootstrap/repair from an independently initialized genuine
    /// genesis Ledger. Existing immutable pages are merely reusable data; no
    /// supplied descriptor, selected root, or retained checkpoint is admitted.
    /// All genesis tree/index bytes are recomputed through the fresh import path.
    pub fn import_genesis_reusing_objects(directory: &Path, ledger: &Ledger) -> Result<Self> {
        Self::import_genesis_reusing_objects_observed(directory, ledger, None)
    }
    /// Same recomputing import; opt-in timing never accepts a saved descriptor.
    pub fn import_genesis_reusing_objects_observed(
        directory: &Path,
        ledger: &Ledger,
        observation: Option<&mut GenesisImportObservation>,
    ) -> Result<Self> {
        Self::import_genesis_reusing_objects_observed_budgeted(directory, ledger, observation, None)
    }
    /// Required caller-supplied storage admission attaches before the first
    /// recomputed genesis object. It grants no validation or signing authority.
    pub fn import_genesis_reusing_objects_observed_budgeted(
        directory: &Path,
        ledger: &Ledger,
        observation: Option<&mut GenesisImportObservation>,
        publication: Option<page_store::PublicationBudget>,
    ) -> Result<Self> {
        Self::import_genesis_reusing_objects_observed_budgeted_with_access(
            directory,
            ledger,
            observation,
            publication,
            page_store::ReadAccess::SharedReadOnly,
        )
    }
    /// Explicit access applies before the first recomputed object publication.
    /// It changes only newly created file modes, never canonical ledger data.
    pub fn import_genesis_reusing_objects_observed_budgeted_with_access(
        directory: &Path,
        ledger: &Ledger,
        mut observation: Option<&mut GenesisImportObservation>,
        publication: Option<page_store::PublicationBudget>,
        access: page_store::ReadAccess,
    ) -> Result<Self> {
        if let Some(value) = observation.as_deref_mut() {
            value.begin();
        }
        let result = Self::rebuild_genesis(
            directory,
            ledger,
            true,
            observation.as_deref_mut(),
            publication,
            access,
        );
        if let Some(value) = observation {
            value.finish(&result);
        }
        result
    }
    fn rebuild_genesis(
        directory: &Path,
        ledger: &Ledger,
        reuse_objects: bool,
        mut observation: Option<&mut GenesisImportObservation>,
        publication: Option<page_store::PublicationBudget>,
        access: page_store::ReadAccess,
    ) -> Result<Self> {
        if ledger.height() != 0 {
            return Err(LedgerError::Height);
        }
        let observed = observation.is_some();
        let (mut stores, mut roots) =
            measure(&mut observation, Stage::IndexStoreInitialization, |_| {
                let stores = Self::stores_observed(
                    directory,
                    ledger.context(),
                    ledger.genesis_hash(),
                    observed,
                    access,
                )?;
                let roots: [Root; 8] = stores
                    .iter()
                    .map(PageStore::empty_root)
                    .collect::<Vec<_>>()
                    .try_into()
                    .map_err(|_| LedgerError::Arithmetic)?;
                Ok((stores, roots))
            })?;
        for store in &mut stores {
            store.set_publication_budget(publication.clone());
        }
        let (mut tree, leaves) = measure(
            &mut observation,
            Stage::TreeInitializationAndCommitmentCollection,
            |_| {
                let tree = if reuse_objects {
                    PagedCommitmentTree::rebuild_empty_reusing_objects_observed_with_access(
                        &directory.join("orchard"),
                        8,
                        MAX_PAGED_APPEND,
                        observed,
                        access,
                    )
                } else {
                    PagedCommitmentTree::create_observed_with_access(
                        &directory.join("orchard"),
                        8,
                        MAX_PAGED_APPEND,
                        observed,
                        access,
                    )
                }
                .map_err(tree_error)?;
                let leaves = ledger.commitments().iter().copied().collect::<Vec<_>>();
                Ok((tree, leaves))
            },
        )?;
        tree.set_publication_budget(publication.clone());
        measure(&mut observation, Stage::TreeAppendBuild, |_| {
            for chunk in leaves.chunks(MAX_PAGED_APPEND) {
                tree.append(chunk).map_err(tree_error)?;
            }
            Ok(())
        })?;
        measure(&mut observation, Stage::SpendIndex, |observation| {
            let changes = measure(observation, Stage::SpendChanges, |_| {
                Ok(ledger
                    .spends()
                    .iter()
                    .map(|(nf, id)| Change::Put(nf.to_vec(), id.to_vec()))
                    .collect::<Vec<_>>())
            })?;
            measure(observation, Stage::SpendApplication, |_| {
                Self::apply_chunks(&mut stores[SPENDS], &mut roots[SPENDS], changes)
            })
        })?;
        measure(&mut observation, Stage::CommitmentIndex, |observation| {
            let changes = measure(observation, Stage::CommitmentChanges, |_| {
                Ok(leaves
                    .iter()
                    .enumerate()
                    .map(|(i, cm)| Change::Put(key_u64(i as u64), cm.to_vec()))
                    .collect::<Vec<_>>())
            })?;
            measure(observation, Stage::CommitmentApplication, |_| {
                Self::apply_chunks(&mut stores[COMMITMENTS], &mut roots[COMMITMENTS], changes)
            })
        })?;
        Self::apply_chunks(
            &mut stores[COMMITMENT_MEMBERSHIP],
            &mut roots[COMMITMENT_MEMBERSHIP],
            leaves
                .iter()
                .map(|cm| Change::Put(cm.to_vec(), vec![1]))
                .collect(),
        )?;
        measure(&mut observation, Stage::RootIndexes, |observation| {
            measure(observation, Stage::RootHistoryApplication, |_| {
                Self::apply_chunks(
                    &mut stores[ROOTS],
                    &mut roots[ROOTS],
                    vec![Change::Put(key_u64(0), ledger.root().to_vec())],
                )
            })?;
            measure(observation, Stage::RootMembershipApplication, |_| {
                Self::apply_chunks(
                    &mut stores[MEMBERSHIP],
                    &mut roots[MEMBERSHIP],
                    vec![Change::Put(ledger.root().to_vec(), vec![1])],
                )
            })
        })?;
        measure(&mut observation, Stage::DescriptorSummaryValidation, |_| {
            let head = PagedStateDescriptor {
                operational_extension: ledger
                    .staking()
                    .filter(|s| s.height() > cec_core::pndr_swaps_s08_extension::ACTIVATION_HEIGHT)
                    .and_then(|s| {
                        s.operational_extension()
                            .map(|extension| extension.for_state_height(s.height()))
                    })
                    .cloned(),
                block_context: ledger.block_context(),
                native_genesis_sha: if ledger.descriptor().swaps_enabled()
                    || ledger.descriptor().dpos_s07_core()
                {
                    ledger.descriptor().native_genesis_sha()
                } else {
                    None
                },
                context: ledger.context(),
                genesis: ledger.genesis_hash(),
                nam_genesis: ledger.descriptor().nam_genesis().bytes().to_vec(),
                registry: ledger.registry().encode().map_err(LedgerError::Nam)?,
                staking: ledger
                    .staking()
                    .map(crate::staking::State::encode)
                    .transpose()
                    .map_err(LedgerError::Staking)?,
                native_context: ledger.state.native_context,
                genesis_rights: ledger.genesis_rights_bytes().to_vec(),
                summary: MemoryView { ledger }.summary(),
                tree: tree.descriptor(),
                roots,
            };
            head.check_shape()?;
            Ok(Self {
                b08_snapshot_format: None,
                directory: directory.to_path_buf(),
                descriptor: Arc::new(ledger.descriptor().clone()),
                head,
                staking: ledger.state.staking.clone(),
                evidence_verifier: ledger.evidence_verifier.clone(),
                stores,
                work: PagedLedgerWork::default(),
                tree,
                read_access: access,
                previous_selected_tree_work: TreePageWork::default(),
                selected_tree_work_unknown_attempts: 0,
                last_candidate_tree_work: None,
                publication_budget: publication,
            })
        })
    }
    /// Reopen only with independently authenticated complete current genesis.
    pub fn open_nam(
        directory: &Path,
        descriptor_bytes: &[u8],
        genesis_bytes: &[u8],
        trust: &crate::InitializationTrust,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        head: &PagedStateDescriptor,
    ) -> Result<Self> {
        let genesis = cec_nam::genesis::Genesis::authenticate(genesis_bytes, &trust.genesis)
            .map_err(|_| LedgerError::Genesis)?;
        let descriptor =
            NetworkDescriptor::parse_nam(descriptor_bytes, &genesis, artifacts, trust.descriptor)?;
        Self::open_selected(
            directory,
            descriptor,
            head,
            page_store::ReadAccess::SharedReadOnly,
            None,
        )
    }
    /// Explicit retained archive location; roots remain DATA until normal full
    /// replay and independent native/canonical anchors select them.
    pub fn open_nam_retained(
        directory: &Path,
        descriptor_bytes: &[u8],
        genesis_bytes: &[u8],
        trust: &crate::InitializationTrust,
        artifacts: Arc<cec_nam::proof::Artifacts>,
        head: &PagedStateDescriptor,
        retained_directory: &Path,
    ) -> Result<Self> {
        let genesis = cec_nam::genesis::Genesis::authenticate(genesis_bytes, &trust.genesis)
            .map_err(|_| LedgerError::Genesis)?;
        let descriptor =
            NetworkDescriptor::parse_nam(descriptor_bytes, &genesis, artifacts, trust.descriptor)?;
        Self::open_selected(
            directory,
            descriptor,
            head,
            page_store::ReadAccess::SharedReadOnly,
            Some(retained_directory),
        )
    }
    /// Native-bound reopening reuses the independently checked startup ledger.
    pub fn open_from_genesis(
        directory: &Path,
        genesis: &Ledger,
        head: &PagedStateDescriptor,
    ) -> Result<Self> {
        if genesis.height() != 0 {
            return Err(LedgerError::Genesis);
        }
        let mut opened = Self::open_selected(
            directory,
            genesis.descriptor().clone(),
            head,
            page_store::ReadAccess::SharedReadOnly,
            genesis.staking().and_then(|s| s.retained_directory()),
        )?;
        opened.evidence_verifier = genesis.evidence_verifier.clone();
        Ok(opened)
    }
    fn open_selected(
        directory: &Path,
        descriptor: NetworkDescriptor,
        head: &PagedStateDescriptor,
        access: page_store::ReadAccess,
        retained_directory: Option<&Path>,
    ) -> Result<Self> {
        head.check_shape()?;
        if descriptor.dpos_b10_retained_local() != retained_directory.is_some() {
            return Err(LedgerError::Descriptor);
        }
        let native_bound = descriptor.swaps_enabled() || descriptor.dpos_s07_core();
        if (native_bound && descriptor.native_genesis_sha().is_none())
            || head.native_genesis_sha
                != if native_bound {
                    descriptor.native_genesis_sha()
                } else {
                    None
                }
            || descriptor.network_id() != head.context.network
            || descriptor.profile_id() != head.context.profile
        {
            return corrupt();
        }
        let genesis = descriptor.nam_genesis();
        let registry = cec_nam::registry::Registry::decode(&head.registry)
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        if registry.context() != genesis.registry().context()
            || registry.admission_key() != genesis.registry().admission_key()
            || if descriptor.dpos_enabled() {
                registry.native().precision != genesis.registry().native().precision
                    || registry.native().genesis_issued
                        != genesis.registry().native().genesis_issued
                    || registry.native().eligible_rewards
                        != head.height().min(cec_nam::supply::ELIGIBLE_BLOCKS)
            } else {
                registry.native() != genesis.registry().native()
            }
        {
            return corrupt();
        }
        if genesis.bytes() != head.nam_genesis
            || genesis.partition().state_bytes() != head.genesis_rights
            || genesis.partition().state_digest() != head.summary.genesis_rights_digest
            || genesis.context().genesis != head.genesis
            || head.summary.issued
                != registry.native().genesis_issued + registry.native().future_issued
            || head.summary.genesis_leaves != genesis.commitments().len() as u64
            || descriptor.configuration_id() != head.context.config
            || head.roots[FEES].count() != head.height()
            || (head.height() > 0 && head.block_context.engine_hash.is_none())
        {
            return corrupt();
        }
        if descriptor.dpos_enabled() != head.staking.is_some() {
            return corrupt();
        }
        let staking = if let Some(bytes) = &head.staking {
            let trust = cec_nam::genesis::Trust {
                artifact: genesis.artifact_identity(),
                proof: genesis.context().proof,
                policy: genesis.context().policy,
            };
            let config = descriptor.staking_config().ok_or(LedgerError::Descriptor)?;
            let state = if let Some(path) = retained_directory {
                crate::staking::State::decode_retained(
                    genesis,
                    &trust,
                    config,
                    bytes,
                    path,
                    crate::staking::State::retained_page_context(genesis, config),
                )
            } else {
                crate::staking::State::decode(genesis, &trust, config, bytes)
            }
            .map_err(LedgerError::Staking)?;
            descriptor.check_rotation_state(&state)?;
            descriptor.check_emergency_removal_state(&state)?;
            descriptor.check_rotation_removal_state(&state)?;
            if state
                .retirement_receipt()
                .is_some_and(|r| r.request.context != descriptor.retirement_context(&state))
            {
                return corrupt();
            }
            if state.height() != head.height()
                || state.funded_subsidy_atoms() != registry.native().future_issued
                || head.height() > 0
                    && (head.block_context.time.is_none_or(|t| {
                        t.seconds as u64 != state.seconds() || t.nanos != state.nanos()
                    }) || head.native_context
                        != Some(
                            state
                                .finalized_native_input(head.height())
                                .map_err(LedgerError::Staking)?
                                .identity()?,
                        ))
            {
                return corrupt();
            }
            Some(Arc::new(state))
        } else {
            None
        };
        let mut canonical = state_view::canonical_state_hash(
            head.context,
            head.summary,
            head.height(),
            head.root(),
            head.tree_size(),
            head.summary.spent_count,
            head.summary.history,
            head.summary.fees,
            head.summary.fee_digest,
        )?;
        canonical = crate::staking_hash(
            canonical,
            staking.as_deref(),
            head.block_context,
            head.native_context,
        )?;
        if canonical != head.state_hash() {
            return corrupt();
        }
        let stores = Self::stores(directory, head.context, head.genesis, access)?;
        let tree = PagedCommitmentTree::open_observed_with_access(
            &directory.join("orchard"),
            &head.tree,
            8,
            MAX_PAGED_APPEND,
            false,
            access,
        )
        .map_err(tree_error)?;
        let mut ledger = Self {
            b08_snapshot_format: None,
            directory: directory.to_path_buf(),
            descriptor: Arc::new(descriptor),
            head: head.clone(),
            staking,
            evidence_verifier: None,
            stores,
            work: PagedLedgerWork::default(),
            tree,
            read_access: access,
            previous_selected_tree_work: TreePageWork::default(),
            selected_tree_work_unknown_attempts: 0,
            last_candidate_tree_work: None,
            publication_budget: None,
        };
        // Each root's identity/context/namespace is checked without a historical
        // scan. Dense coverage and accessed records remain fallible on demand.
        for index in 0..NAMES.len() {
            ledger.stores[index]
                .page(&ledger.head.roots[index], &[], None, 1)
                .map_err(storage)?;
        }
        if let Some(block) = head.block_context.engine_hash {
            let holding = ledger
                .fee_holding(&block)?
                .ok_or(LedgerError::PublicStateCorrupt)?;
            if holding.height != head.height() {
                return corrupt();
            }
        }
        if !ledger.accepted_root(&head.root())? {
            return corrupt();
        }
        Ok(ledger)
    }
    fn apply_chunks(store: &mut PageStore, root: &mut Root, changes: Vec<Change>) -> Result<()> {
        for chunk in changes.chunks(64) {
            *root = store
                .apply(root, chunk, Budget::default())
                .map_err(storage)?;
        }
        Ok(())
    }
    pub fn context(&self) -> Context {
        self.head.context
    }
    pub fn height(&self) -> u64 {
        self.head.height()
    }
    pub fn state_hash(&self) -> Id {
        self.head.state_hash()
    }
    pub fn root(&self) -> Id {
        self.head.root()
    }
    pub fn tree_size(&self) -> u64 {
        self.head.tree_size()
    }
    pub fn descriptor(&self) -> PagedStateDescriptor {
        self.head.clone()
    }
    pub fn network_descriptor(&self) -> &NetworkDescriptor {
        &self.descriptor
    }
    pub fn public_root_descriptor(&self) -> Result<Vec<u8>> {
        match self.b08_snapshot_format {
            Some(format) => self.head.encode_b08(format),
            None => self.head.encode(),
        }
    }
    pub fn work(&self) -> PagedLedgerWork {
        self.work
    }
    pub fn index_work(&self) -> Vec<page_store::Work> {
        self.stores.iter().map(PageStore::work).collect()
    }
    /// Per-handle opt-in import aggregates, sampled before verification/reopen.
    pub fn index_observations(&self) -> Vec<Option<page_store::PageStoreObservation>> {
        self.stores.iter().map(PageStore::observation).collect()
    }
    pub fn tree_observation(&self) -> Option<cec_crypto::tree_pages::TreePageObservation> {
        self.tree.observation()
    }
    pub fn tree_work(&self) -> Result<TreePageWork> {
        add_tree_work(self.previous_selected_tree_work, self.tree.work())
    }
    pub fn selected_tree_work_unknown_attempts(&self) -> u64 {
        self.selected_tree_work_unknown_attempts
    }
    /// Last preparation attempt's actual tree work, not a cumulative lifetime
    /// total. None means a failed open may have performed uninstrumented disk
    /// work. The observer accumulates each reported attempt and retains unknowns.
    pub fn last_candidate_tree_work(&self) -> Option<TreePageWork> {
        self.last_candidate_tree_work
    }
    pub fn nam_witness(&mut self, position: u64) -> Result<cec_nam::proof::Membership> {
        self.tree.nam_witness(position).map_err(tree_error)
    }
    pub fn collected_fees(&self) -> u128 {
        self.head.summary.fees
    }
    pub fn genesis_rights_bytes(&self) -> &[u8] {
        &self.head.genesis_rights
    }
    pub fn genesis_rights_digest(&self) -> Id {
        self.head.summary.genesis_rights_digest
    }
    pub fn fee_holding(&mut self, block: &Id) -> Result<Option<crate::FeeHolding>> {
        StateView::fee_holding(self, block)
    }
    pub fn arm_operational_extension(
        &mut self,
        extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    ) -> Result<()> {
        use sha2::{Digest, Sha256};
        let descriptor_sha: Id = Sha256::digest(self.descriptor.bytes()).into();
        if descriptor_sha != extension.original_context().descriptor_sha256
            || crate::descriptor_digest(self.descriptor.bytes())
                != extension.original_context().descriptor_identity
            || self.height() != extension.anchor().height
            || self.state_hash() != extension.anchor().state_hash
            || !extension.matches_context(
                self.context().network,
                self.context().config,
                self.context().profile,
                self.head.genesis,
            )
            || self.head.native_genesis_sha != Some(extension.engine_genesis_sha256())
        {
            return corrupt();
        }
        Arc::make_mut(
            self.staking
                .as_mut()
                .ok_or(LedgerError::PublicStateCorrupt)?,
        )
        .arm_operational_extension(extension)
        .map_err(LedgerError::Staking)
    }
    pub fn staking(&self) -> Option<&crate::staking::State> {
        self.staking.as_deref()
    }
    pub fn cec_roster_at(&self, height: u64) -> Result<cec_core::certificate::Roster> {
        crate::cec_roster(&self.descriptor, self.staking.as_deref(), height)
    }

    pub fn registry(&self) -> Result<cec_nam::registry::Registry> {
        cec_nam::registry::Registry::decode(&self.head.registry)
            .map_err(|_| LedgerError::PublicStateCorrupt)
    }
    pub fn nam_genesis(&self) -> &cec_nam::genesis::Genesis {
        self.descriptor.nam_genesis()
    }
    pub fn witness(&mut self, position: u64) -> Result<cec_crypto::MerklePath> {
        self.tree.witness(position).map_err(tree_error)
    }
    pub fn validate_checkpoint_entry(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<state_view::CheckedEntry> {
        let d = self.descriptor.clone();
        let c = self.context();
        Evaluator::new(self, &d, c).validate_checkpoint_entry(crypto, raw)
    }
    pub fn prepare(
        &mut self,
        crypto: &NativeCrypto,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Result<PreparedPagedCheckpoint> {
        self.prepare_with_context(crypto, crate::BlockContext::legacy(height), entries)
    }
    pub fn prepare_with_context(
        &mut self,
        crypto: &NativeCrypto,
        block: crate::BlockContext,
        entries: &[Vec<u8>],
    ) -> Result<PreparedPagedCheckpoint> {
        let height = block.height;
        // No tree operations precede evaluation. A failed open has unknown
        // partial disk work, represented as None rather than a prior attempt.
        self.last_candidate_tree_work = Some(TreePageWork::default());
        let descriptor = self.descriptor.clone();
        let context = self.context();
        let evaluation = Evaluator::new(self, &descriptor, context)
            .with_block_context(block)
            .evaluate(crypto, height, entries)?;
        self.materialize(evaluation, entries)
    }
    pub fn prepare_with_native_context(
        &mut self,
        crypto: &NativeCrypto,
        block: crate::BlockContext,
        entries: &[Vec<u8>],
        native: &crate::NativeBlockInput,
    ) -> Result<PreparedPagedCheckpoint> {
        self.last_candidate_tree_work = Some(TreePageWork::default());
        let descriptor = self.descriptor.clone();
        let context = self.context();
        let checked = crate::verify_native_evidence(
            &descriptor,
            self.evidence_verifier.as_deref(),
            context,
            self.state_hash(),
            block,
            native,
            self.staking(),
        )?;
        let evaluation = Evaluator::new(self, &descriptor, context)
            .with_block_context(block)
            .with_native_context(native)
            .with_checked_evidence(checked)
            .evaluate(crypto, block.height, entries)?;
        self.materialize(evaluation, entries)
    }
    fn materialize(
        &mut self,
        evaluation: Evaluation,
        entries: &[Vec<u8>],
    ) -> Result<PreparedPagedCheckpoint> {
        let base = self.head.summary;
        let mut effects = evaluation.effects;
        let mut next = self.head.clone();
        let staking = effects
            .staking
            .take()
            .map(Arc::new)
            .or_else(|| self.staking.clone());
        // The prepared state is unchanged between its canonical bytes and hash.
        // Reuse one checked encoding, as memory materialization does.
        let checked_staking = staking
            .as_deref()
            .map(crate::staking::State::encode_with_hash)
            .transpose()
            .map_err(LedgerError::Staking)?;
        let checked_staking_hash = checked_staking.as_ref().map(|(_, hash)| *hash);
        next.staking = checked_staking.map(|(bytes, _)| bytes);
        next.operational_extension = staking
            .as_ref()
            .filter(|s| s.height() > cec_core::pndr_swaps_s08_extension::ACTIVATION_HEIGHT)
            .and_then(|s| {
                s.operational_extension()
                    .map(|extension| extension.for_state_height(s.height()))
            })
            .cloned();
        next.native_context = evaluation.native_context.or(next.native_context);
        if let Some(registry) = &effects.registry {
            next.registry = registry.encode().map_err(LedgerError::Nam)?;
        }
        let registry_digest = cec_nam::registry::Registry::decode(&next.registry)
            .map_err(LedgerError::Nam)?
            .digest()
            .map_err(LedgerError::Nam)?;
        next.block_context = evaluation.block_context;
        let next_payment_count = base
            .applied_count
            .checked_add(
                u64::try_from(effects.payments.len()).map_err(|_| LedgerError::Arithmetic)?,
            )
            .ok_or(LedgerError::Arithmetic)?;
        self.last_candidate_tree_work = None;
        let mut tree = PagedCommitmentTree::open_observed_with_access(
            &self.directory.join("orchard"),
            &self.head.tree,
            8,
            MAX_PAGED_APPEND,
            false,
            self.read_access,
        )
        .map_err(tree_error)?;
        tree.set_publication_budget(self.publication_budget.clone());
        // Chunk within one unselected checkpoint. No intermediate root is
        // published to root history, metadata, or the protected joint head.
        self.last_candidate_tree_work = Some(tree.work());
        for chunk in effects.commitments.chunks(MAX_PAGED_APPEND) {
            let result = tree.append(chunk);
            self.last_candidate_tree_work = Some(tree.work());
            result.map_err(tree_error)?;
        }
        next.tree = tree.descriptor();
        let root_result = tree.root();
        self.last_candidate_tree_work = Some(tree.work());
        let root = root_result.map_err(tree_error)?.to_bytes();
        for (index, changes) in [
            (
                SPENDS,
                effects
                    .spends
                    .iter()
                    .map(|(k, v)| Change::Put(k.to_vec(), v.to_vec()))
                    .collect::<Vec<_>>(),
            ),
            (
                APPLIED,
                effects
                    .applied
                    .iter()
                    .map(|(k, (h, i))| Change::Put(k.to_vec(), position(*h, *i)))
                    .collect(),
            ),
            (
                COMMITMENTS,
                effects
                    .commitments
                    .iter()
                    .enumerate()
                    .map(|(i, v)| Change::Put(key_u64(base.tree_size + i as u64), v.to_vec()))
                    .collect(),
            ),
            (
                COMMITMENT_MEMBERSHIP,
                effects
                    .commitments
                    .iter()
                    .map(|cm| Change::Put(cm.to_vec(), vec![1]))
                    .collect(),
            ),
            (
                ROOTS,
                vec![Change::Put(key_u64(base.root_count), root.to_vec())],
            ),
        ] {
            Self::apply_chunks(&mut self.stores[index], &mut next.roots[index], changes)?;
        }
        if !self.accepted_root(&root)? {
            Self::apply_chunks(
                &mut self.stores[MEMBERSHIP],
                &mut next.roots[MEMBERSHIP],
                vec![Change::Put(root.to_vec(), vec![1])],
            )?;
        }
        if let Some(holding) = &effects.fee_holding {
            Self::apply_chunks(
                &mut self.stores[FEES],
                &mut next.roots[FEES],
                vec![Change::Put(holding.block.to_vec(), fee_encode(holding)?)],
            )?;
        }
        let changes = effects
            .payments
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Ok(Change::Put(
                    key_u64(base.applied_count + i as u64),
                    payment_row::encode(
                        evaluation.height,
                        u32::try_from(i).map_err(|_| LedgerError::Arithmetic)?,
                        effects.payment_positions[i],
                        p,
                    )?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        Self::apply_chunks(
            &mut self.stores[PAYMENTS],
            &mut next.roots[PAYMENTS],
            changes,
        )?;
        next.summary = StateSummary {
            height: evaluation.height,
            tree_size: tree.len(),
            root,
            history: evaluation.history,
            state_hash: [0; 32],
            registry_digest,
            issued: effects
                .registry
                .as_ref()
                .map(|r| r.native().genesis_issued + r.native().future_issued)
                .unwrap_or(base.issued),
            fees: effects.fees,
            fee_digest: effects.fee_digest,
            spent_count: next.roots[SPENDS].count(),
            applied_count: next_payment_count,
            root_count: base
                .root_count
                .checked_add(1)
                .ok_or(LedgerError::Arithmetic)?,
            ..base
        };
        next.summary.state_hash = state_view::canonical_state_hash(
            self.context(),
            StateSummary {
                registry_digest,
                issued: next.summary.issued,
                ..base
            },
            evaluation.height,
            root,
            tree.len(),
            next.summary.spent_count,
            evaluation.history,
            effects.fees,
            effects.fee_digest,
        )?;
        if evaluation.native_authenticated || staking.is_none() {
            next.summary.state_hash = crate::staking_hash_checked(
                next.summary.state_hash,
                checked_staking_hash,
                next.block_context,
                next.native_context,
            )?;
        }
        next.check_shape()?;
        Ok(PreparedPagedCheckpoint {
            resource_usage: evaluation.resource_usage,
            fee_rates: evaluation.fee_rates,
            context: self.context(),
            previous_hash: self.state_hash(),
            input_hash: evaluation.input_hash,
            entries: Arc::new(entries.to_vec()),
            payments: Arc::new(effects.payments),
            next,
            staking,
            native_authenticated: evaluation.native_authenticated,
            validator_update: evaluation.validator_update,
            commitments: Arc::new(effects.commitments),
        })
    }
    pub fn activate(&mut self, prepared: &PreparedPagedCheckpoint) -> Result<()> {
        if self.staking.is_some() && !prepared.native_authenticated {
            return Err(LedgerError::Height);
        }
        if prepared.context() != self.context()
            || prepared.previous_hash() != self.state_hash()
            || self.height().checked_add(1) != Some(prepared.height())
        {
            return Err(LedgerError::Height);
        }
        let block = prepared
            .next
            .block_context
            .engine_hash
            .filter(|block| *block != [0; 32])
            .ok_or(cec_core::Error::InvalidState)?;
        if prepared.next.roots[FEES].count() != prepared.height() {
            return corrupt();
        }
        let raw = self.stores[FEES]
            .get(&prepared.next.roots[FEES], &block)
            .map_err(storage)?
            .ok_or(LedgerError::PublicStateCorrupt)?;
        let holding = fee_decode(&raw)?;
        if holding.height != prepared.height() || holding.block != block {
            return corrupt();
        }
        let previous_work = self.tree_work()?;
        let opened = PagedCommitmentTree::open_observed_with_access(
            &self.directory.join("orchard"),
            &prepared.next.tree,
            8,
            MAX_PAGED_APPEND,
            false,
            self.read_access,
        );
        let mut tree = match opened {
            Ok(tree) => tree,
            Err(error) => {
                self.selected_tree_work_unknown_attempts = self
                    .selected_tree_work_unknown_attempts
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
                return Err(tree_error(error));
            }
        };
        tree.set_publication_budget(self.publication_budget.clone());
        // Successful selected opens and queries accumulate across checkpoints;
        // candidate append work is a separate trace and is never added here.
        add_tree_work(previous_work, tree.work())?;
        self.previous_selected_tree_work = previous_work;
        self.tree = tree;
        self.head = prepared.next.clone();
        self.staking = prepared.staking.clone();
        Ok(())
    }
    fn lookup(&mut self, index: usize, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.stores[index]
            .get(&self.head.roots[index], key)
            .map_err(storage)
    }
    fn visit(
        &mut self,
        index: usize,
        visitor: &mut dyn FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()> {
        let root = self.head.roots[index].clone();
        let mut cursor: Option<Cursor> = None;
        let mut seen = 0u64;
        loop {
            let page = self.stores[index]
                .page(&root, &[], cursor.as_ref(), 64)
                .map_err(storage)?;
            for (key, value) in &page.rows {
                seen = seen.checked_add(1).ok_or(LedgerError::Arithmetic)?;
                self.work.index_rows_loaded = self
                    .work
                    .index_rows_loaded
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
                self.work.index_encoded_bytes_loaded = self
                    .work
                    .index_encoded_bytes_loaded
                    .checked_add((key.len() + value.len()) as u64)
                    .ok_or(LedgerError::Arithmetic)?;
                visitor(key, value)?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if seen != root.count() {
            return corrupt();
        }
        Ok(())
    }
    /// Explicit bounded offline storage audit. This walks every selected index
    /// object and tree witness; it grants no authenticated-history capability
    /// and does not replace common monetary replay. The caller supplies a finite
    /// row budget before any traversal.
    #[cfg(feature = "pndr-ledger-candidate")]
    pub fn audit_public_storage(&mut self, max_rows: u64) -> Result<()> {
        let rows = self
            .head
            .roots
            .iter()
            .try_fold(self.tree_size(), |sum, root| {
                sum.checked_add(root.count()).ok_or(LedgerError::Arithmetic)
            })?;
        if rows > max_rows {
            return Err(LedgerError::ResourceLimit);
        }
        for index in 0..NAMES.len() {
            self.visit(index, &mut |_, _| Ok(()))?;
        }
        for position in 0..self.tree_size() {
            self.witness(position)?;
        }
        for index in 0..self.head.summary.applied_count {
            self.payment(index)?;
        }
        for index in 0..self.head.summary.root_count {
            let root = self.root_at(index)?;
            if !self.accepted_root(&root)? {
                return corrupt();
            }
        }
        Ok(())
    }
    pub fn payment(&mut self, index: u64) -> Result<PublicPaymentRow> {
        if index >= self.head.summary.applied_count {
            return Err(LedgerError::Height);
        }
        let raw = self
            .lookup(PAYMENTS, &key_u64(index))?
            .ok_or(LedgerError::PublicStateCorrupt)?;
        let row = payment_row::decode(&raw, &self.descriptor)?;
        if row.height == 0
            || row.height > self.height()
            || row.first_position < self.head.summary.genesis_leaves
            || row.first_position > self.tree_size()
            || row
                .output_positions
                .last()
                .is_some_and(|last| *last >= self.tree_size())
            || self.applied(&row.tx)? != Some((row.height, row.index))
        {
            return corrupt();
        }
        let candidate = cec_nam::operation::Candidate::decode(&row.payment)
            .map_err(|_| LedgerError::PublicStateCorrupt)?;
        for (position, commitment) in row.output_positions.iter().zip(&candidate.body.outputs) {
            if self.commitment(*position)? != commitment.bytes() {
                return corrupt();
            }
        }
        Ok(row)
    }
    pub fn commitment(&mut self, position: u64) -> Result<Id> {
        if position >= self.tree_size() {
            return Err(LedgerError::Height);
        }
        decode_id(
            &self
                .lookup(COMMITMENTS, &key_u64(position))?
                .ok_or(LedgerError::PublicStateCorrupt)?,
        )
    }
    pub fn root_at(&mut self, index: u64) -> Result<Id> {
        if index >= self.head.summary.root_count {
            return Err(LedgerError::Height);
        }
        decode_id(
            &self
                .lookup(ROOTS, &key_u64(index))?
                .ok_or(LedgerError::PublicStateCorrupt)?,
        )
    }
}
impl StateView for PagedLedger {
    fn staking(&self) -> Option<&crate::staking::State> {
        self.staking.as_deref()
    }

    fn registry(&mut self) -> Result<cec_nam::registry::Registry> {
        cec_nam::registry::Registry::decode(&self.head.registry)
            .map_err(|_| LedgerError::PublicStateCorrupt)
    }
    fn fee_holding(&mut self, block: &Id) -> Result<Option<crate::FeeHolding>> {
        let holding = self
            .lookup(FEES, block)?
            .map(|raw| fee_decode(&raw))
            .transpose()?;
        if holding
            .as_ref()
            .is_some_and(|holding| holding.block != *block || holding.height > self.height())
        {
            return corrupt();
        }
        Ok(holding)
    }
    fn commitment_exists(&mut self, cm: &Id) -> Result<bool> {
        match self.lookup(COMMITMENT_MEMBERSHIP, cm)? {
            None => Ok(false),
            Some(value) if value == [1] => Ok(true),
            Some(_) => corrupt(),
        }
    }
    fn genesis_hash(&self) -> Id {
        self.head.genesis
    }
    fn native_context_identity(&self) -> Option<Id> {
        self.head.native_context
    }
    fn block_context(&self) -> crate::BlockContext {
        self.head.block_context
    }
    fn summary(&self) -> StateSummary {
        self.head.summary
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        self.lookup(SPENDS, nf)?.map(|v| decode_id(&v)).transpose()
    }
    fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        self.lookup(APPLIED, id)?
            .map(|v| decode_position(&v))
            .transpose()
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        match self.lookup(MEMBERSHIP, root)? {
            None => Ok(false),
            Some(v) if v == [1] => Ok(true),
            Some(_) => corrupt(),
        }
    }
}
use sha2::Digest;

fn add_tree_work(mut total: TreePageWork, next: TreePageWork) -> Result<TreePageWork> {
    total.publication_reuses = total
        .publication_reuses
        .checked_add(next.publication_reuses)
        .ok_or(LedgerError::Arithmetic)?;
    total.file_flush_attempts = total
        .file_flush_attempts
        .checked_add(next.file_flush_attempts)
        .ok_or(LedgerError::Arithmetic)?;
    total.file_flushes = total
        .file_flushes
        .checked_add(next.file_flushes)
        .ok_or(LedgerError::Arithmetic)?;
    total.pages_read = total
        .pages_read
        .checked_add(next.pages_read)
        .ok_or(LedgerError::Arithmetic)?;
    total.bytes_read = total
        .bytes_read
        .checked_add(next.bytes_read)
        .ok_or(LedgerError::Arithmetic)?;
    total.pages_written = total
        .pages_written
        .checked_add(next.pages_written)
        .ok_or(LedgerError::Arithmetic)?;
    total.bytes_written = total
        .bytes_written
        .checked_add(next.bytes_written)
        .ok_or(LedgerError::Arithmetic)?;
    total.object_hash_calls = total
        .object_hash_calls
        .checked_add(next.object_hash_calls)
        .ok_or(LedgerError::Arithmetic)?;
    total.orchard_hash_calls = total
        .orchard_hash_calls
        .checked_add(next.orchard_hash_calls)
        .ok_or(LedgerError::Arithmetic)?;
    total.cache_hits = total
        .cache_hits
        .checked_add(next.cache_hits)
        .ok_or(LedgerError::Arithmetic)?;
    total.cache_misses = total
        .cache_misses
        .checked_add(next.cache_misses)
        .ok_or(LedgerError::Arithmetic)?;
    total.cache_evictions = total
        .cache_evictions
        .checked_add(next.cache_evictions)
        .ok_or(LedgerError::Arithmetic)?;
    total.synchronous_flushes = total
        .synchronous_flushes
        .checked_add(next.synchronous_flushes)
        .ok_or(LedgerError::Arithmetic)?;
    total.directory_flush_attempts = total
        .directory_flush_attempts
        .checked_add(next.directory_flush_attempts)
        .ok_or(LedgerError::Arithmetic)?;
    total.directory_flushes = total
        .directory_flushes
        .checked_add(next.directory_flushes)
        .ok_or(LedgerError::Arithmetic)?;
    total.witnesses = total
        .witnesses
        .checked_add(next.witnesses)
        .ok_or(LedgerError::Arithmetic)?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fee_holding_codec_requires_complete_attribution() {
        let holding = crate::FeeHolding {
            height: 8,
            block: [9; 32],
            amount: 17,
        };
        let encoded = fee_encode(&holding).unwrap();
        let restored = fee_decode(&encoded).unwrap();
        assert_eq!(
            (restored.height, restored.block, restored.amount),
            (8, [9; 32], 17)
        );
        for end in 0..encoded.len() {
            assert!(fee_decode(&encoded[..end]).is_err());
        }
        let mut invalid = encoded.clone();
        invalid[..8].fill(0);
        assert!(fee_decode(&invalid).is_err());
        let mut invalid = encoded;
        invalid[8..40].fill(0);
        assert!(fee_decode(&invalid).is_err());
    }
}
