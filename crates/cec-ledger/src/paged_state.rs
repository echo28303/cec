//! Paged complete PUBLIC ledger state. Selected descriptors are DATA, not
//! independently authenticated native history. Only the observer's protected
//! joint head may supply this state to a wallet's verified replay capability.
use crate::genesis_import_observation::{GenesisImportObservation, Stage, measure};
use crate::page_store::{self, Budget, Change, Coverage, Cursor, PageStore, Root};
use crate::state_view::{
    self, Evaluation, Evaluator, MemoryView, SealData, StateSummary, StateView,
};
use crate::{
    Context, Id, Ledger, LedgerError, NativeCrypto, NetworkDescriptor, Result, VerifiedPayment,
};
use cec_core::{cj, recovery_v2::Disposition};
use cec_crypto::tree_pages::{
    MAX_PAGED_APPEND, PagedCommitmentTree, TreePageDescriptor, TreePageWork,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const NAMES: [&str; 12] = [
    "spends",
    "applied",
    "sealed",
    "seals",
    "controls",
    "root_membership",
    "commitments",
    "root_history",
    "payments",
    "seal_payments",
    "unresolved_seals_by_nf",
    "unresolved_seals",
];
const SPENDS: usize = 0;
const APPLIED: usize = 1;
const SEALED: usize = 2;
const SEALS: usize = 3;
const CONTROLS: usize = 4;
const MEMBERSHIP: usize = 5;
const COMMITMENTS: usize = 6;
const ROOTS: usize = 7;
const PAYMENTS: usize = 8;
const SEALPAYMENTS: usize = 9;
const UNRESOLVED_BY_NF: usize = 10;
const UNRESOLVED: usize = 11;
pub const MAX_UNRESOLVED_SEAL_ROWS: usize = 16;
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
fn seal_encode(s: &SealData) -> Result<Vec<u8>> {
    encode(
        &json!({"schema":"cec-public-seal-v1","seal_id":hex::encode(s.seal_id),"recovery_id":hex::encode(s.recovery_id),"scope":s.scope.map(hex::encode),"first_height":s.first_height,"resolve_applied":s.resolve_applied,"disposition":s.disposition.map(|d|d as u8),"selected":s.selected.iter().map(hex::encode).collect::<Vec<_>>() }),
    )
}
fn seal_decode(raw: &[u8]) -> Result<SealData> {
    let v = decode(raw, 1024 * 1024)?;
    fields(
        &v,
        &[
            "schema",
            "seal_id",
            "recovery_id",
            "scope",
            "first_height",
            "resolve_applied",
            "disposition",
            "selected",
        ],
    )?;
    if v["schema"] != "cec-public-seal-v1" {
        return corrupt();
    }
    let scope = v["scope"]
        .as_array()
        .ok_or(LedgerError::PublicStateCorrupt)?;
    if scope.len() != 2 {
        return corrupt();
    }
    let scope = [id(&scope[0])?, id(&scope[1])?];
    if scope[0] >= scope[1] {
        return corrupt();
    }
    let first_height = number(&v["first_height"])?;
    if first_height == 0 {
        return corrupt();
    }
    let resolve_applied = v["resolve_applied"]
        .as_bool()
        .ok_or(LedgerError::PublicStateCorrupt)?;
    let disposition = if v["disposition"].is_null() {
        None
    } else {
        Some(
            Disposition::try_from(
                u8::try_from(number(&v["disposition"])?)
                    .map_err(|_| LedgerError::PublicStateCorrupt)?,
            )
            .map_err(|_| LedgerError::PublicStateCorrupt)?,
        )
    };
    let selected = v["selected"]
        .as_array()
        .ok_or(LedgerError::PublicStateCorrupt)?;
    if selected.len() > 2 {
        return corrupt();
    }
    let selected = selected.iter().map(id).collect::<Result<Vec<_>>>()?;
    if selected.windows(2).any(|p| p[0] >= p[1])
        || resolve_applied != disposition.is_some()
        || (!resolve_applied && !selected.is_empty())
    {
        return corrupt();
    }
    Ok(SealData {
        seal_id: id(&v["seal_id"])?,
        payment: Vec::new(),
        recovery_id: id(&v["recovery_id"])?,
        scope,
        first_height,
        resolve_applied,
        disposition,
        selected,
    })
}
/// Raw verified-at-commit proof bytes are retained for bounded recipient scans.
/// Reading this row returns DATA and requires genuine verification before reuse.
pub struct PublicPaymentRow {
    pub height: u64,
    pub index: u32,
    pub first_position: u64,
    pub tx: Id,
    pub payment: Vec<u8>,
}
/// Rooted current-index DATA. `next` is the exclusive last Seal ID when more
/// rows remain; it never authenticates a head or a monetary outcome by itself.
pub struct PublicSwapReleaseRow {
    pub height: u64,
    pub index: u32,
    pub first_position: u64,
    pub lock: Vec<u8>,
    pub branch: cec_crypto::swap::SwapBranch,
    pub lock_id: Id,
    pub seal_id: Id,
}
pub struct UnresolvedSealPage {
    pub rows: Vec<Id>,
    pub next: Option<Id>,
}
fn unresolved_nf_key(nf: &Id, seal: &Id) -> Vec<u8> {
    [nf.as_slice(), seal.as_slice()].concat()
}
mod payment_row;

#[derive(Clone, Copy)]
enum PaymentWritePolicy {
    NormalLazy,
    ReconstructTargetLayout(Option<u64>),
}
impl PaymentWritePolicy {
    fn successor(self, prior: Option<u64>, before: u64, after: u64) -> Result<Option<u64>> {
        if after < before {
            return corrupt();
        }
        match self {
            Self::NormalLazy => Ok(Some(prior.unwrap_or(before))),
            Self::ReconstructTargetLayout(None) if prior.is_none() => Ok(None),
            Self::ReconstructTargetLayout(Some(cutoff)) => {
                if prior.is_some_and(|value| value != cutoff) || (before < cutoff && cutoff < after)
                {
                    return corrupt();
                }
                Ok((after >= cutoff).then_some(cutoff))
            }
            _ => corrupt(),
        }
    }
}

#[derive(Clone)]
pub struct PagedStateDescriptor {
    context: Context,
    genesis: Id,
    summary: StateSummary,
    recovery_digest: Id,
    tree: TreePageDescriptor,
    roots: [Root; 12],
    swap_root: Option<Root>,
    swap_digest: Option<Id>,
    block_context: crate::BlockContext,
    swap_release_count: u64,
    payment_binary_from: Option<u64>,
}
impl PagedStateDescriptor {
    /// DATA layout binding; not replay or selection authority.
    pub fn payment_binary_from(&self) -> Option<u64> {
        self.payment_binary_from
    }
    pub fn block_context(&self) -> crate::BlockContext {
        self.block_context
    }
    pub fn swap_root(&self) -> Option<&Root> {
        self.swap_root.as_ref()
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
    pub fn index_names() -> &'static [&'static str; 12] {
        &NAMES
    }
    pub fn recovery_digest(&self) -> Id {
        self.recovery_digest
    }
    pub fn index_roots(&self) -> &[Root; 12] {
        &self.roots
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let s = self.summary;
        let mut value = json!({"schema":"cec-paged-ledger-v1","context":{"network":hex::encode(self.context.network),"config":hex::encode(self.context.config),"profile":hex::encode(self.context.profile)},"genesis":hex::encode(self.genesis),
        "height":s.height,"root":hex::encode(s.root),"tree_size":s.tree_size,"history":hex::encode(s.history),"state_hash":hex::encode(s.state_hash),"issued":s.issued.to_string(),"burned":s.burned.to_string(),"spent_count":s.spent_count,"applied_count":s.applied_count,"root_count":s.root_count,"ordinary_outcomes":s.ordinary_outcomes,"sealed_count":s.sealed_count,"seal_count":s.seal_count,"control_count":s.control_count,"genesis_leaves":s.genesis_leaves,"recovery_digest":hex::encode(self.recovery_digest),"tree":hex::encode(self.tree.encode()),"indexes":self.roots.iter().map(|r|hex::encode(r.encode())).collect::<Vec<_>>() });
        if let Some(root) = &self.swap_root {
            value["schema"] = json!("cec-paged-ledger-v2");
            value["swap_root"] = json!(hex::encode(root.encode()));
            value["swap_release_count"] = json!(self.swap_release_count);
            value["swap_digest"] = json!(hex::encode(
                self.swap_digest.ok_or(LedgerError::PublicStateCorrupt)?
            ));
            value["block_context"] = serde_json::to_value(self.block_context)
                .map_err(|_| LedgerError::PublicStateCorrupt)?;
        }
        if let Some(cutoff) = self.payment_binary_from {
            if cutoff > self.summary.applied_count || cutoff > cj::MAX_INTEGER {
                return corrupt();
            }
            value["schema"] = json!("cec-paged-ledger-v3");
            value["payment_binary_from"] = json!(cutoff);
        }
        encode(&value)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        let v = decode(raw, 128 * 1024)?;
        let mut names = vec![
            "schema",
            "context",
            "genesis",
            "height",
            "root",
            "tree_size",
            "history",
            "state_hash",
            "issued",
            "burned",
            "spent_count",
            "applied_count",
            "root_count",
            "ordinary_outcomes",
            "sealed_count",
            "seal_count",
            "control_count",
            "genesis_leaves",
            "recovery_digest",
            "tree",
            "indexes",
        ];
        let binary = v["schema"] == "cec-paged-ledger-v3";
        if binary {
            names.push("payment_binary_from");
        }
        let swaps =
            v["schema"] == "cec-paged-ledger-v2" || (binary && v.get("swap_root").is_some());
        if swaps {
            names.extend([
                "swap_root",
                "swap_digest",
                "block_context",
                "swap_release_count",
            ]);
        }
        fields(&v, &names)?;
        if !binary && !swaps && v["schema"] != "cec-paged-ledger-v1" {
            return corrupt();
        }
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
            burned: amount(&v["burned"])?,
            spent_count: number(&v["spent_count"])?,
            applied_count: number(&v["applied_count"])?,
            root_count: number(&v["root_count"])?,
            ordinary_outcomes: number(&v["ordinary_outcomes"])?,
            sealed_count: number(&v["sealed_count"])?,
            seal_count: number(&v["seal_count"])?,
            control_count: number(&v["control_count"])?,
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
        let result = Self {
            payment_binary_from: if binary {
                Some(number(&v["payment_binary_from"])?)
            } else {
                None
            },
            context,
            genesis: id(&v["genesis"])?,
            summary,
            recovery_digest: id(&v["recovery_digest"])?,
            swap_release_count: if swaps {
                number(&v["swap_release_count"])?
            } else {
                0
            },
            swap_root: if swaps {
                Some(Root::decode(&bytes(&v["swap_root"], 16 * 1024)?).map_err(storage)?)
            } else {
                None
            },
            swap_digest: if swaps {
                Some(id(&v["swap_digest"])?)
            } else {
                None
            },
            block_context: if swaps {
                serde_json::from_value(v["block_context"].clone())
                    .map_err(|_| LedgerError::PublicStateCorrupt)?
            } else {
                crate::BlockContext::legacy(summary.height)
            },
            tree,
            roots,
        };
        if swaps {
            if result.block_context.height != result.height()
                || (result.height() > 0 && result.block_context.time.is_none())
            {
                return corrupt();
            }
            if let Some(time) = result.block_context.time {
                time.validate()?;
            }
        }
        result.check_shape()?;
        Ok(result)
    }
    fn check_shape(&self) -> Result<()> {
        let s = self.summary;
        if self
            .payment_binary_from
            .is_some_and(|cutoff| cutoff > s.applied_count || cutoff > cj::MAX_INTEGER)
            || s.tree_size != self.tree.len()
            || s.root != self.tree.root().map_err(tree_error)?.to_bytes()
            || s.burned > s.issued
            || s.height.checked_add(1) != Some(s.root_count)
            || s.genesis_leaves > s.tree_size
            || (self.swap_root.is_none()
                && s.tree_size.checked_sub(s.genesis_leaves) != s.applied_count.checked_mul(2))
        {
            return corrupt();
        }
        for (index, expected) in [
            (SPENDS, s.spent_count),
            (APPLIED, s.applied_count),
            (SEALED, s.sealed_count),
            (SEALS, s.seal_count),
            (SEALPAYMENTS, s.seal_count),
            (CONTROLS, s.control_count),
            (COMMITMENTS, s.tree_size),
            (ROOTS, s.root_count),
            (PAYMENTS, s.applied_count),
        ] {
            if self.roots[index].count() != expected {
                return corrupt();
            }
        }
        if self.roots[MEMBERSHIP].count() == 0 || self.roots[MEMBERSHIP].count() > s.root_count {
            return corrupt();
        }
        if self.roots[UNRESOLVED].count() > s.seal_count
            || self.roots[UNRESOLVED].count().checked_mul(2)
                != Some(self.roots[UNRESOLVED_BY_NF].count())
        {
            return corrupt();
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct PreparedPagedCheckpoint {
    context: Context,
    previous_hash: Id,
    input_hash: Id,
    entries: Arc<Vec<Vec<u8>>>,
    payments: Arc<Vec<VerifiedPayment>>,
    next: PagedStateDescriptor,
    commitments: Arc<Vec<Id>>,
}
impl PreparedPagedCheckpoint {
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
    pub recovery_rows_loaded: u64,
    pub recovery_encoded_bytes_loaded: u64,
    pub recovery_digest_bytes: u64,
    pub touched_seals_loaded: u64,
}
pub struct PagedLedger {
    payment_write_policy: PaymentWritePolicy,
    directory: PathBuf,
    descriptor: Arc<NetworkDescriptor>,
    head: PagedStateDescriptor,
    stores: Vec<PageStore>,
    swap_store: Option<PageStore>,
    work: PagedLedgerWork,
    tree: PagedCommitmentTree,
    read_access: page_store::ReadAccess,
    previous_selected_tree_work: TreePageWork,
    selected_tree_work_unknown_attempts: u64,
    last_candidate_tree_work: Option<TreePageWork>,
    publication_budget: Option<page_store::PublicationBudget>,
}
impl PagedLedger {
    /// Set the reconstruction write layout from the observer's protected target.
    /// This only changes how future unselected DATA is encoded.
    pub fn reconstruct_target_layout(&mut self, target: &PagedStateDescriptor) -> Result<()> {
        target.check_shape()?;
        if self.head.context != target.context
            || self.head.genesis != target.genesis
            || self.head.swap_root.is_some() != target.swap_root.is_some()
            || self.height() > target.height()
            || self.head.summary.applied_count > target.summary.applied_count
        {
            return corrupt();
        }
        match (self.head.payment_binary_from, target.payment_binary_from) {
            (Some(parent), Some(target)) if parent == target => {}
            (None, Some(target)) if target >= self.head.summary.applied_count => {}
            (None, None) => {}
            _ => return corrupt(),
        }
        self.payment_write_policy =
            PaymentWritePolicy::ReconstructTargetLayout(target.payment_binary_from);
        Ok(())
    }
    pub fn set_publication_budget(&mut self, budget: Option<page_store::PublicationBudget>) {
        for store in &mut self.stores {
            store.set_publication_budget(budget.clone());
        }
        if let Some(store) = &mut self.swap_store {
            store.set_publication_budget(budget.clone());
        }
        self.tree.set_publication_budget(budget.clone());
        self.publication_budget = budget;
    }

    fn open_swap_store(directory: &Path, context: Context, genesis: Id) -> Result<PageStore> {
        let store = crate::hash("SWAP-PUBLIC-INDEX-v1", &[&context.config])?;
        PageStore::open_observed(
            &directory.join("swaps"),
            store,
            page_store::Context {
                network: context.network,
                config: context.config,
                profile: context.profile,
                genesis,
            },
            "swaps",
            Coverage::Sparse,
            false,
        )
        .map_err(storage)
    }
    pub fn block_context(&self) -> crate::BlockContext {
        self.head.block_context
    }
    pub fn swap_release_count(&self) -> u64 {
        self.head.swap_release_count
    }
    pub fn swap_release(&mut self, index: u64) -> Result<PublicSwapReleaseRow> {
        if index >= self.swap_release_count() {
            return Err(LedgerError::Height);
        }
        let root = self
            .head
            .swap_root
            .as_ref()
            .ok_or(LedgerError::PublicStateCorrupt)?
            .clone();
        let key = [&[2u8][..], &index.to_be_bytes()].concat();
        let raw = self
            .swap_store
            .as_mut()
            .ok_or(LedgerError::PublicStateCorrupt)?
            .get(&root, &key)
            .map_err(storage)?
            .ok_or(LedgerError::PublicStateCorrupt)?;
        let seal_id = decode_id(&raw)?;
        let r = self
            .swap_record(&seal_id)?
            .ok_or(LedgerError::PublicStateCorrupt)?;
        let branch = match r.status {
            crate::SwapStatus::Claimed => cec_crypto::swap::SwapBranch::Claim,
            crate::SwapStatus::Refunded => cec_crypto::swap::SwapBranch::Refund,
            _ => return corrupt(),
        };
        let first_position = r.first_position.ok_or(LedgerError::PublicStateCorrupt)?;
        let height = r.resolution_height.ok_or(LedgerError::PublicStateCorrupt)?;
        let entry_index = r.resolution_index.ok_or(LedgerError::PublicStateCorrupt)?;
        if height == 0
            || height > self.height()
            || first_position
                .checked_add(2)
                .is_none_or(|last| last > self.tree_size())
        {
            return corrupt();
        }
        Ok(PublicSwapReleaseRow {
            height,
            index: entry_index,
            first_position,
            lock: r.lock,
            branch,
            lock_id: r.lock_id,
            seal_id: r.seal_id,
        })
    }
    pub fn swap_record(&mut self, id: &Id) -> Result<Option<crate::SwapRecord>> {
        StateView::swap(self, id)
    }
    pub fn visit_swap_records(
        &mut self,
        v: &mut dyn FnMut(crate::SwapRecord) -> Result<()>,
    ) -> Result<()> {
        StateView::visit_swaps(self, v)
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
            PaymentWritePolicy::NormalLazy,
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
        observation: Option<&mut GenesisImportObservation>,
        publication: Option<page_store::PublicationBudget>,
        access: page_store::ReadAccess,
    ) -> Result<Self> {
        Self::import_genesis_with_policy(
            directory,
            ledger,
            observation,
            publication,
            access,
            PaymentWritePolicy::NormalLazy,
        )
    }
    /// Recompute target-layout DATA from genuine genesis. The descriptor grants
    /// no replay or selection authority; the observer must authenticate its source.
    pub fn import_genesis_reconstructing_target(
        directory: &Path,
        ledger: &Ledger,
        observation: Option<&mut GenesisImportObservation>,
        publication: Option<page_store::PublicationBudget>,
        access: page_store::ReadAccess,
        target: &PagedStateDescriptor,
    ) -> Result<Self> {
        target.check_shape()?;
        if target.context != ledger.context()
            || target.genesis != ledger.genesis_hash()
            || target.swap_root.is_some() != ledger.descriptor().swaps_enabled()
        {
            return corrupt();
        }
        Self::import_genesis_with_policy(
            directory,
            ledger,
            observation,
            publication,
            access,
            PaymentWritePolicy::ReconstructTargetLayout(target.payment_binary_from),
        )
    }
    fn import_genesis_with_policy(
        directory: &Path,
        ledger: &Ledger,
        mut observation: Option<&mut GenesisImportObservation>,
        publication: Option<page_store::PublicationBudget>,
        access: page_store::ReadAccess,
        payment_write_policy: PaymentWritePolicy,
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
            payment_write_policy,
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
        payment_write_policy: PaymentWritePolicy,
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
                let roots: [Root; 12] = stores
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
            let mut swap_store = if ledger.descriptor().swaps_enabled() {
                Some(Self::open_swap_store(
                    directory,
                    ledger.context(),
                    ledger.genesis_hash(),
                )?)
            } else {
                None
            };
            if let Some(store) = &mut swap_store {
                store.set_publication_budget(publication.clone());
            }
            let swap_root = swap_store.as_ref().map(PageStore::empty_root);
            let swap_digest = if swap_root.is_some() {
                Some(crate::swap::swap_digest(
                    &mut MemoryView { ledger },
                    &state_view::Overlay::default(),
                )?)
            } else {
                None
            };
            let head = PagedStateDescriptor {
                payment_binary_from: payment_write_policy.successor(None, 0, 0)?,
                swap_root,
                swap_release_count: 0,
                swap_digest,
                block_context: ledger.block_context(),
                context: ledger.context(),
                genesis: ledger.genesis_hash(),
                summary: MemoryView { ledger }.summary(),
                recovery_digest: ledger.recovery_state_digest(),
                tree: tree.descriptor(),
                roots,
            };
            head.check_shape()?;
            Ok(Self {
                payment_write_policy,
                directory: directory.to_path_buf(),
                descriptor: Arc::new(ledger.descriptor().clone()),
                head,
                stores,
                swap_store,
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
    pub fn open(
        directory: &Path,
        descriptor_bytes: &[u8],
        head: &PagedStateDescriptor,
    ) -> Result<Self> {
        Self::open_selected(
            directory,
            NetworkDescriptor::parse(descriptor_bytes)?,
            head,
            page_store::ReadAccess::SharedReadOnly,
        )
    }
    /// Reopen under explicit offline policy. Default open never admits the candidate.
    #[cfg(feature = "pndr-ledger-candidate")]
    pub fn open_pndr_evaluation(
        directory: &Path,
        descriptor_bytes: &[u8],
        head: &PagedStateDescriptor,
    ) -> Result<Self> {
        Self::open_selected(
            directory,
            NetworkDescriptor::parse_pndr_evaluation(descriptor_bytes)?,
            head,
            page_store::ReadAccess::OwnerReadOnly,
        )
    }
    fn open_selected(
        directory: &Path,
        descriptor: NetworkDescriptor,
        head: &PagedStateDescriptor,
        access: page_store::ReadAccess,
    ) -> Result<Self> {
        head.check_shape()?;
        if descriptor.network_id() != head.context.network
            || descriptor.profile_id() != head.context.profile
        {
            return corrupt();
        }
        let expected = crate::hash("CONFIG", &[&descriptor.boot_id(), &head.genesis])?;
        if expected != head.context.config {
            return corrupt();
        }
        let mut canonical = state_view::canonical_state_hash(
            head.context,
            head.summary,
            head.height(),
            head.root(),
            head.tree_size(),
            head.summary.spent_count,
            head.summary.history,
            head.summary.burned,
            descriptor.recovery_v2_enabled(),
            head.recovery_digest,
        )?;
        if descriptor.swaps_enabled() != head.swap_root.is_some() {
            return corrupt();
        }
        if descriptor.swaps_enabled() {
            let time = head
                .block_context
                .time
                .map(|t| t.encode())
                .transpose()?
                .unwrap_or([0; 12]);
            canonical = crate::hash(
                "SWAP-TIMED-STATE-v1",
                &[
                    &canonical,
                    &head.swap_digest.ok_or(LedgerError::PublicStateCorrupt)?,
                    &time,
                ],
            )?;
        }
        if canonical != head.state_hash() {
            return corrupt();
        }
        let swap_store = if descriptor.swaps_enabled() {
            Some(Self::open_swap_store(
                directory,
                head.context,
                head.genesis,
            )?)
        } else {
            None
        };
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
            payment_write_policy: PaymentWritePolicy::NormalLazy,
            directory: directory.to_path_buf(),
            descriptor: Arc::new(descriptor),
            head: head.clone(),
            stores,
            swap_store,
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
        if !ledger.accepted_root(&head.root())? {
            return corrupt();
        }
        if ledger.descriptor.swaps_enabled() {
            let mut count = 0u64;
            let mut releases = 0u64;
            ledger.visit_swaps(&mut |r| {
                count = count.checked_add(1).ok_or(LedgerError::Arithmetic)?;
                if matches!(
                    r.status,
                    crate::SwapStatus::Claimed | crate::SwapStatus::Refunded
                ) {
                    releases += 1;
                }
                Ok(())
            })?;
            if releases != head.swap_release_count
                || count.checked_mul(2).and_then(|n| n.checked_add(releases))
                    != head.swap_root.as_ref().map(Root::count)
            {
                return corrupt();
            }
            let digest = crate::swap::swap_digest(&mut ledger, &state_view::Overlay::default())?;
            if Some(digest) != head.swap_digest {
                return corrupt();
            }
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
        self.head.encode()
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
    pub fn recovery_candidate_live(&mut self, crypto: &NativeCrypto, seal_id: &Id) -> Result<bool> {
        let d = self.descriptor.clone();
        let c = self.context();
        Evaluator::new(self, &d, c).recovery_candidate_live(crypto, seal_id)
    }
    pub fn validate_recovery_report(
        &mut self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        report: &cec_core::recovery_v2::Report,
        candidates: &[cec_core::recovery_v2::Candidate],
    ) -> Result<()> {
        let d = self.descriptor.clone();
        let c = self.context();
        Evaluator::new(self, &d, c).validate_report(crypto, seal_id, report, candidates)
    }
    pub fn build_recovery_resolve(
        &mut self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        reports: Vec<cec_core::recovery_v2::Report>,
        candidates: Vec<cec_core::recovery_v2::Candidate>,
    ) -> Result<cec_core::recovery_v2::Resolve> {
        let d = self.descriptor.clone();
        let c = self.context();
        Evaluator::new(self, &d, c).build_resolve(crypto, seal_id, reports, candidates)
    }
    pub fn prepare(
        &mut self,
        crypto: &NativeCrypto,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Result<PreparedPagedCheckpoint> {
        if self.descriptor.swaps_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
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
    fn materialize(
        &mut self,
        evaluation: Evaluation,
        entries: &[Vec<u8>],
    ) -> Result<PreparedPagedCheckpoint> {
        let base = self.head.summary;
        let effects = evaluation.effects;
        let mut next = self.head.clone();
        next.block_context = evaluation.block_context;
        let next_payment_count = base
            .applied_count
            .checked_add(
                u64::try_from(effects.payments.len()).map_err(|_| LedgerError::Arithmetic)?,
            )
            .ok_or(LedgerError::Arithmetic)?;
        next.payment_binary_from = self.payment_write_policy.successor(
            self.head.payment_binary_from,
            base.applied_count,
            next_payment_count,
        )?;
        if self.descriptor.swaps_enabled() {
            next.swap_digest = Some(crate::swap::swap_digest(self, &effects)?);
            let mut changes = Vec::new();
            for (id, r) in &effects.swaps {
                if matches!(
                    r.status,
                    crate::SwapStatus::Claimed | crate::SwapStatus::Refunded
                ) {
                    changes.push(Change::Put(
                        [&[2u8][..], &next.swap_release_count.to_be_bytes()].concat(),
                        r.seal_id.to_vec(),
                    ));
                    next.swap_release_count = next
                        .swap_release_count
                        .checked_add(1)
                        .ok_or(LedgerError::Arithmetic)?;
                }
                changes.push(Change::Put(
                    [&[0u8][..], id.as_slice()].concat(),
                    r.encode()?,
                ));
                changes.push(Change::Put(
                    [&[1u8][..], r.lock_id.as_slice()].concat(),
                    id.to_vec(),
                ));
            }
            Self::apply_chunks(
                self.swap_store
                    .as_mut()
                    .ok_or(LedgerError::PublicStateCorrupt)?,
                next.swap_root
                    .as_mut()
                    .ok_or(LedgerError::PublicStateCorrupt)?,
                changes,
            )?;
        }
        // Derive only from the actual shared evaluator's committed control fold.
        // Permanent first-owner SEALED and all historical Seal/proof rows stay.
        let mut unresolved = Vec::new();
        let mut by_nf = Vec::new();
        for (seal_id, seal) in &effects.seals {
            if seal.seal_id != *seal_id || seal.scope[0] >= seal.scope[1] {
                return corrupt();
            }
            let previous = self
                .lookup(SEALS, seal_id)?
                .map(|v| seal_decode(&v))
                .transpose()?;
            if let Some(old) = &previous {
                if !seal.resolve_applied
                    || old.resolve_applied
                    || old.seal_id != *seal_id
                    || old.scope != seal.scope
                {
                    return corrupt();
                }
            } else if !effects.seal_verified.contains_key(seal_id) {
                return corrupt();
            }
            let expected = previous.as_ref().map(|_| *seal_id);
            if self
                .lookup(UNRESOLVED, seal_id)?
                .map(|v| decode_id(&v))
                .transpose()?
                != expected
            {
                return corrupt();
            }
            for nf in &seal.scope {
                if self
                    .lookup(UNRESOLVED_BY_NF, &unresolved_nf_key(nf, seal_id))?
                    .map(|v| decode_id(&v))
                    .transpose()?
                    != expected
                {
                    return corrupt();
                }
            }
            // A Seal immediately resolved in this same unselected checkpoint
            // creates history, but never creates a selected unresolved reference.
            if seal.resolve_applied && previous.is_none() {
                continue;
            }
            if seal.resolve_applied {
                unresolved.push(Change::Delete(seal_id.to_vec()));
                by_nf.extend(
                    seal.scope
                        .iter()
                        .map(|nf| Change::Delete(unresolved_nf_key(nf, seal_id))),
                );
            } else {
                unresolved.push(Change::Put(seal_id.to_vec(), seal_id.to_vec()));
                by_nf.extend(
                    seal.scope
                        .iter()
                        .map(|nf| Change::Put(unresolved_nf_key(nf, seal_id), seal_id.to_vec())),
                );
            }
        }
        let recovery = if self.descriptor.recovery_v2_enabled() {
            state_view::recovery_digest(self, &effects)?
        } else {
            self.head.recovery_digest
        };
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
                SEALED,
                effects
                    .sealed
                    .iter()
                    .map(|(k, v)| Change::Put(k.to_vec(), v.to_vec()))
                    .collect(),
            ),
            (
                CONTROLS,
                effects
                    .controls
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
                ROOTS,
                vec![Change::Put(key_u64(base.root_count), root.to_vec())],
            ),
        ] {
            Self::apply_chunks(&mut self.stores[index], &mut next.roots[index], changes)?;
        }
        let changes = effects
            .seals
            .iter()
            .map(|(id, s)| Ok(Change::Put(id.to_vec(), seal_encode(s)?)))
            .collect::<Result<Vec<_>>>()?;
        Self::apply_chunks(&mut self.stores[SEALS], &mut next.roots[SEALS], changes)?;
        let changes = effects
            .seal_verified
            .iter()
            .map(|(id, p)| Change::Put(id.to_vec(), p.bytes().to_vec()))
            .collect();
        Self::apply_chunks(
            &mut self.stores[SEALPAYMENTS],
            &mut next.roots[SEALPAYMENTS],
            changes,
        )?;
        Self::apply_chunks(
            &mut self.stores[UNRESOLVED],
            &mut next.roots[UNRESOLVED],
            unresolved,
        )?;
        Self::apply_chunks(
            &mut self.stores[UNRESOLVED_BY_NF],
            &mut next.roots[UNRESOLVED_BY_NF],
            by_nf,
        )?;
        if !self.accepted_root(&root)? {
            Self::apply_chunks(
                &mut self.stores[MEMBERSHIP],
                &mut next.roots[MEMBERSHIP],
                vec![Change::Put(root.to_vec(), vec![1])],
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
                        next.payment_binary_from
                            .is_some_and(|cutoff| base.applied_count + i as u64 >= cutoff),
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
            burned: effects.burned,
            spent_count: next.roots[SPENDS].count(),
            applied_count: next.roots[APPLIED].count(),
            root_count: base
                .root_count
                .checked_add(1)
                .ok_or(LedgerError::Arithmetic)?,
            ordinary_outcomes: effects.ordinary_outcomes,
            sealed_count: next.roots[SEALED].count(),
            seal_count: next.roots[SEALS].count(),
            control_count: next.roots[CONTROLS].count(),
            ..base
        };
        next.recovery_digest = recovery;
        next.summary.state_hash = state_view::canonical_state_hash(
            self.context(),
            base,
            evaluation.height,
            root,
            tree.len(),
            next.summary.spent_count,
            evaluation.history,
            effects.burned,
            self.descriptor.recovery_v2_enabled(),
            recovery,
        )?;
        if self.descriptor.swaps_enabled() {
            next.summary.state_hash = crate::hash(
                "SWAP-TIMED-STATE-v1",
                &[
                    &next.summary.state_hash,
                    &next.swap_digest.ok_or(LedgerError::PublicStateCorrupt)?,
                    &next
                        .block_context
                        .time
                        .ok_or(cec_core::Error::InvalidState)?
                        .encode()?,
                ],
            )?;
        }
        next.check_shape()?;
        Ok(PreparedPagedCheckpoint {
            context: self.context(),
            previous_hash: self.state_hash(),
            input_hash: evaluation.input_hash,
            entries: Arc::new(entries.to_vec()),
            payments: Arc::new(effects.payments),
            next,
            commitments: Arc::new(effects.commitments),
        })
    }
    pub fn activate(&mut self, prepared: &PreparedPagedCheckpoint) -> Result<()> {
        if prepared.context() != self.context()
            || prepared.previous_hash() != self.state_hash()
            || self.height().checked_add(1) != Some(prepared.height())
        {
            return Err(LedgerError::Height);
        }
        if prepared.next.payment_binary_from
            != self.payment_write_policy.successor(
                self.head.payment_binary_from,
                self.head.summary.applied_count,
                prepared.next.summary.applied_count,
            )?
        {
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
                self.work.recovery_rows_loaded = self
                    .work
                    .recovery_rows_loaded
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
                self.work.recovery_encoded_bytes_loaded = self
                    .work
                    .recovery_encoded_bytes_loaded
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
        if !self.descriptor.is_pndr_public_candidate() {
            return Err(LedgerError::Profile);
        }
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
        let row = payment_row::decode(
            &raw,
            &self.descriptor,
            self.head
                .payment_binary_from
                .is_some_and(|cutoff| index >= cutoff),
        )?;
        if self.descriptor.payment_id(&row.payment)? != row.tx {
            return corrupt();
        }
        if row.height == 0
            || row.height > self.height()
            || (!self.descriptor.swaps_enabled()
                && row.first_position != self.head.summary.genesis_leaves + 2 * index)
            || self.applied(&row.tx)? != Some((row.height, row.index))
        {
            return corrupt();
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
    pub fn unresolved_seals_for_nullifier(
        &mut self,
        nf: &Id,
        after_seal: Option<&Id>,
        limit: usize,
    ) -> Result<UnresolvedSealPage> {
        self.unresolved_page(Some(nf), after_seal, limit)
    }
    pub fn unresolved_seals(
        &mut self,
        after_seal: Option<&Id>,
        limit: usize,
    ) -> Result<UnresolvedSealPage> {
        self.unresolved_page(None, after_seal, limit)
    }
    fn unresolved_page(
        &mut self,
        nf: Option<&Id>,
        after_seal: Option<&Id>,
        limit: usize,
    ) -> Result<UnresolvedSealPage> {
        if !(1..=MAX_UNRESOLVED_SEAL_ROWS).contains(&limit) {
            return Err(LedgerError::ResourceLimit);
        }
        let index = if nf.is_some() {
            UNRESOLVED_BY_NF
        } else {
            UNRESOLVED
        };
        let after =
            after_seal.map(|id| nf.map_or_else(|| id.to_vec(), |nf| unresolved_nf_key(nf, id)));
        let root = self.head.roots[index].clone();
        let page = self.stores[index]
            .page_after(
                &root,
                nf.map_or(&[], |nf| nf.as_slice()),
                after.as_deref(),
                limit,
            )
            .map_err(storage)?;
        let mut rows = Vec::with_capacity(page.rows.len());
        for (key, value) in page.rows {
            let id = decode_id(&value)?;
            let expected_key = nf.map_or_else(|| id.to_vec(), |nf| unresolved_nf_key(nf, &id));
            if key != expected_key || after_seal.is_some_and(|after| id <= *after) {
                return corrupt();
            }
            let seal = self
                .lookup(SEALS, &id)?
                .map(|raw| seal_decode(&raw))
                .transpose()?
                .ok_or(LedgerError::PublicStateCorrupt)?;
            if seal.seal_id != id
                || seal.resolve_applied
                || seal.first_height > self.height()
                || nf.is_some_and(|nf| !seal.scope.contains(nf))
            {
                return corrupt();
            }
            rows.push(id);
        }
        let next = if page.next.is_some() {
            Some(*rows.last().ok_or(LedgerError::PublicStateCorrupt)?)
        } else {
            None
        };
        Ok(UnresolvedSealPage { rows, next })
    }
}
impl StateView for PagedLedger {
    fn genesis_hash(&self) -> Id {
        self.head.genesis
    }
    fn block_context(&self) -> crate::BlockContext {
        self.head.block_context
    }
    fn swap(&mut self, id: &Id) -> Result<Option<crate::SwapRecord>> {
        let root = self
            .head
            .swap_root
            .as_ref()
            .ok_or(LedgerError::PublicStateCorrupt)?
            .clone();
        let store = self
            .swap_store
            .as_mut()
            .ok_or(LedgerError::PublicStateCorrupt)?;
        let key = [&[0u8][..], id.as_slice()].concat();
        if let Some(raw) = store.get(&root, &key).map_err(storage)? {
            let r = crate::SwapRecord::decode(&raw)?;
            if r.seal_id != *id {
                return corrupt();
            }
            return Ok(Some(r));
        }
        let key = [&[1u8][..], id.as_slice()].concat();
        let Some(seal) = store.get(&root, &key).map_err(storage)? else {
            return Ok(None);
        };
        let seal = decode_id(&seal)?;
        let key = [&[0u8][..], seal.as_slice()].concat();
        let raw = store
            .get(&root, &key)
            .map_err(storage)?
            .ok_or(LedgerError::PublicStateCorrupt)?;
        let r = crate::SwapRecord::decode(&raw)?;
        if r.seal_id != seal || r.lock_id != *id {
            return corrupt();
        }
        Ok(Some(r))
    }
    fn visit_swaps(&mut self, v: &mut dyn FnMut(crate::SwapRecord) -> Result<()>) -> Result<()> {
        let root = self
            .head
            .swap_root
            .as_ref()
            .ok_or(LedgerError::PublicStateCorrupt)?
            .clone();
        let mut cursor = None;
        loop {
            let page = self
                .swap_store
                .as_mut()
                .ok_or(LedgerError::PublicStateCorrupt)?
                .page(&root, &[0], cursor.as_ref(), 16)
                .map_err(storage)?;
            for (key, raw) in page.rows {
                let record = crate::SwapRecord::decode(&raw)?;
                if key != [&[0u8][..], record.seal_id.as_slice()].concat() {
                    return corrupt();
                }
                v(record)?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(())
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
    fn control_position(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        self.lookup(CONTROLS, id)?
            .map(|v| decode_position(&v))
            .transpose()
    }
    fn sealed_by(&mut self, nf: &Id) -> Result<Option<Id>> {
        self.lookup(SEALED, nf)?.map(|v| decode_id(&v)).transpose()
    }
    fn seal(&mut self, id: &Id) -> Result<Option<SealData>> {
        let mut result = self
            .lookup(SEALS, id)?
            .map(|raw| seal_decode(&raw))
            .transpose()?;
        if let Some(s) = &mut result {
            s.payment = self
                .lookup(SEALPAYMENTS, id)?
                .ok_or(LedgerError::PublicStateCorrupt)?;
            if s.payment.len() != cec_crypto::PAYMENT_BYTES
                || s.seal_id != *id
                || s.first_height > self.height()
            {
                return corrupt();
            }
            self.work.touched_seals_loaded = self
                .work
                .touched_seals_loaded
                .checked_add(1)
                .ok_or(LedgerError::Arithmetic)?;
        }
        Ok(result)
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        match self.lookup(MEMBERSHIP, root)? {
            None => Ok(false),
            Some(v) if v == [1] => Ok(true),
            Some(_) => corrupt(),
        }
    }
    fn record_recovery_digest_bytes(&mut self, bytes: u64) -> Result<()> {
        self.work.recovery_digest_bytes = self
            .work
            .recovery_digest_bytes
            .checked_add(bytes)
            .ok_or(LedgerError::Arithmetic)?;
        Ok(())
    }
    fn visit_sealed(&mut self, visitor: &mut dyn FnMut(Id, Id) -> Result<()>) -> Result<()> {
        self.visit(SEALED, &mut |key, value| {
            visitor(decode_id(key)?, decode_id(value)?)
        })
    }
    fn visit_seals(&mut self, visitor: &mut dyn FnMut(SealData) -> Result<()>) -> Result<()> {
        self.visit(SEALS, &mut |key, value| {
            let s = seal_decode(value)?;
            if s.seal_id != decode_id(key)? {
                return corrupt();
            }
            visitor(s)
        })
    }
    fn visit_controls(
        &mut self,
        visitor: &mut dyn FnMut(Id, (u64, u32)) -> Result<()>,
    ) -> Result<()> {
        self.visit(CONTROLS, &mut |key, value| {
            visitor(decode_id(key)?, decode_position(value)?)
        })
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
    mod payment_layout_tests;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "cec-paged-state-test-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn fixture() -> (NativeCrypto, Ledger, Vec<u8>) {
        let c = NativeCrypto::new();
        let l = Ledger::initialize(
            &c,
            include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
            include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
            include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
        )
        .unwrap();
        (
            c,
            l,
            include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin").to_vec(),
        )
    }
    #[test]
    #[ignore = "genuine public genesis; optimized isolated component test"]
    fn public_genesis_import_refuses_before_first_object_publication() {
        let (_, memory, _) = fixture();
        let directory = Directory::new();
        let refused = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let calls = refused.clone();
        let publication: page_store::PublicationBudget = std::sync::Arc::new(move |_, growth| {
            assert!(growth.bytes > 0);
            assert_eq!(growth.files, 2);
            calls.fetch_add(1, Ordering::Relaxed);
            Err(())
        });
        assert!(
            PagedLedger::import_genesis_reusing_objects_observed_budgeted(
                &directory.0,
                &memory,
                None,
                Some(publication)
            )
            .is_err()
        );
        assert_eq!(refused.load(Ordering::Relaxed), 1);
        fn retained_files(path: &std::path::Path) -> usize {
            std::fs::read_dir(path)
                .unwrap()
                .map(|entry| {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        retained_files(&path)
                    } else {
                        1
                    }
                })
                .sum()
        }
        assert_eq!(retained_files(&directory.0), 0);
    }

    #[test]
    #[ignore = "genuine public genesis; optimized isolated component test"]
    fn observation_enabled_disabled_genesis_import_and_reimport_are_equivalent() {
        let (_, memory, _) = fixture();
        let plain_dir = Directory::new();
        let observed_dir = Directory::new();
        let plain = PagedLedger::import_genesis_reusing_objects(&plain_dir.0, &memory).unwrap();
        assert!(plain.tree_observation().is_none());
        assert!(plain.index_observations().iter().all(Option::is_none));
        let expected = plain.descriptor().encode().unwrap();
        let mut trace = GenesisImportObservation::new();
        let first = PagedLedger::import_genesis_reusing_objects_observed(
            &observed_dir.0,
            &memory,
            Some(&mut trace),
        )
        .unwrap();
        assert_eq!(expected, first.descriptor().encode().unwrap());
        assert!(first.tree_observation().is_some());
        assert!(first.index_observations().iter().all(Option::is_some));
        let snapshot = trace.snapshot();
        assert_eq!(snapshot["status"], "completed");
        assert_eq!(snapshot["spans"].as_array().unwrap().len(), 13);
        assert_eq!(snapshot["not_run_outer"], json!([]));
        assert_eq!(snapshot["omitted_spans"], 0);
        drop(first);
        let rebuilt = PagedLedger::import_genesis_reusing_objects_observed(
            &observed_dir.0,
            &memory,
            Some(&mut trace),
        )
        .unwrap();
        assert_eq!(expected, rebuilt.descriptor().encode().unwrap());
        assert_eq!(rebuilt.tree_work().unwrap().pages_written, 0);
        assert!(
            rebuilt
                .index_work()
                .iter()
                .all(|work| work.object_writes == 0)
        );
        assert_eq!(trace.snapshot()["spans"].as_array().unwrap().len(), 13);
    }
    #[test]
    #[ignore = "genuine public genesis and suffix; optimized isolated component test"]
    fn index_publication_failure_preserves_selected_genesis_and_exact_suffix_retry() {
        let (crypto, mut memory, entry) = fixture();
        let directory = Directory::new();
        let mut paged = PagedLedger::import_genesis(&directory.0, &memory).unwrap();
        let old = paged.descriptor();
        let old_bytes = old.encode().unwrap();
        // The regular genuine prepare/activate path supplies authority. The
        // injected failure happens after linking a complete root-history row,
        // before its final directory sync, so no PreparedPagedCheckpoint exists.
        paged.stores[ROOTS].test_directory_failure(true);
        let before = paged.stores[ROOTS].work();
        assert!(matches!(
            paged.prepare(&crypto, 1, std::slice::from_ref(&entry)),
            Err(LedgerError::PublicStateIo)
        ));
        let failed = paged.stores[ROOTS].work();
        assert_eq!(failed.objects_published - before.objects_published, 1);
        assert_eq!(failed.file_syncs - before.file_syncs, 1);
        assert_eq!(
            failed.directory_sync_attempts - before.directory_sync_attempts,
            2
        );
        assert_eq!(failed.directory_syncs - before.directory_syncs, 1);
        assert_eq!(paged.descriptor().encode().unwrap(), old_bytes);
        assert_eq!(paged.state_hash(), memory.state_hash());
        drop(paged);
        let mut old_view =
            PagedLedger::open(&directory.0, memory.descriptor().bytes(), &old).unwrap();
        assert_eq!(old_view.root(), memory.root());
        for (position, cm) in memory.commitments().iter().enumerate() {
            assert_eq!(old_view.commitment(position as u64).unwrap(), *cm);
            assert_eq!(
                old_view.witness(position as u64).unwrap().auth_path(),
                memory.tree().witness(position as u64).unwrap().auth_path()
            );
        }
        for (nf, tx) in memory.spends() {
            assert_eq!(old_view.spend(nf).unwrap(), Some(*tx));
        }
        assert!(
            old_view
                .root_at(memory.accepted_roots().len() as u64)
                .is_err()
        );
        let before_retry = old_view.stores[ROOTS].work();
        let prepared = old_view
            .prepare(&crypto, 1, std::slice::from_ref(&entry))
            .unwrap();
        assert!(old_view.stores[ROOTS].work().publication_reuses > before_retry.publication_reuses);
        assert!(old_view.stores[ROOTS].work().directory_syncs > before_retry.directory_syncs);
        assert_eq!(old_view.descriptor().encode().unwrap(), old_bytes);
        let oracle = memory.prepare(&crypto, 1, &[entry]).unwrap();
        memory.activate(&oracle).unwrap();
        old_view.activate(&prepared).unwrap();
        assert_eq!(old_view.state_hash(), memory.state_hash());
        assert_eq!(old_view.root(), memory.root());
        let next = old_view.descriptor();
        drop(old_view);
        let reopened = PagedLedger::open(&directory.0, memory.descriptor().bytes(), &next).unwrap();
        assert_eq!(reopened.state_hash(), memory.state_hash());
        let retained = PagedLedger::open(&directory.0, memory.descriptor().bytes(), &old).unwrap();
        assert_eq!(retained.descriptor().encode().unwrap(), old_bytes);
    }
    #[test]
    #[ignore = "genuine native public fixture; run optimized component slot"]
    fn cold_genesis_rebuild_reuses_orphans_and_refuses_broken_matching_tree_page() {
        use std::os::unix::fs::PermissionsExt;
        let (crypto, memory, entry) = fixture();
        let directory = Directory::new();
        let mut first = PagedLedger::import_genesis(&directory.0, &memory).unwrap();
        let expected = first.descriptor();
        // Complete unselected checkpoint objects can survive a killed migration.
        let prepared = first.prepare(&crypto, 1, &[entry]).unwrap();
        assert_ne!(prepared.state_hash(), expected.state_hash());
        drop(prepared);
        drop(first);
        assert!(PagedLedger::import_genesis(&directory.0, &memory).is_err());
        let mut rebuilt =
            PagedLedger::import_genesis_reusing_objects(&directory.0, &memory).unwrap();
        assert_eq!(
            rebuilt.descriptor().encode().unwrap(),
            expected.encode().unwrap()
        );
        assert_eq!(rebuilt.height(), 0);
        assert_eq!(rebuilt.state_hash(), memory.state_hash());
        assert_eq!(rebuilt.root(), memory.root());
        for position in 0..memory.tree_size() {
            assert_eq!(
                rebuilt.commitment(position).unwrap(),
                *memory.commitments().get(position as usize).unwrap()
            );
            let witness = rebuilt.witness(position).unwrap();
            let oracle = memory.tree().witness(position).unwrap();
            assert_eq!(witness.auth_path(), oracle.auth_path());
        }
        drop(rebuilt);
        assert!(memory.tree_size() > 0);
        let encoded_tree = expected.tree.encode();
        let matching = directory
            .0
            .join("orchard")
            .join(format!("{}.tree", hex::encode(&encoded_tree[9..41])));
        std::fs::set_permissions(&matching, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&matching, b"corrupt matching immutable object").unwrap();
        std::fs::set_permissions(&matching, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(matches!(
            PagedLedger::import_genesis_reusing_objects(&directory.0, &memory),
            Err(LedgerError::PublicStateCorrupt)
        ));
        assert_eq!(
            std::fs::read(&matching).unwrap(),
            b"corrupt matching immutable object"
        );
    }
    #[test]
    #[ignore = "genuine public fixture; optimized private page policy regression"]
    fn explicit_owner_readonly_survives_materialize_activate_and_reopen() {
        use std::os::unix::fs::PermissionsExt;
        let (crypto, mut memory, entry) = fixture();
        let shared_dir = Directory::new();
        let private_dir = Directory::new();
        let mut shared = PagedLedger::import_genesis(&shared_dir.0, &memory).unwrap();
        let mut private =
            PagedLedger::import_genesis_reusing_objects_observed_budgeted_with_access(
                &private_dir.0,
                &memory,
                None,
                None,
                page_store::ReadAccess::OwnerReadOnly,
            )
            .unwrap();
        let objects = |directory: &Path, mode: u32| {
            let mut pages = std::collections::BTreeMap::new();
            for entry in std::fs::read_dir(directory.join("orchard")).unwrap() {
                let entry = entry.unwrap();
                let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                assert_eq!(metadata.permissions().mode() & 0o7777, mode);
                pages.insert(entry.file_name(), std::fs::read(entry.path()).unwrap());
            }
            pages
        };
        let genesis_pages = objects(&private_dir.0, 0o400).len();
        assert_eq!(
            objects(&shared_dir.0, 0o444),
            objects(&private_dir.0, 0o400)
        );
        for (height, entries) in [(1, vec![entry]), (2, vec![])] {
            let expected = memory.prepare(&crypto, height, &entries).unwrap();
            let public = shared.prepare(&crypto, height, &entries).unwrap();
            let owner = private.prepare(&crypto, height, &entries).unwrap();
            assert_eq!(owner.state_hash(), expected.state_hash());
            assert_eq!(owner.root(), expected.root());
            assert_eq!(owner.state_hash(), public.state_hash());
            // The first real monetary checkpoint must create new tree pages;
            // checking genesis files alone would miss the default-open bug.
            if height == 1 {
                assert!(objects(&private_dir.0, 0o400).len() > genesis_pages);
            }
            assert_eq!(
                objects(&shared_dir.0, 0o444),
                objects(&private_dir.0, 0o400)
            );
            shared.activate(&public).unwrap();
            private.activate(&owner).unwrap();
            memory.activate(&expected).unwrap();
            assert_eq!(private.state_hash(), memory.state_hash());
            assert_eq!(
                private.descriptor().encode().unwrap(),
                shared.descriptor().encode().unwrap()
            );
            assert_eq!(
                objects(&shared_dir.0, 0o444),
                objects(&private_dir.0, 0o400)
            );
            let selected = private.descriptor();
            drop(private);
            private = PagedLedger::open_selected(
                &private_dir.0,
                memory.descriptor().clone(),
                &selected,
                page_store::ReadAccess::OwnerReadOnly,
            )
            .unwrap();
        }
    }

    #[test]
    #[ignore = "genuine native public fixture; run optimized component slot"]
    fn ordinary_full_memory_paged_differential_empty_duplicates_reopen_and_suffix() {
        let (c, mut memory, entry) = fixture();
        let d = Directory::new();
        let mut paged = PagedLedger::import_genesis(&d.0, &memory).unwrap();
        assert_eq!(paged.state_hash(), memory.state_hash());
        assert_eq!(paged.root(), memory.root());
        for (height, entries) in [(1, vec![entry]), (2, vec![]), (3, vec![])] {
            let before = paged.descriptor();
            let prepared_memory = memory.prepare(&c, height, &entries).unwrap();
            let prepared = paged.prepare(&c, height, &entries).unwrap();
            assert_eq!(paged.state_hash(), before.state_hash());
            assert_eq!(prepared.state_hash(), prepared_memory.state_hash());
            assert_eq!(prepared.root(), prepared_memory.root());
            assert_eq!(prepared.input_hash(), prepared_memory.input_hash());
            assert!(paged.last_candidate_tree_work().is_some());
            // A rejected attempt must not inherit this successful candidate's
            // counters. Evaluation has not touched the candidate tree at all.
            assert!(matches!(
                paged.prepare(&c, height + 2, &[]),
                Err(LedgerError::Height)
            ));
            assert_eq!(
                paged.last_candidate_tree_work(),
                Some(TreePageWork::default())
            );
            if height == 1 {
                // Missing candidate directory produces an IO failure with
                // unknown partial-open work, never a fabricated measured zero.
                let orchard = d.0.join("orchard");
                let withheld = d.0.join("withheld-orchard");
                std::fs::rename(&orchard, &withheld).unwrap();
                let failed = paged.prepare(&c, height, &[]);
                std::fs::rename(&withheld, &orchard).unwrap();
                assert!(failed.is_err());
                assert_eq!(paged.last_candidate_tree_work(), None);
                assert_eq!(paged.state_hash(), before.state_hash());
            }
            memory.activate(&prepared_memory).unwrap();
            let selected_before = paged.tree_work().unwrap();
            paged.activate(&prepared).unwrap();
            let selected_after = paged.tree_work().unwrap();
            assert_eq!(selected_after.witnesses, selected_before.witnesses);
            assert!(selected_after.pages_read >= selected_before.pages_read);
            assert!(selected_after.bytes_read >= selected_before.bytes_read);
            assert_eq!(paged.state_hash(), memory.state_hash());
            for (index, root) in memory.accepted_roots().iter().enumerate() {
                assert_eq!(paged.root_at(index as u64).unwrap(), *root);
            }
            for (position, cm) in memory.commitments().iter().enumerate() {
                assert_eq!(paged.commitment(position as u64).unwrap(), *cm);
                assert_eq!(
                    paged.witness(position as u64).unwrap().auth_path(),
                    memory.tree().witness(position as u64).unwrap().auth_path()
                );
            }
            for (nf, tx) in memory.spends() {
                assert_eq!(paged.spend(nf).unwrap(), Some(*tx));
            }
            for (tx, pos) in memory.applied() {
                assert_eq!(paged.applied(tx).unwrap(), Some(*pos));
            }
            let encoded = paged.descriptor().encode().unwrap();
            let head = PagedStateDescriptor::decode(&encoded).unwrap();
            paged = PagedLedger::open(&d.0, memory.descriptor().bytes(), &head).unwrap();
        }
        let row = paged.payment(0).unwrap();
        let expected = &memory.committed_payments()[0];
        assert_eq!(row.payment, expected.payment().bytes());
        assert_eq!(row.first_position, expected.first_position());
    }
    #[test]
    #[ignore = "genuine v2 genesis/recovery proofs and signatures; run optimized component slot"]
    fn genuine_v2_seal_resolve_paged_memory_exact_hash_fee_scope_and_raw_proof_reopen() {
        use cec_core::recovery_v2::{Report, Seal};
        use cec_crypto::{
            FullViewingKey, PaymentOutput, Scope, SpendInput, SpendingKey, generate_spending_key,
        };
        use ed25519_dalek::{Signer, SigningKey};
        use libp2p_identity::Keypair;
        let members=(0..4u8).map(|i|json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+60;32]).verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes([i+120;32]).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
        let key = generate_spending_key();
        let view = FullViewingKey::from(&key);
        let raw=cj::encode(&json!({"schema_version":"cec-network-descriptor-v2","protocol_version":0,"epoch":0,"recovery_contract":crate::RECOVERY_V2_CONTRACT,"network_nonce_hex":hex::encode(sha2::Sha256::digest(key.to_bytes())),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),"roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":1048576,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
        let c = NativeCrypto::checked_new().unwrap();
        let descriptor = NetworkDescriptor::parse(&raw).unwrap();
        let artifacts = crate::generate_genesis(
            &c,
            &descriptor,
            &[
                PaymentOutput::new(view.address_at(0u32, Scope::External), 100),
                PaymentOutput::new(view.address_at(1u32, Scope::External), 100),
            ],
        )
        .unwrap();
        let mut memory =
            Ledger::initialize(&c, &raw, &artifacts.metadata, &artifacts.bundles).unwrap();
        let directory = Directory::new();
        let mut paged = PagedLedger::import_genesis(&directory.0, &memory).unwrap();
        let notes = memory.genesis_entries()[0].trial_decrypt(&view.to_ivk(Scope::External));
        assert_eq!(notes.len(), 2);
        let inputs = notes
            .iter()
            .map(|n| SpendInput {
                spending_key: SpendingKey::from_bytes(*key.to_bytes()).unwrap(),
                note: n.note.clone(),
                path: memory.tree().witness(n.action_index as u64).unwrap(),
            })
            .collect::<Vec<_>>();
        let payment = c
            .build_recovery_payment(
                &memory.payment_context(),
                &inputs,
                &[PaymentOutput::new(
                    view.address_at(2u32, Scope::Internal),
                    199,
                )],
                memory.tree().root(),
            )
            .unwrap();
        let seal = Seal {
            context: memory.context(),
            payment: payment.clone(),
        };
        let seal_id = seal.id().unwrap();
        let entry = seal.encode_entry().unwrap();
        let a = memory.prepare(&c, 1, &[entry.clone()]).unwrap();
        let b = paged.prepare(&c, 1, &[entry]).unwrap();
        assert_eq!(a.state_hash(), b.state_hash());
        memory.activate(&a).unwrap();
        paged.activate(&b).unwrap();
        assert_eq!(paged.root_at(0).unwrap(), paged.root_at(1).unwrap());
        assert_eq!(paged.seal(&seal_id).unwrap().unwrap().payment, payment);
        let second_payment = c
            .build_recovery_payment(
                &memory.payment_context(),
                &inputs,
                &[PaymentOutput::new(
                    view.address_at(3u32, Scope::Internal),
                    199,
                )],
                memory.tree().root(),
            )
            .unwrap();
        let second_seal = Seal {
            context: memory.context(),
            payment: second_payment.clone(),
        };
        let second_id = second_seal.id().unwrap();
        assert_ne!(seal_id, second_id);
        let second_entry = second_seal.encode_entry().unwrap();
        let a = memory.prepare(&c, 2, &[second_entry.clone()]).unwrap();
        let b = paged.prepare(&c, 2, &[second_entry]).unwrap();
        assert_eq!(a.state_hash(), b.state_hash());
        memory.activate(&a).unwrap();
        paged.activate(&b).unwrap();
        let scope = *memory.recovery_seal(&seal_id).unwrap().scope();
        let mut expected = vec![seal_id, second_id];
        expected.sort_unstable();
        assert_eq!(paged.unresolved_seals(None, 16).unwrap().rows, expected);
        for nf in &scope {
            assert_eq!(paged.sealed_by(nf).unwrap(), Some(seal_id));
            assert_eq!(
                paged
                    .unresolved_seals_for_nullifier(nf, None, 16)
                    .unwrap()
                    .rows,
                expected
            );
            let first = paged.unresolved_seals_for_nullifier(nf, None, 1).unwrap();
            assert_eq!(first.rows, expected[..1]);
            let last = paged
                .unresolved_seals_for_nullifier(nf, first.next.as_ref(), 1)
                .unwrap();
            assert_eq!(last.rows, expected[1..]);
            assert!(last.next.is_none());
        }
        let both_unresolved = paged.descriptor();
        let stored = memory.recovery_seal(&seal_id).unwrap();
        let reports = (0..descriptor.roster().quorum())
            .map(|i| {
                let mut r = Report {
                    context: memory.context(),
                    seal_id,
                    seal_height: stored.first_height(),
                    scope: *stored.scope(),
                    signer: i as u32,
                    candidates: vec![],
                    signature: [0; 64],
                };
                r.signature = SigningKey::from_bytes(&[i as u8 + 1; 32])
                    .sign(&r.statement().unwrap())
                    .to_bytes();
                r
            })
            .collect::<Vec<_>>();
        let resolve = memory
            .build_recovery_resolve(&c, &seal_id, reports.clone(), vec![])
            .unwrap();
        let paged_resolve = paged
            .build_recovery_resolve(&c, &seal_id, reports, vec![])
            .unwrap();
        assert_eq!(
            resolve.encode_entry().unwrap(),
            paged_resolve.encode_entry().unwrap()
        );
        let entry = resolve.encode_entry().unwrap();
        let a = memory.prepare(&c, 3, &[entry.clone()]).unwrap();
        let b = paged.prepare(&c, 3, &[entry]).unwrap();
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.root(), b.root());
        assert_eq!(a.input_hash(), b.input_hash());
        memory.activate(&a).unwrap();
        paged.activate(&b).unwrap();
        assert_eq!(
            paged.descriptor().recovery_digest(),
            memory.recovery_state_digest()
        );
        assert_eq!(paged.summary().burned, memory.burned());
        assert_eq!(
            paged.payment(0).unwrap().payment,
            memory.committed_payments()[0].payment().bytes()
        );
        assert_eq!(
            paged.unresolved_seals(None, 16).unwrap().rows,
            vec![second_id]
        );
        for nf in &scope {
            assert_eq!(
                paged
                    .unresolved_seals_for_nullifier(nf, None, 16)
                    .unwrap()
                    .rows,
                vec![second_id]
            );
            assert_eq!(paged.sealed_by(nf).unwrap(), Some(seal_id));
        }
        let reports = (0..descriptor.roster().quorum())
            .map(|i| {
                let mut report = Report {
                    context: memory.context(),
                    seal_id: second_id,
                    seal_height: 2,
                    scope,
                    signer: i as u32,
                    candidates: vec![],
                    signature: [0; 64],
                };
                report.signature = SigningKey::from_bytes(&[i as u8 + 1; 32])
                    .sign(&report.statement().unwrap())
                    .to_bytes();
                report
            })
            .collect::<Vec<_>>();
        let second_resolve = memory
            .build_recovery_resolve(&c, &second_id, reports.clone(), vec![])
            .unwrap();
        assert_eq!(
            second_resolve.encode_entry().unwrap(),
            paged
                .build_recovery_resolve(&c, &second_id, reports, vec![])
                .unwrap()
                .encode_entry()
                .unwrap()
        );
        let entry = second_resolve.encode_entry().unwrap();
        let a = memory.prepare(&c, 4, &[entry.clone()]).unwrap();
        let b = paged.prepare(&c, 4, &[entry]).unwrap();
        assert_eq!(a.state_hash(), b.state_hash());
        memory.activate(&a).unwrap();
        paged.activate(&b).unwrap();
        assert!(paged.unresolved_seals(None, 16).unwrap().rows.is_empty());
        for nf in &scope {
            assert!(
                paged
                    .unresolved_seals_for_nullifier(nf, None, 16)
                    .unwrap()
                    .rows
                    .is_empty()
            );
            assert_eq!(paged.sealed_by(nf).unwrap(), Some(seal_id));
        }
        // Old rooted DATA remains readable; deleting current refs deletes no
        // historical Seal/proof object or prior unresolved generation.
        let mut historical = PagedLedger::open(&directory.0, &raw, &both_unresolved).unwrap();
        assert_eq!(
            historical.unresolved_seals(None, 16).unwrap().rows,
            expected
        );
        assert_eq!(
            paged.seal(&second_id).unwrap().unwrap().payment,
            second_payment
        );
        let counters = paged.work();
        assert!(counters.recovery_rows_loaded > 0);
        assert!(counters.recovery_digest_bytes > 0);
        let head = PagedStateDescriptor::decode(&paged.public_root_descriptor().unwrap()).unwrap();
        let mut reopened = PagedLedger::open(&directory.0, &raw, &head).unwrap();
        let retained = reopened.seal(&seal_id).unwrap().unwrap();
        assert_eq!(retained.payment, payment);
        assert_eq!(retained.disposition, Some(Disposition::RecoverySelected));
        assert!(retained.resolve_applied);
        assert!(matches!(
            reopened.prepare(&c, 5, &[resolve.encode_entry().unwrap()]),
            Err(LedgerError::Spent)
        ));
    }
    #[test]
    fn compact_seal_codec_retains_terminal_metadata_without_loading_proof() {
        let data = SealData {
            seal_id: [1; 32],
            payment: vec![7; cec_crypto::PAYMENT_BYTES],
            recovery_id: [2; 32],
            scope: [[3; 32], [4; 32]],
            first_height: 10,
            resolve_applied: true,
            disposition: Some(Disposition::RecoverySelected),
            selected: vec![[2; 32]],
        };
        let encoded = seal_encode(&data).unwrap();
        assert!(encoded.len() < 1024);
        let restored = seal_decode(&encoded).unwrap();
        assert!(restored.payment.is_empty());
        assert_eq!(restored.seal_id, data.seal_id);
        assert_eq!(restored.disposition, data.disposition);
        assert_eq!(restored.selected, data.selected);
        let mut corrupt = decode(&encoded, 1024).unwrap();
        corrupt["resolve_applied"] = json!(false);
        assert!(seal_decode(&encode(&corrupt).unwrap()).is_err());
    }
    #[test]
    #[ignore = "genuine native public fixture; run optimized component slot"]
    fn descriptor_counts_and_dense_missing_rows_fail_closed_without_changing_head() {
        let (_c, memory, _) = fixture();
        let d = Directory::new();
        let mut paged = PagedLedger::import_genesis(&d.0, &memory).unwrap();
        let original = paged.descriptor().encode().unwrap();
        let mut bad = decode(&original, 128 * 1024).unwrap();
        bad["spent_count"] = json!(memory.spends().len() as u64 + 1);
        assert!(PagedStateDescriptor::decode(&encode(&bad).unwrap()).is_err());
        for missing in [UNRESOLVED_BY_NF, UNRESOLVED] {
            let mut bad = decode(&original, 128 * 1024).unwrap();
            bad["indexes"].as_array_mut().unwrap().remove(missing);
            assert!(PagedStateDescriptor::decode(&encode(&bad).unwrap()).is_err());
        }
        let mut legacy = decode(&original, 128 * 1024).unwrap();
        legacy["indexes"].as_array_mut().unwrap().truncate(10);
        assert!(PagedStateDescriptor::decode(&encode(&legacy).unwrap()).is_err());
        // A present but foreign derived root cannot be hidden by a correct
        // root count; restore validates all twelve namespaces before returning.
        let mut foreign = paged.descriptor();
        foreign.roots[UNRESOLVED] = foreign.roots[UNRESOLVED_BY_NF].clone();
        assert!(PagedLedger::open(&d.0, memory.descriptor().bytes(), &foreign).is_err());
        let root = paged.head.roots[COMMITMENTS].clone();
        let forbidden = paged.stores[COMMITMENTS].apply(
            &root,
            &[Change::Delete(key_u64(0))],
            Budget::default(),
        );
        assert!(forbidden.is_err());
        assert_eq!(paged.descriptor().encode().unwrap(), original);
        assert!(paged.commitment(memory.tree_size()).is_err());
    }
}
