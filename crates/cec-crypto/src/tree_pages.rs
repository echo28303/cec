//! Public complete-chain NAM tree pages; these are not private wallet indexes.
//! Four tiers each cover eight NAM levels. Every immutable page contains at
//! most 256 entries, and root/witness/append work never loads historical leaves.
//! A descriptor is storage metadata, not verification authority: its length and
//! root must be bound by the caller to independently authenticated ledger state.
use crate::nam_tree;
use orchard::tree::{Anchor, MerkleHashOrchard, MerklePath};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Numeric persistence budget; no ledger, signing or replay authority. Opt-in
/// users reserve the simultaneous temporary/alias peak before creating a path.
#[derive(Clone, Copy, Debug)]
pub struct PublicationGrowth {
    pub bytes: u64,
    pub files: u64,
    pub retained_bytes: i64,
    pub retained_files: i64,
    pub height: Option<u64>,
}
pub trait PublicationPermit {
    /// Actual simultaneous new bytes/paths since this batch began, never its
    /// reserved estimate. Called after actual writes/link/rename/remove events.
    fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()>;
    fn published(self: Box<Self>) -> std::result::Result<(), ()>;
}
pub type PublicationBudget = Arc<
    dyn Fn(&Path, PublicationGrowth) -> std::result::Result<Box<dyn PublicationPermit>, ()>
        + Send
        + Sync,
>;

/// Access for newly published immutable local objects; never root authority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReadAccess {
    #[default]
    SharedReadOnly,
    OwnerReadOnly,
}
impl ReadAccess {
    pub const fn mode(self) -> u32 {
        match self {
            Self::SharedReadOnly => 0o444,
            Self::OwnerReadOnly => 0o400,
        }
    }
}

/// Optional local observation fallback. A required operational callback always
/// wins, including a dead/refused authority; instrumentation never substitutes.
pub fn publication_budget(
    path: &Path,
    operational: Option<PublicationBudget>,
) -> Option<PublicationBudget> {
    if operational.is_some() {
        return operational;
    }
    #[cfg(feature = "local-fault-tests")]
    if let Ok(registry) = publication_observers().lock() {
        return registry
            .iter()
            .filter(|(root, _)| path.starts_with(root))
            .max_by_key(|(root, _)| root.components().count())
            .map(|(_, budget)| budget.clone());
    }
    let _ = path;
    None
}
#[cfg(feature = "local-fault-tests")]
fn publication_observers()
-> &'static std::sync::Mutex<std::collections::BTreeMap<PathBuf, PublicationBudget>> {
    static OBSERVERS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<PathBuf, PublicationBudget>>,
    > = std::sync::OnceLock::new();
    OBSERVERS.get_or_init(Default::default)
}
#[cfg(feature = "local-fault-tests")]
pub struct PublicationObserverLease(PathBuf);
#[cfg(feature = "local-fault-tests")]
impl Drop for PublicationObserverLease {
    fn drop(&mut self) {
        if let Ok(mut registry) = publication_observers().lock() {
            registry.remove(&self.0);
        }
    }
}
#[cfg(feature = "local-fault-tests")]
pub fn register_publication_observer(
    root: &Path,
    budget: PublicationBudget,
) -> std::result::Result<PublicationObserverLease, ()> {
    if !root.is_absolute()
        || root
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(());
    }
    let mut registry = publication_observers().lock().map_err(|_| ())?;
    if registry.contains_key(root) {
        return Err(());
    }
    registry.insert(root.into(), budget);
    Ok(PublicationObserverLease(root.into()))
}

const DEPTH: u8 = 32;
const STRIDE: u8 = 8;
const FANOUT: usize = 256;
const CAPACITY: u64 = 1_u64 << DEPTH;
/// Finite per-call working-set bound; this is not a consensus checkpoint limit.
/// A legal recovery-v2 Resolve can flatten to 2,050 commitments. The common
/// evaluator must chunk larger append sets within one unselected checkpoint,
/// exposing only the final descriptor/root when that checkpoint is committed.
pub const MAX_PAGED_APPEND: usize = 2048;
const MAX_CACHE: usize = 64;
const MAGIC: &[u8; 8] = b"NAMTREE1";
const HEADER: usize = 8 + 1 + 8 + 8 + 2;
const REFERENCE_BYTES: usize = 32 + 32 + 8;
const MAX_PAGE: usize = HEADER + FANOUT * REFERENCE_BYTES;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, thiserror::Error)]
pub enum TreePageError {
    #[error("TREE_PAGE_IO")]
    Io(#[source] std::io::Error),
    #[error("TREE_PAGE_MISSING")]
    MissingPage,
    #[error("TREE_PAGE_CORRUPT")]
    Corrupt,
    #[error("TREE_PAGE_SYMLINK_OR_WRITABLE_OBJECT")]
    UnsafePath,
    #[error("TREE_PAGE_RESOURCE_LIMIT")]
    Limit,
    #[error("TREE_INVALID_COMMITMENT")]
    Commitment,
    #[error("TREE_CAPACITY_EXCEEDED")]
    TreeFull,
    #[error("TREE_INVALID_WITNESS_POSITION")]
    Position,
}
pub type Result<T> = std::result::Result<T, TreePageError>;
fn io<T>(result: std::io::Result<T>) -> Result<T> {
    result.map_err(TreePageError::Io)
}
fn ensure(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(TreePageError::Corrupt)
    }
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn node(bytes: &[u8; 32]) -> Result<MerkleHashOrchard> {
    nam_tree::node(bytes).ok_or(TreePageError::Corrupt)
}
fn leaf(bytes: &[u8; 32]) -> Result<MerkleHashOrchard> {
    nam_tree::leaf(bytes).ok_or(TreePageError::Commitment)
}
fn checked_append_len(len: u64, count: u64) -> Result<u64> {
    len.checked_add(count)
        .filter(|next| *next <= CAPACITY)
        .ok_or(TreePageError::TreeFull)
}
fn span(height: u8) -> u64 {
    1_u64 << height
}
fn root_directory(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || !path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(TreePageError::UnsafePath);
    }
    let meta = io(fs::symlink_metadata(path))?;
    if !meta.is_dir() || meta.file_type().is_symlink() || io(path.canonicalize())? != path {
        return Err(TreePageError::UnsafePath);
    }
    Ok(())
}

/// Fixed per-handle observations of existing operations. Wall intervals are
/// inclusive; exclusive intervals remove measured nested children. Logical I/O
/// counters remain in the work snapshot and do not describe device traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreePageSpan {
    pub calls: u64,
    pub successes: u64,
    pub failures: u64,
    pub incomplete: u64,
    pub wall_ns: u64,
    pub exclusive_ns: u64,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreePageObservation {
    /// Current NAM hashing; retained field name for observation consumers.
    pub orchard_compute: TreePageSpan,
    pub encode_validate: TreePageSpan,
    pub lookup_read: TreePageSpan,
    pub publication_write: TreePageSpan,
    pub file_sync: TreePageSpan,
    pub directory_sync: TreePageSpan,
}
#[derive(Clone, Copy)]
enum ObservationStage {
    OrchardCompute,
    EncodeValidate,
    LookupRead,
    PublicationWrite,
    FileSync,
    DirectorySync,
}
impl TreePageObservation {
    fn span_mut(&mut self, stage: ObservationStage) -> &mut TreePageSpan {
        match stage {
            ObservationStage::OrchardCompute => &mut self.orchard_compute,
            ObservationStage::EncodeValidate => &mut self.encode_validate,
            ObservationStage::LookupRead => &mut self.lookup_read,
            ObservationStage::PublicationWrite => &mut self.publication_write,
            ObservationStage::FileSync => &mut self.file_sync,
            ObservationStage::DirectorySync => &mut self.directory_sync,
        }
    }
    fn exclusive_ns(&self) -> u64 {
        [
            self.orchard_compute.exclusive_ns,
            self.encode_validate.exclusive_ns,
            self.lookup_read.exclusive_ns,
            self.publication_write.exclusive_ns,
            self.file_sync.exclusive_ns,
            self.directory_sync.exclusive_ns,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }
}
// One fixed aggregate per handle, with no records or timestamps per hash/leaf.
// A guard records unwound/omitted tails separately from returned failures.
type Observations = std::sync::Arc<std::sync::Mutex<TreePageObservation>>;
struct ObservationGuard {
    observations: Observations,
    stage: ObservationStage,
    started: std::time::Instant,
    children_before: u64,
    success: Option<bool>,
}
impl ObservationGuard {
    fn new(observations: &Observations, stage: ObservationStage) -> Self {
        let children_before = observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .exclusive_ns();
        Self {
            observations: observations.clone(),
            stage,
            started: std::time::Instant::now(),
            children_before,
            success: None,
        }
    }
}
impl Drop for ObservationGuard {
    fn drop(&mut self) {
        let wall_ns = self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let mut observations = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let children = observations
            .exclusive_ns()
            .saturating_sub(self.children_before);
        let span = observations.span_mut(self.stage);
        span.calls = span.calls.saturating_add(1);
        span.wall_ns = span.wall_ns.saturating_add(wall_ns);
        span.exclusive_ns = span
            .exclusive_ns
            .saturating_add(wall_ns.saturating_sub(children));
        match self.success {
            Some(true) => span.successes = span.successes.saturating_add(1),
            Some(false) => span.failures = span.failures.saturating_add(1),
            None => span.incomplete = span.incomplete.saturating_add(1),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreePageWork {
    pub pages_read: u64,
    /// Actual bytes returned by application file reads, including partial reads.
    /// This is not physical device bandwidth or an OS-cache-miss estimate.
    pub bytes_read: u64,
    pub pages_written: u64,
    /// Exact existing objects authenticated and reused, never overwritten.
    pub publication_reuses: u64,
    /// Actual bytes accepted by application writes, including partial writes.
    pub bytes_written: u64,
    pub object_hash_calls: u64,
    /// Current NAM hashes; retained field name for observation consumers.
    pub orchard_hash_calls: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    /// LRU capacity evictions; explicit republish revalidation removals excluded.
    pub cache_evictions: u64,
    /// Successful file and directory fsync calls; failures do not count here.
    pub synchronous_flushes: u64,
    pub file_flush_attempts: u64,
    pub file_flushes: u64,
    /// Includes failed attempts, allowing exact retry evidence for directory binds.
    pub directory_flush_attempts: u64,
    pub directory_flushes: u64,
    pub witnesses: u64,
}
fn add(counter: &mut u64, amount: u64) -> Result<()> {
    *counter = counter.checked_add(amount).ok_or(TreePageError::Limit)?;
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reference {
    object: [u8; 32],
    hash: [u8; 32],
    count: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreePageDescriptor {
    root: Option<Reference>,
}
impl TreePageDescriptor {
    pub fn empty() -> Self {
        Self { root: None }
    }
    pub fn len(&self) -> u64 {
        self.root.map_or(0, |r| r.count)
    }
    pub fn is_empty(&self) -> bool {
        self.root.is_none()
    }
    pub fn root(&self) -> Result<Anchor> {
        Ok(self
            .root
            .map(|r| node(&r.hash))
            .transpose()?
            .unwrap_or_else(|| nam_tree::empty_root(DEPTH))
            .into())
    }
    /// Fixed 81-byte format. Hash this encoding inside the authoritative store;
    /// accepting a descriptor does not independently authenticate chain history.
    pub fn encode(&self) -> Vec<u8> {
        let mut raw = b"NAMTD001".to_vec();
        raw.push(u8::from(self.root.is_some()));
        let r = self.root.unwrap_or(Reference {
            object: [0; 32],
            hash: [0; 32],
            count: 0,
        });
        raw.extend(r.object);
        raw.extend(r.hash);
        raw.extend(r.count.to_le_bytes());
        raw
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        ensure(raw.len() == 81 && &raw[..8] == b"NAMTD001" && raw[8] <= 1)?;
        let object = raw[9..41].try_into().map_err(|_| TreePageError::Corrupt)?;
        let hash = raw[41..73].try_into().map_err(|_| TreePageError::Corrupt)?;
        let count = u64::from_le_bytes(raw[73..81].try_into().map_err(|_| TreePageError::Corrupt)?);
        if raw[8] == 0 {
            ensure(object == [0; 32] && hash == [0; 32] && count == 0)?;
            Ok(Self::empty())
        } else {
            ensure((1..=CAPACITY).contains(&count))?;
            node(&hash)?;
            Ok(Self {
                root: Some(Reference {
                    object,
                    hash,
                    count,
                }),
            })
        }
    }
}
#[derive(Clone)]
enum Entries {
    Leaves(Vec<[u8; 32]>),
    Children(Vec<Reference>),
}
#[derive(Clone)]
struct Page {
    height: u8,
    start: u64,
    count: u64,
    entries: Entries,
}
impl Page {
    fn hashes(&self) -> Result<Vec<MerkleHashOrchard>> {
        match &self.entries {
            Entries::Leaves(leaves) => leaves.iter().map(leaf).collect(),
            Entries::Children(children) => children.iter().map(|r| node(&r.hash)).collect(),
        }
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.shape()?;
        let mut raw = MAGIC.to_vec();
        raw.push(self.height);
        raw.extend(self.start.to_le_bytes());
        raw.extend(self.count.to_le_bytes());
        let n = match &self.entries {
            Entries::Leaves(v) => v.len(),
            Entries::Children(v) => v.len(),
        };
        raw.extend((n as u16).to_le_bytes());
        match &self.entries {
            Entries::Leaves(leaves) => {
                for l in leaves {
                    raw.extend(l);
                }
            }
            Entries::Children(children) => {
                for r in children {
                    raw.extend(r.object);
                    raw.extend(r.hash);
                    raw.extend(r.count.to_le_bytes());
                }
            }
        }
        Ok(raw)
    }
    fn shape(&self) -> Result<()> {
        ensure(matches!(self.height, 8 | 16 | 24 | 32))?;
        let capacity = span(self.height);
        ensure(
            self.start % capacity == 0
                && self
                    .start
                    .checked_add(capacity)
                    .is_some_and(|end| end <= CAPACITY)
                && self.count > 0
                && self.count <= capacity,
        )?;
        match &self.entries {
            Entries::Leaves(v) => {
                ensure(self.height == 8 && v.len() == self.count as usize && v.len() <= FANOUT)?;
                for l in v {
                    leaf(l)?;
                }
            }
            Entries::Children(v) => {
                ensure(self.height > 8)?;
                let child_span = span(self.height - STRIDE);
                let expected = self.count.div_ceil(child_span) as usize;
                ensure(v.len() == expected && v.len() <= FANOUT)?;
                let mut objects = BTreeSet::new();
                for (i, r) in v.iter().enumerate() {
                    ensure(objects.insert(r.object))?;
                    ensure(r.count == (self.count - (i as u64) * child_span).min(child_span))?;
                    node(&r.hash)?;
                }
            }
        }
        Ok(())
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        ensure(raw.len() >= HEADER && raw.len() <= MAX_PAGE && &raw[..8] == MAGIC)?;
        let height = raw[8];
        let start = u64::from_le_bytes(raw[9..17].try_into().map_err(|_| TreePageError::Corrupt)?);
        let count = u64::from_le_bytes(raw[17..25].try_into().map_err(|_| TreePageError::Corrupt)?);
        let n = u16::from_le_bytes(raw[25..27].try_into().map_err(|_| TreePageError::Corrupt)?)
            as usize;
        ensure((1..=FANOUT).contains(&n) && matches!(height, 8 | 16 | 24 | 32))?;
        let width = if height == 8 { 32 } else { REFERENCE_BYTES };
        ensure(raw.len() == HEADER + n * width)?;
        let entries = if height == 8 {
            Entries::Leaves(
                raw[HEADER..]
                    .chunks_exact(32)
                    .map(|b| b.try_into().map_err(|_| TreePageError::Corrupt))
                    .collect::<Result<_>>()?,
            )
        } else {
            Entries::Children(
                raw[HEADER..]
                    .chunks_exact(REFERENCE_BYTES)
                    .map(|b| {
                        Ok(Reference {
                            object: b[..32].try_into().map_err(|_| TreePageError::Corrupt)?,
                            hash: b[32..64].try_into().map_err(|_| TreePageError::Corrupt)?,
                            count: u64::from_le_bytes(
                                b[64..72].try_into().map_err(|_| TreePageError::Corrupt)?,
                            ),
                        })
                    })
                    .collect::<Result<_>>()?,
            )
        };
        let page = Self {
            height,
            start,
            count,
            entries,
        };
        page.shape()?;
        Ok(page)
    }
    /// Independent scalar test oracle; production uses the retained checked levels.
    #[cfg(test)]
    /// Current scalar NAM hash schedule, with implicit empty subtrees.
    /// Eight levels of this page are rebuilt from at most 256 supplied hashes.
    fn root_and_path(
        &self,
        index: Option<usize>,
        work: &mut TreePageWork,
    ) -> Result<(MerkleHashOrchard, [MerkleHashOrchard; 8])> {
        let base = self.height - STRIDE;
        let mut hashes = self.hashes()?;
        let mut pos = index.unwrap_or(0);
        let mut path = [nam_tree::empty_root(0); 8];
        for local in 0..STRIDE {
            let level = base + local;
            let empty = nam_tree::empty_root(level);
            path[local as usize] = hashes.get(pos ^ 1).copied().unwrap_or(empty);
            let mut parents = Vec::with_capacity(hashes.len().div_ceil(2));
            for pair in hashes.chunks(2) {
                parents.push(nam_tree::combine(
                    level,
                    &pair[0],
                    pair.get(1).unwrap_or(&empty),
                ));
                add(&mut work.orchard_hash_calls, 1)?;
            }
            hashes = parents;
            pos /= 2;
        }
        ensure(hashes.len() == 1)?;
        Ok((hashes[0], path))
    }
}

/// A page and its derived levels move together and become trusted only after
/// the caller authenticates canonical bytes, object identity and reference shape.
/// Level zero stays in Page::entries. Levels 1..8 contain at most 255 nodes in
/// one exact-size allocation; no current descriptor or witness is cached here.
struct CachedPage {
    page: Page,
    levels: Box<[MerkleHashOrchard]>,
}
impl std::ops::Deref for CachedPage {
    type Target = Page;
    fn deref(&self) -> &Page {
        &self.page
    }
}
impl CachedPage {
    fn derive(page: Page, work: &mut TreePageWork) -> Result<Self> {
        let mut hashes = page.hashes()?;
        let mut width = hashes.len();
        let mut nodes = 0;
        for _ in 0..STRIDE {
            width = width.div_ceil(2);
            nodes += width;
        }
        let mut levels = Vec::with_capacity(nodes);
        for local in 0..STRIDE {
            let level = page.height - STRIDE + local;
            let empty = nam_tree::empty_root(level);
            let parents = hashes.len().div_ceil(2);
            // Reuse the level-zero construction buffer. Earlier parent writes
            // cannot overwrite a later pair, preserving the scalar schedule.
            for parent in 0..parents {
                let left = hashes[2 * parent];
                let right = hashes.get(2 * parent + 1).copied().unwrap_or(empty);
                hashes[parent] = nam_tree::combine(level, &left, &right);
                add(&mut work.orchard_hash_calls, 1)?;
            }
            hashes.truncate(parents);
            levels.extend_from_slice(&hashes);
        }
        ensure(hashes.len() == 1)?;
        Ok(Self {
            page,
            levels: levels.into_boxed_slice(),
        })
    }
    fn root(&self) -> MerkleHashOrchard {
        // derive accepts only an eight-level reduction ending in one node.
        self.levels[self.levels.len() - 1]
    }
    fn path(&self, mut index: usize) -> Result<[MerkleHashOrchard; 8]> {
        let mut width = match &self.entries {
            Entries::Leaves(v) => v.len(),
            Entries::Children(v) => v.len(),
        };
        ensure(index < width)?;
        let base = self.height - STRIDE;
        let mut path = [nam_tree::empty_root(0); 8];
        path[0] = match &self.entries {
            Entries::Leaves(v) => v.get(index ^ 1).map(leaf).transpose()?,
            Entries::Children(v) => v.get(index ^ 1).map(|r| node(&r.hash)).transpose()?,
        }
        .unwrap_or_else(|| nam_tree::empty_root(base));
        let mut offset = 0;
        for local in 1..STRIDE {
            width = width.div_ceil(2);
            index /= 2;
            path[local as usize] = if (index ^ 1) < width {
                self.levels[offset + (index ^ 1)]
            } else {
                nam_tree::empty_root(base + local)
            };
            offset += width;
        }
        Ok(path)
    }
}

/// Mutable descriptor handle over immutable public objects. Each handle owns a
/// strictly bounded LRU. The surrounding authoritative ledger owns commit order;
/// an append writes new objects before changing this handle's selected descriptor.
pub struct PagedCommitmentTree {
    directory: PathBuf,
    descriptor: TreePageDescriptor,
    cache: VecDeque<([u8; 32], Arc<CachedPage>)>,
    cache_limit: usize,
    append_limit: usize,
    work: TreePageWork,
    observations: Option<Observations>,
    publication_budget: Option<PublicationBudget>,
    read_access: ReadAccess,
    #[cfg(test)]
    fail_next_directory_sync: bool,
}
impl PagedCommitmentTree {
    /// Validate only native object framing, shape and canonical NAM fields.
    /// This does not authenticate a selected root, context or monetary history.
    pub fn validate_page_encoding(raw: &[u8]) -> Result<()> {
        Page::decode(raw).map(|_| ())
    }
    pub fn set_publication_budget(&mut self, budget: Option<PublicationBudget>) {
        self.publication_budget = budget;
    }

    pub fn create(directory: &Path, cache_limit: usize, append_limit: usize) -> Result<Self> {
        Self::create_observed(directory, cache_limit, append_limit, false)
    }
    pub fn create_observed(
        directory: &Path,
        cache_limit: usize,
        append_limit: usize,
        observed: bool,
    ) -> Result<Self> {
        Self::create_observed_with_access(
            directory,
            cache_limit,
            append_limit,
            observed,
            ReadAccess::SharedReadOnly,
        )
    }
    pub fn create_observed_with_access(
        directory: &Path,
        cache_limit: usize,
        append_limit: usize,
        observed: bool,
        read_access: ReadAccess,
    ) -> Result<Self> {
        if !(1..=MAX_CACHE).contains(&cache_limit)
            || !(1..=MAX_PAGED_APPEND).contains(&append_limit)
        {
            return Err(TreePageError::Limit);
        }
        let parent = directory.parent().ok_or(TreePageError::UnsafePath)?;
        root_directory(parent)?;
        io(fs::create_dir(directory))?;
        let mut tree = Self::open_observed_with_access(
            directory,
            &TreePageDescriptor::empty(),
            cache_limit,
            append_limit,
            observed,
            read_access,
        )?;
        // Both the empty directory inode and its name in the already-managed
        // parent must be durable before returning a usable tree handle.
        tree.sync_directory()?;
        tree.sync_directory_at(parent)?;
        Ok(tree)
    }
    /// Explicit cold rebuild, never an admission of a retained descriptor. The
    /// caller must recompute the complete input history from genuine genesis.
    /// Unselected objects remain on disk; only objects whose exact canonical
    /// bytes are recomputed by append are authenticated and reused by publish.
    pub fn rebuild_empty_reusing_objects(
        directory: &Path,
        cache_limit: usize,
        append_limit: usize,
    ) -> Result<Self> {
        Self::rebuild_empty_reusing_objects_observed(directory, cache_limit, append_limit, false)
    }
    pub fn rebuild_empty_reusing_objects_observed(
        directory: &Path,
        cache_limit: usize,
        append_limit: usize,
        observed: bool,
    ) -> Result<Self> {
        Self::rebuild_empty_reusing_objects_observed_with_access(
            directory,
            cache_limit,
            append_limit,
            observed,
            ReadAccess::SharedReadOnly,
        )
    }
    pub fn rebuild_empty_reusing_objects_observed_with_access(
        directory: &Path,
        cache_limit: usize,
        append_limit: usize,
        observed: bool,
        read_access: ReadAccess,
    ) -> Result<Self> {
        if !(1..=MAX_CACHE).contains(&cache_limit)
            || !(1..=MAX_PAGED_APPEND).contains(&append_limit)
        {
            return Err(TreePageError::Limit);
        }
        let parent = directory.parent().ok_or(TreePageError::UnsafePath)?;
        root_directory(parent)?;
        match fs::symlink_metadata(directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Self::create_observed_with_access(
                    directory,
                    cache_limit,
                    append_limit,
                    observed,
                    read_access,
                );
            }
            Err(error) => return Err(TreePageError::Io(error)),
            Ok(_) => {}
        }
        let mut tree = Self::open_observed_with_access(
            directory,
            &TreePageDescriptor::empty(),
            cache_limit,
            append_limit,
            observed,
            read_access,
        )?;
        // An interrupted create may have made the directory visible without
        // durably binding its name. Re-establish both flushes before rebuilding.
        tree.sync_directory()?;
        tree.sync_directory_at(parent)?;
        Ok(tree)
    }
    pub fn open(
        directory: &Path,
        descriptor: &TreePageDescriptor,
        cache_limit: usize,
        append_limit: usize,
    ) -> Result<Self> {
        Self::open_observed(directory, descriptor, cache_limit, append_limit, false)
    }
    pub fn open_observed(
        directory: &Path,
        descriptor: &TreePageDescriptor,
        cache_limit: usize,
        append_limit: usize,
        observed: bool,
    ) -> Result<Self> {
        Self::open_observed_with_access(
            directory,
            descriptor,
            cache_limit,
            append_limit,
            observed,
            ReadAccess::SharedReadOnly,
        )
    }
    pub fn open_observed_with_access(
        directory: &Path,
        descriptor: &TreePageDescriptor,
        cache_limit: usize,
        append_limit: usize,
        observed: bool,
        read_access: ReadAccess,
    ) -> Result<Self> {
        if !(1..=MAX_CACHE).contains(&cache_limit)
            || !(1..=MAX_PAGED_APPEND).contains(&append_limit)
        {
            return Err(TreePageError::Limit);
        }
        root_directory(directory)?;
        TreePageDescriptor::decode(&descriptor.encode())?;
        let mut tree = Self {
            directory: directory.to_path_buf(),
            descriptor: descriptor.clone(),
            cache: VecDeque::new(),
            cache_limit,
            append_limit,
            work: TreePageWork::default(),
            observations: observed.then(Default::default),
            publication_budget: None,
            read_access,
            #[cfg(test)]
            fail_next_directory_sync: false,
        };
        if let Some(root) = descriptor.root {
            tree.load(root, DEPTH, 0)?;
        }
        Ok(tree)
    }
    pub fn descriptor(&self) -> TreePageDescriptor {
        self.descriptor.clone()
    }
    pub fn len(&self) -> u64 {
        self.descriptor.len()
    }
    pub fn is_empty(&self) -> bool {
        self.descriptor.is_empty()
    }
    pub fn root(&self) -> Result<Anchor> {
        self.descriptor.root()
    }
    /// Starts fresh opt-in aggregates for subsequent operations on this handle.
    pub fn enable_observations(&mut self) {
        self.observations = Some(Default::default());
    }
    pub fn observation(&self) -> Option<TreePageObservation> {
        self.observations
            .as_ref()
            .map(|value| *value.lock().unwrap_or_else(|error| error.into_inner()))
    }
    fn observe<T>(
        &mut self,
        stage: ObservationStage,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let mut guard = self
            .observations
            .as_ref()
            .map(|value| ObservationGuard::new(value, stage));
        let result = operation(self);
        if let Some(guard) = &mut guard {
            guard.success = Some(result.is_ok());
        }
        result
    }
    pub fn work(&self) -> TreePageWork {
        self.work
    }
    pub fn cache_pages(&self) -> usize {
        self.cache.len()
    }
    fn path(&self, id: &[u8; 32]) -> PathBuf {
        self.directory.join(format!("{}.tree", hex::encode(id)))
    }
    fn remember(&mut self, id: [u8; 32], page: Arc<CachedPage>) -> Result<()> {
        if self.cache.len() == self.cache_limit {
            self.cache.pop_front();
            add(&mut self.work.cache_evictions, 1)?;
        }
        self.cache.push_back((id, page));
        Ok(())
    }
    fn forget(&mut self, id: [u8; 32]) {
        if let Some(index) = self.cache.iter().position(|(key, _)| *key == id) {
            self.cache.remove(index);
        }
    }
    fn load(&mut self, reference: Reference, height: u8, start: u64) -> Result<Arc<CachedPage>> {
        self.observe(ObservationStage::LookupRead, |this| {
            if let Some(i) = this
                .cache
                .iter()
                .position(|(id, _)| *id == reference.object)
            {
                let (_, page) = this.cache.remove(i).ok_or(TreePageError::Corrupt)?;
                ensure(
                    page.height == height && page.start == start && page.count == reference.count,
                )?;
                // A caller's hash must match even when the object is already cached.
                ensure(page.root().to_bytes() == reference.hash)?;
                this.cache.push_back((reference.object, page.clone()));
                add(&mut this.work.cache_hits, 1)?;
                return Ok(page);
            }
            add(&mut this.work.cache_misses, 1)?;
            let path = this.path(&reference.object);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(TreePageError::MissingPage);
                }
                Err(e) => return Err(TreePageError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.mode() & 0o222 != 0 {
                return Err(TreePageError::UnsafePath);
            }
            ensure(meta.len() <= MAX_PAGE as u64)?;
            let file = io(OpenOptions::new()
                .read(true)
                .custom_flags(0x20000)
                .open(&path))?; // Linux O_NOFOLLOW.
            let opened = io(file.metadata())?;
            ensure(
                opened.is_file()
                    && opened.mode() & 0o222 == 0
                    && opened.ino() == meta.ino()
                    && opened.dev() == meta.dev()
                    && opened.len() == meta.len(),
            )?;
            let mut raw = Vec::with_capacity(meta.len() as usize);
            let mut bounded = file.take((MAX_PAGE + 1) as u64);
            let mut chunk = [0; 1024];
            loop {
                let count = io(bounded.read(&mut chunk))?;
                if count == 0 {
                    break;
                }
                add(&mut this.work.bytes_read, count as u64)?;
                raw.extend_from_slice(&chunk[..count]);
            }
            add(&mut this.work.pages_read, 1)?;
            let page = this.observe(ObservationStage::EncodeValidate, |this| {
                add(&mut this.work.object_hash_calls, 1)?;
                ensure(raw.len() <= MAX_PAGE && digest(&raw) == reference.object)?;
                let page = Page::decode(&raw)?;
                ensure(
                    page.height == height && page.start == start && page.count == reference.count,
                )?;
                Ok(page)
            })?;
            let page = Arc::new(this.derive_page(page)?);
            ensure(page.root().to_bytes() == reference.hash)?;
            this.remember(reference.object, page.clone())?;
            Ok(page)
        })
    }
    fn derive_page(&mut self, page: Page) -> Result<CachedPage> {
        self.observe(ObservationStage::OrchardCompute, |this| {
            CachedPage::derive(page, &mut this.work)
        })
    }
    fn sync_file(&mut self, file: &File) -> Result<()> {
        self.observe(ObservationStage::FileSync, |this| {
            add(&mut this.work.file_flush_attempts, 1)?;
            io(file.sync_all())?;
            add(&mut this.work.file_flushes, 1)?;
            add(&mut this.work.synchronous_flushes, 1)
        })
    }
    fn sync_directory_at(&mut self, path: &Path) -> Result<()> {
        self.observe(ObservationStage::DirectorySync, |this| {
            add(&mut this.work.directory_flush_attempts, 1)?;
            io(io(File::open(path))?.sync_all())?;
            add(&mut this.work.directory_flushes, 1)?;
            add(&mut this.work.synchronous_flushes, 1)
        })
    }
    fn sync_directory(&mut self) -> Result<()> {
        self.observe(ObservationStage::DirectorySync, |this| {
            add(&mut this.work.directory_flush_attempts, 1)?;
            #[cfg(test)]
            if std::mem::take(&mut this.fail_next_directory_sync) {
                return Err(TreePageError::Io(std::io::Error::other(
                    "injected_directory_sync_failure",
                )));
            }
            io(io(File::open(&this.directory))?.sync_all())?;
            add(&mut this.work.directory_flushes, 1)?;
            add(&mut this.work.synchronous_flushes, 1)
        })
    }
    fn publish(&mut self, page: Page) -> Result<Reference> {
        self.observe(ObservationStage::PublicationWrite, |this| {
            let page = this.derive_page(page)?;
            let hash = page.root().to_bytes();
            let (raw, object) = this.observe(ObservationStage::EncodeValidate, |this| {
                let raw = page.encode()?;
                add(&mut this.work.object_hash_calls, 1)?;
                let object = digest(&raw);
                Ok((raw, object))
            })?;
            let reference = Reference {
                object,
                hash,
                count: page.count,
            };
            let path = this.path(&object);
            // Existing objects are authenticated through the same reader; never
            // replace their bytes, permissions or aliases.
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    // Republish must inspect current durable bytes even if this
                    // process still has an authenticated older cached copy.
                    this.forget(object);
                    this.load(reference, page.height, page.start)?;
                    // A prior attempt may have linked the verified object then
                    // failed its final directory flush. Exact retry re-establishes
                    // durability rather than treating visible bytes as durable.
                    let file = io(OpenOptions::new()
                        .read(true)
                        .custom_flags(0x20000)
                        .open(&path))?;
                    this.sync_file(&file)?;
                    this.sync_directory()?;
                    add(&mut this.work.publication_reuses, 1)?;
                    return Ok(reference);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(TreePageError::Io(e)),
            }
            let publication = publication_budget(&this.directory, this.publication_budget.clone());
            let permit = publication
                .as_ref()
                .map(|budget| {
                    budget(
                        &this.directory,
                        PublicationGrowth {
                            bytes: (raw.len() as u64).checked_mul(2).ok_or(())?,
                            files: 2,
                            retained_bytes: i64::try_from(raw.len()).map_err(|_| ())?,
                            retained_files: 1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| TreePageError::Limit)?;
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let temporary = this
                .directory
                .join(format!(".tree-{}-{sequence}.pending", std::process::id()));
            let result = (|| -> Result<()> {
                let mut file = io(OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(0x20000)
                    .open(&temporary))?;
                if let Some(p) = &permit {
                    p.materialized(0, 1).map_err(|_| TreePageError::Limit)?;
                }
                let mut written = 0;
                while written < raw.len() {
                    let count = io(file.write(&raw[written..]))?;
                    if count == 0 {
                        return Err(TreePageError::Io(std::io::Error::from(
                            std::io::ErrorKind::WriteZero,
                        )));
                    }
                    add(&mut this.work.bytes_written, count as u64)?;
                    written += count;
                    if let Some(p) = &permit {
                        p.materialized(written as i64, 1)
                            .map_err(|_| TreePageError::Limit)?;
                    }
                }
                io(file.set_permissions(fs::Permissions::from_mode(this.read_access.mode())))?;
                this.sync_file(&file)?;
                match fs::hard_link(&temporary, &path) {
                    Ok(()) => {
                        add(&mut this.work.pages_written, 1)?;
                        if let Some(p) = &permit {
                            p.materialized(2 * raw.len() as i64, 2)
                                .map_err(|_| TreePageError::Limit)?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        this.forget(object);
                        this.load(reference, page.height, page.start)?;
                        add(&mut this.work.publication_reuses, 1)?;
                    }
                    Err(e) => return Err(TreePageError::Io(e)),
                }
                io(fs::remove_file(&temporary))?;
                if let Some(p) = &permit {
                    p.materialized(raw.len() as i64, 1)
                        .map_err(|_| TreePageError::Limit)?;
                }
                this.sync_directory()?;
                Ok(())
            })();
            if result.is_err() {
                let _ = fs::remove_file(&temporary);
            }
            result?;
            if let Some(p) = permit {
                p.published().map_err(|_| TreePageError::Limit)?;
            }
            // An existing object could have entered the cache during a concurrent
            // publication race; do not grow the cache with duplicate keys.
            if !this.cache.iter().any(|(id, _)| *id == object) {
                this.remember(object, Arc::new(page))?;
            }
            Ok(reference)
        })
    }
    pub fn append(&mut self, commitments: &[[u8; 32]]) -> Result<()> {
        if commitments.len() > self.append_limit {
            return Err(TreePageError::Limit);
        }
        let next = checked_append_len(self.len(), commitments.len() as u64)?;
        for commitment in commitments {
            leaf(commitment)?;
        }
        if commitments.is_empty() {
            return Ok(());
        }
        let replacement = self.append_page(self.descriptor.root, DEPTH, 0, commitments)?;
        ensure(replacement.count == next)?;
        self.descriptor.root = Some(replacement);
        Ok(())
    }
    fn append_page(
        &mut self,
        old: Option<Reference>,
        height: u8,
        start: u64,
        leaves: &[[u8; 32]],
    ) -> Result<Reference> {
        let old_count = old.map_or(0, |r| r.count);
        let count = old_count
            .checked_add(leaves.len() as u64)
            .ok_or(TreePageError::TreeFull)?;
        ensure(count <= span(height) && !leaves.is_empty())?;
        let old_page = old.map(|r| self.load(r, height, start)).transpose()?;
        let entries = if height == STRIDE {
            let mut values = match old_page.as_deref().map(|p| &p.entries) {
                Some(Entries::Leaves(v)) => v.clone(),
                None => Vec::new(),
                _ => return Err(TreePageError::Corrupt),
            };
            values.extend_from_slice(leaves);
            Entries::Leaves(values)
        } else {
            let mut children = match old_page.as_deref().map(|p| &p.entries) {
                Some(Entries::Children(v)) => v.clone(),
                None => Vec::new(),
                _ => return Err(TreePageError::Corrupt),
            };
            let child_span = span(height - STRIDE);
            let mut consumed = 0;
            let mut position = old_count;
            while consumed < leaves.len() {
                let index = (position / child_span) as usize;
                ensure(index <= children.len() && index < FANOUT)?;
                let available = child_span - position % child_span;
                let take = (leaves.len() - consumed)
                    .min(usize::try_from(available).map_err(|_| TreePageError::Limit)?);
                let child = self.append_page(
                    children.get(index).copied(),
                    height - STRIDE,
                    start + index as u64 * child_span,
                    &leaves[consumed..consumed + take],
                )?;
                if index == children.len() {
                    children.push(child);
                } else {
                    children[index] = child;
                }
                consumed += take;
                position += take as u64;
            }
            Entries::Children(children)
        };
        self.publish(Page {
            height,
            start,
            count,
            entries,
        })
    }
    /// Current NAM witness over the authenticated selected tree's exact prefix.
    pub fn nam_witness(&mut self, position: u64) -> Result<cec_nam::proof::Membership> {
        self.witness(position)
            .map(|path| nam_tree::membership(&path))
    }

    /// Canonical path bytes for existing consumers. Use `nam_witness` for the
    /// current relation; Orchard's `MerklePath::root` uses a different hash.
    pub fn witness(&mut self, position: u64) -> Result<MerklePath> {
        if position >= self.len() {
            return Err(TreePageError::Position);
        }
        let encoded = u32::try_from(position).map_err(|_| TreePageError::Position)?;
        let mut path = [nam_tree::empty_root(0); 32];
        let mut reference = self.descriptor.root.ok_or(TreePageError::Position)?;
        let mut start = 0;
        for height in [32, 24, 16, 8] {
            let page = self.load(reference, height, start)?;
            let base = height - STRIDE;
            let index = ((position - start) / span(base)) as usize;
            let siblings = page.path(index)?;
            ensure(page.root().to_bytes() == reference.hash)?;
            path[base as usize..height as usize].copy_from_slice(&siblings);
            match &page.entries {
                Entries::Children(v) => {
                    reference = *v.get(index).ok_or(TreePageError::Corrupt)?;
                    start += index as u64 * span(base);
                }
                Entries::Leaves(v) => {
                    ensure(v.get(index).is_some())?;
                }
            }
        }
        add(&mut self.work.witnesses, 1)?;
        Ok(MerklePath::from_parts(encoded, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CommitmentTree;
    struct Directory(PathBuf);
    impl Directory {
        fn fresh() -> Self {
            let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("cec-public-tree-test-{}-{seq}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn commitments(start: usize, count: usize) -> Vec<[u8; 32]> {
        (start..start + count)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
                bytes
            })
            .collect()
    }
    fn equivalent(tree: &mut PagedCommitmentTree, reference: &CommitmentTree, positions: &[u64]) {
        assert_eq!(tree.len(), reference.len());
        assert_eq!(tree.root().unwrap(), reference.root());
        for &position in positions {
            let actual = tree.witness(position).unwrap();
            let expected = reference.witness(position).unwrap();
            assert_eq!(actual.position(), expected.position());
            assert_eq!(actual.auth_path(), expected.auth_path());
            let cm = cec_nam::note::FieldBytes::new(commitments(position as usize, 1)[0]).unwrap();
            assert_eq!(
                nam_tree::membership(&actual).root(cm).bytes(),
                reference.root().to_bytes()
            );
        }
    }
    #[test]
    fn current_nam_notes_reopen_with_exact_root_witnesses_and_old_format_refusal() {
        use cec_nam::{
            note::{FieldBytes, NATIVE, Opening},
            proof::NoteTree,
        };
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let mut tree = PagedCommitmentTree::create(&objects, 4, 256).unwrap();
        let fields: Vec<_> = (0..9)
            .map(|i| {
                Opening {
                    asset: NATIVE,
                    amount: i as u64 + 1,
                    owner: FieldBytes::new(commitments(20, 1)[0]).unwrap(),
                    rho: FieldBytes::new(commitments(i, 1)[0]).unwrap(),
                }
                .commitment()
                .unwrap()
            })
            .collect();
        let leaves: Vec<_> = fields.iter().map(|cm| cm.bytes()).collect();
        tree.append(&leaves[..3]).unwrap();
        tree.append(&leaves[3..]).unwrap();
        let direct = NoteTree::new(&fields).unwrap();
        assert_eq!(tree.len(), 9);
        assert_eq!(tree.root().unwrap().to_bytes(), direct.root().bytes());
        let descriptor = tree.descriptor();
        let mut reopened = PagedCommitmentTree::open(&objects, &descriptor, 4, 256).unwrap();
        for position in [0, 2, 4, 8] {
            let witness = reopened.nam_witness(position).unwrap();
            let expected = direct.membership(position as u32).unwrap();
            assert_eq!(
                witness.siblings.map(FieldBytes::bytes),
                expected.siblings.map(FieldBytes::bytes)
            );
            assert_eq!(
                witness.root(fields[position as usize]).bytes(),
                direct.root().bytes()
            );
        }
        let old = reopened.descriptor();
        assert!(matches!(
            reopened.append(&[[0; 32]]),
            Err(TreePageError::Commitment)
        ));
        assert_eq!(reopened.descriptor(), old);
        for mut encoded in [descriptor.encode(), TreePageDescriptor::empty().encode()] {
            encoded[..8].copy_from_slice(b"CECTD001");
            assert!(matches!(
                TreePageDescriptor::decode(&encoded),
                Err(TreePageError::Corrupt)
            ));
        }
        let root = descriptor.root.unwrap();
        let mut page = fs::read(tree.path(&root.object)).unwrap();
        page[..8].copy_from_slice(b"CECTREE1");
        assert!(matches!(
            PagedCommitmentTree::validate_page_encoding(&page),
            Err(TreePageError::Corrupt)
        ));
    }

    #[test]
    fn cached_levels_match_independent_scalar_at_all_tiers_and_occupancies() {
        for height in [8, 16, 24, 32] {
            for occupancy in [1usize, 2, 3, 127, 128, 129, 255, 256] {
                let child_span = span(height - STRIDE);
                let entries = if height == STRIDE {
                    Entries::Leaves(commitments(0, occupancy))
                } else {
                    Entries::Children(
                        (0..occupancy)
                            .map(|i| {
                                let mut object = [0; 32];
                                object[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
                                Reference {
                                    object,
                                    hash: commitments(i, 1)[0],
                                    count: if i + 1 == occupancy { 1 } else { child_span },
                                }
                            })
                            .collect(),
                    )
                };
                // Upper-tier pages are arithmetic fixtures, not ledger history.
                let page = Page {
                    height,
                    start: if height == DEPTH { 0 } else { span(height) },
                    count: (occupancy as u64 - 1) * child_span + 1,
                    entries,
                };
                let page = if height == STRIDE {
                    Page {
                        count: occupancy as u64,
                        ..page
                    }
                } else {
                    page
                };
                let canonical = page.encode().unwrap();
                let parsed = Page::decode(&canonical).unwrap();
                let mut work = TreePageWork::default();
                let cached = CachedPage::derive(parsed, &mut work).unwrap();
                assert_eq!(cached.encode().unwrap(), canonical);
                assert!(cached.levels.len() <= 255);
                assert_eq!(work.orchard_hash_calls, cached.levels.len() as u64);
                for index in [0, occupancy / 2, occupancy - 1] {
                    let mut scalar_work = TreePageWork::default();
                    let (root, path) = page.root_and_path(Some(index), &mut scalar_work).unwrap();
                    assert_eq!(cached.root(), root, "height={height} occupancy={occupancy}");
                    assert_eq!(
                        cached.path(index).unwrap(),
                        path,
                        "height={height} occupancy={occupancy} index={index}"
                    );
                    assert_eq!(work.orchard_hash_calls, scalar_work.orchard_hash_calls);
                }
                assert!(matches!(
                    cached.path(occupancy),
                    Err(TreePageError::Corrupt)
                ));
            }
        }
    }

    #[test]
    fn authenticated_cached_references_reject_every_forged_binding() {
        let directory = Directory::fresh();
        let mut tree = PagedCommitmentTree::create(&directory.0.join("objects"), 4, 256).unwrap();
        tree.append(&commitments(0, 256)).unwrap();
        let reference = tree.descriptor().root.unwrap();
        for fault in 0..4 {
            tree.load(reference, DEPTH, 0).unwrap();
            let mut forged = reference;
            let (mut height, mut start) = (DEPTH, 0);
            match fault {
                0 => forged.hash = commitments(123, 1)[0],
                1 => forged.count -= 1,
                2 => height -= STRIDE,
                _ => start = 1,
            }
            assert!(matches!(
                tree.load(forged, height, start),
                Err(TreePageError::Corrupt)
            ));
            // Failed reference checks do not admit the forged entry.
            assert!(!tree.cache.iter().any(|(id, _)| *id == reference.object));
        }
        tree.load(reference, DEPTH, 0).unwrap();
    }

    #[test]
    fn warm_four_page_witnesses_are_hash_and_io_free_and_cold_derives_once() {
        let directory = Directory::fresh();
        let path = directory.0.join("objects");
        let mut tree = PagedCommitmentTree::create(&path, 4, 256).unwrap();
        let leaves = commitments(0, 256);
        tree.append(&leaves).unwrap();
        let descriptor = tree.descriptor();
        let mut reference = CommitmentTree::default();
        reference.append(&leaves).unwrap();
        let before = tree.work();
        equivalent(&mut tree, &reference, &[0, 127, 255, 127]);
        let mut expected = before;
        expected.cache_hits += 16;
        expected.witnesses += 4;
        assert_eq!(tree.work(), expected);
        let mut cold = PagedCommitmentTree::open(&path, &descriptor, 4, 256).unwrap();
        equivalent(&mut cold, &reference, &[255]);
        assert_eq!(cold.work().orchard_hash_calls, 255 + 3 * 8);
        assert_eq!(cold.work().object_hash_calls, 4);
        assert_eq!(cold.work().pages_read, 4);
        let before = cold.work();
        equivalent(&mut cold, &reference, &[0, 127, 255]);
        let mut expected = before;
        expected.cache_hits += 12;
        expected.witnesses += 3;
        assert_eq!(cold.work(), expected);
    }

    #[test]
    fn cached_snapshot_survives_external_change_but_republication_revalidates() {
        let directory = Directory::fresh();
        let mut tree = PagedCommitmentTree::create(&directory.0.join("objects"), 4, 2).unwrap();
        tree.append(&commitments(0, 2)).unwrap();
        let reference = tree.descriptor().root.unwrap();
        let cached = tree.load(reference, DEPTH, 0).unwrap();
        let page = cached.page.clone();
        let path = tree.path(&reference.object);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&path, b"observed broken immutable object").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let before = tree.work();
        assert!(Arc::ptr_eq(
            &cached,
            &tree.load(reference, DEPTH, 0).unwrap()
        ));
        let mut expected = before;
        expected.cache_hits += 1;
        assert_eq!(tree.work(), expected);
        assert!(matches!(tree.publish(page), Err(TreePageError::Corrupt)));
        assert!(!tree.cache.iter().any(|(id, _)| *id == reference.object));
        assert_eq!(fs::read(path).unwrap(), b"observed broken immutable object");
    }

    #[test]
    fn concurrent_exact_page_publication_preserves_objects_and_checked_cache() {
        let directory = Directory::fresh();
        let path = directory.0.join("objects");
        let first = PagedCommitmentTree::create(&path, 4, 256).unwrap();
        let second =
            PagedCommitmentTree::open(&path, &TreePageDescriptor::empty(), 4, 256).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = [first, second]
            .into_iter()
            .map(|mut tree| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    tree.append(&commitments(0, 256)).unwrap();
                    tree
                })
            })
            .collect();
        let mut trees: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(trees[0].descriptor(), trees[1].descriptor());
        assert_eq!(trees.iter().map(|t| t.work().pages_written).sum::<u64>(), 4);
        assert_eq!(
            trees
                .iter()
                .map(|t| t.work().publication_reuses)
                .sum::<u64>(),
            4
        );
        let mut reference = CommitmentTree::default();
        reference.append(&commitments(0, 256)).unwrap();
        for tree in &mut trees {
            equivalent(tree, &reference, &[0, 127, 255]);
            assert_eq!(tree.cache_pages(), 4);
        }
        assert_eq!(fs::read_dir(&path).unwrap().count(), 4);
    }

    #[test]
    fn cached_level_native_allocation_is_bounded() {
        let page = Page {
            height: 8,
            start: 0,
            count: 256,
            entries: Entries::Leaves(commitments(0, 256)),
        };
        let cached = CachedPage::derive(page, &mut TreePageWork::default()).unwrap();
        let node_size = std::mem::size_of::<MerkleHashOrchard>();
        let added_payload = cached.levels.len() * node_size;
        let added_fixed = std::mem::size_of::<CachedPage>() - std::mem::size_of::<Page>();
        assert_eq!(cached.levels.len(), 255);
        assert_eq!(cached.levels.len(), cached.levels.into_vec().capacity());
        // Arc has two native atomic reference counters. Allocator metadata is
        // implementation-specific and excluded from the native payload figures.
        let arc_header = 2 * std::mem::size_of::<std::sync::atomic::AtomicUsize>();
        // Existing append clones entries then grows them. Exercise the largest
        // one-step growth at the page boundary; it is baseline entry storage,
        // not newly retained hash-level storage.
        let mut children = Vec::with_capacity(FANOUT - 1);
        for i in 0..FANOUT {
            let mut object = [0; 32];
            object[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
            children.push(Reference {
                object,
                hash: commitments(i, 1)[0],
                count: 256,
            });
        }
        let observed_child_capacity = children.capacity();
        let children_page = Page {
            height: 16,
            start: 0,
            count: 65536,
            entries: Entries::Children(children),
        };
        children_page.shape().unwrap();
        let grown = CachedPage::derive(children_page, &mut TreePageWork::default()).unwrap();
        let Entries::Children(children) = &grown.entries else {
            unreachable!()
        };
        assert_eq!(children.capacity(), observed_child_capacity);
        // Current append clones <=256 entries before replacing/extending them;
        // its doubling growth stays within this conservative 512-entry bound.
        let entry_capacity_bound = 2 * FANOUT;
        assert!(observed_child_capacity <= entry_capacity_bound);
        let full_entry_bound = std::mem::size_of::<CachedPage>()
            + entry_capacity_bound * std::mem::size_of::<Reference>()
            + added_payload
            + arc_header;
        let observed_grown_entry = std::mem::size_of::<CachedPage>()
            + observed_child_capacity * std::mem::size_of::<Reference>()
            + added_payload
            + arc_header;
        // Conservative append peak: 64 retained + four recursion-held old Arcs
        // + current derived publisher + collision/reload candidate. Entries may
        // overlap in practice. Construction has one <=256-node scratch buffer.
        let derive_scratch = 256 * node_size;
        let peak_entry_count = MAX_CACHE + 4 + 2;
        let slot = std::mem::size_of::<([u8; 32], Arc<CachedPage>)>();
        // VecDeque may grow its backing allocation beyond the logical 64 slots.
        // Reproduce its push/pop schedule to observe the actual native capacity.
        let mut slots = VecDeque::new();
        for i in 0..MAX_CACHE {
            slots.push_back(i);
        }
        assert!(slots.capacity() <= 2 * MAX_CACHE);
        let cache_slots = slots.capacity() * slot;
        let fixed_handle = std::mem::size_of::<PagedCommitmentTree>();
        // Each of at most four append recursion frames can retain an entries
        // clone or append slice, and a publication frame can retain an encoded
        // page while a collision load has a second bounded raw read buffer.
        let append_entries_scratch = 4 * entry_capacity_bound * std::mem::size_of::<Reference>();
        // Encoding grows geometrically; a changed file can exceed its initial
        // metadata-sized read allocation by one bounded byte before rejection.
        let raw_scratch = 4 * (MAX_PAGE + 1);
        let peak_native_bound = peak_entry_count * full_entry_bound
            + derive_scratch
            + append_entries_scratch
            + raw_scratch
            + cache_slots
            + fixed_handle;
        println!(
            "TREE_CACHE_MEMORY node_bytes={node_size} level_nodes=255 added_payload={added_payload} added_fixed={added_fixed} added_at_capacity={} cached_page_fixed={} arc_header={arc_header} observed_child_capacity={observed_child_capacity} observed_grown_entry={observed_grown_entry} entry_capacity_bound={entry_capacity_bound} entry_native_bound={full_entry_bound} max_entries={MAX_CACHE} conservative_append_peak_entries={peak_entry_count} derive_scratch={derive_scratch} append_entries_scratch={append_entries_scratch} raw_scratch={raw_scratch} cache_slot_bytes={slot} observed_cache_slot_capacity={} cache_slots_bytes={cache_slots} fixed_handle={fixed_handle} conservative_native_peak={peak_native_bound} page_encode_buffer_max={MAX_PAGE}",
            MAX_CACHE * (added_payload + added_fixed),
            std::mem::size_of::<CachedPage>(),
            slots.capacity()
        );
    }

    /// Matched baseline/candidate component harness. All fixtures are disposable,
    /// timings exclude reference checks, and counters include open's root load.
    #[test]
    #[ignore = "explicit matched component measurement; no native ledger state"]
    fn efficiency_tree_component_measurements() {
        use std::time::Instant;
        fn report(
            label: &str,
            sample: usize,
            elapsed: std::time::Duration,
            before: TreePageWork,
            after: TreePageWork,
        ) {
            println!(
                "TREE_COMPONENT label={label} sample={sample} ns={} orchard={} objects={} reads={} writes={} bytes_read={} bytes_written={} hits={} misses={} evictions={} syncs={} witnesses={}",
                elapsed.as_nanos(),
                after.orchard_hash_calls - before.orchard_hash_calls,
                after.object_hash_calls - before.object_hash_calls,
                after.pages_read - before.pages_read,
                after.pages_written - before.pages_written,
                after.bytes_read - before.bytes_read,
                after.bytes_written - before.bytes_written,
                after.cache_hits - before.cache_hits,
                after.cache_misses - before.cache_misses,
                after.cache_evictions - before.cache_evictions,
                after.synchronous_flushes - before.synchronous_flushes,
                after.witnesses - before.witnesses
            );
        }
        let directory = Directory::fresh();
        let path = directory.0.join("measure");
        let leaves = commitments(0, 513);
        let mut tree = PagedCommitmentTree::create(&path, 8, 1024).unwrap();
        tree.append(&leaves).unwrap();
        let descriptor = tree.descriptor();
        let mut reference = CommitmentTree::default();
        reference.append(&leaves).unwrap();
        let expected: Vec<_> = [0, 127, 256, 512]
            .into_iter()
            .map(|p| (p, reference.witness(p).unwrap()))
            .collect();
        let check = |p: u64, witness: &MerklePath| {
            let expected = &expected
                .iter()
                .find(|(position, _)| *position == p)
                .unwrap()
                .1;
            assert_eq!(witness.position(), expected.position());
            assert_eq!(witness.auth_path(), expected.auth_path());
        };
        // Warm-up is explicit and excluded from the measured samples.
        for &(position, _) in &expected {
            check(position, &tree.witness(position).unwrap());
        }
        for label in ["warm_shared", "warm_distinct"] {
            for sample in 0..10 {
                let position = if label == "warm_shared" {
                    [0, 127][sample % 2]
                } else {
                    [0, 256, 512][sample % 3]
                };
                let before = tree.work();
                let started = Instant::now();
                let witness = tree.witness(position).unwrap();
                let elapsed = started.elapsed();
                report(label, sample, elapsed, before, tree.work());
                check(position, &witness);
            }
        }
        for label in ["cold_load", "reopen", "eviction"] {
            for sample in 0..10 {
                let started = Instant::now();
                let mut opened = PagedCommitmentTree::open(
                    &path,
                    &descriptor,
                    if label == "eviction" { 2 } else { 8 },
                    1024,
                )
                .unwrap();
                let witness = opened.witness(256).unwrap();
                let elapsed = started.elapsed();
                report(
                    label,
                    sample,
                    elapsed,
                    TreePageWork::default(),
                    opened.work(),
                );
                check(256, &witness);
                if label == "eviction" {
                    let before = opened.work();
                    let started = Instant::now();
                    let witness = opened.witness(256).unwrap();
                    let elapsed = started.elapsed();
                    report("eviction_repeat", sample, elapsed, before, opened.work());
                    check(256, &witness);
                }
            }
        }
        for count in [3, 256] {
            for sample in 0..10 {
                let path = directory.0.join(format!("append-{count}-{sample}"));
                let mut ordinary = PagedCommitmentTree::create(&path, 4, 1024).unwrap();
                let before = ordinary.work();
                let started = Instant::now();
                ordinary.append(&leaves[..count]).unwrap();
                let witness = ordinary.witness((count - 1) as u64).unwrap();
                let elapsed = started.elapsed();
                report(
                    if count == 3 {
                        "append_witness_small"
                    } else {
                        "append_witness_full"
                    },
                    sample,
                    elapsed,
                    before,
                    ordinary.work(),
                );
                let mut reference = CommitmentTree::default();
                reference.append(&leaves[..count]).unwrap();
                assert_eq!(ordinary.root().unwrap(), reference.root());
                assert_eq!(
                    witness.auth_path(),
                    reference.witness((count - 1) as u64).unwrap().auth_path()
                );
            }
        }
    }

    #[test]
    fn explicit_owner_readonly_preserves_tree_bytes_and_readers() {
        let directory = Directory::fresh();
        let shared = directory.0.join("shared");
        let private = directory.0.join("private");
        let mut shared_tree = PagedCommitmentTree::create(&shared, 4, 8).unwrap();
        let mut private_tree = PagedCommitmentTree::create_observed_with_access(
            &private,
            4,
            8,
            false,
            ReadAccess::OwnerReadOnly,
        )
        .unwrap();
        let leaves = commitments(0, 2);
        shared_tree.append(&leaves).unwrap();
        private_tree.append(&leaves).unwrap();
        assert_eq!(shared_tree.descriptor(), private_tree.descriptor());
        let objects = |directory: &Path, mode| {
            let mut out = std::collections::BTreeMap::new();
            for entry in fs::read_dir(directory).unwrap() {
                let entry = entry.unwrap();
                let metadata = entry.metadata().unwrap();
                assert_eq!(metadata.mode() & 0o777, mode);
                assert_eq!(metadata.nlink(), 1);
                let raw = fs::read(entry.path()).unwrap();
                PagedCommitmentTree::validate_page_encoding(&raw).unwrap();
                out.insert(entry.file_name(), raw);
            }
            assert_eq!(out.len(), 4);
            out
        };
        assert_eq!(objects(&shared, 0o444), objects(&private, 0o400));
        let descriptor = private_tree.descriptor();
        drop(private_tree);
        let mut reopened = PagedCommitmentTree::open(&private, &descriptor, 4, 8).unwrap();
        let mut reference = CommitmentTree::default();
        reference.append(&leaves).unwrap();
        equivalent(&mut reopened, &reference, &[0, 1]);
        assert_eq!(objects(&shared, 0o444), objects(&private, 0o400));
        assert!(PagedCommitmentTree::validate_page_encoding(b"NAMTREE1").is_err());
    }
    #[test]
    #[ignore = "requires an independently captured S17 metadata packet"]
    fn s17_validate_native_page_packet() {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        let uid = unsafe { geteuid() };
        let root = Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17");
        let owned_path = |name| {
            let p = std::env::var_os(name)
                .map(PathBuf::from)
                .unwrap_or_else(|| panic!("TREE_PACKET_ARGUMENT"));
            assert!(
                p.is_absolute()
                    && p.starts_with(root)
                    && p.components()
                        .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
                "TREE_PACKET_SCOPE"
            );
            let parent = p.parent().unwrap_or_else(|| panic!("TREE_PACKET_SCOPE"));
            assert!(
                fs::canonicalize(parent).ok().as_deref() == Some(parent),
                "TREE_PACKET_SCOPE"
            );
            for directory in parent.ancestors().take_while(|p| p.starts_with(root)) {
                let m = fs::symlink_metadata(directory)
                    .unwrap_or_else(|_| panic!("TREE_PACKET_DIRECTORY"));
                assert!(
                    m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700,
                    "TREE_PACKET_DIRECTORY"
                );
            }
            p
        };
        let input = owned_path("CEC_PNDR_S17_TREE_PACKET");
        let output = owned_path("CEC_PNDR_S17_TREE_PROOF");
        let before = fs::symlink_metadata(&input).unwrap_or_else(|_| panic!("TREE_PACKET_INPUT"));
        assert!(
            before.is_file()
                && before.uid() == uid
                && before.nlink() == 1
                && before.mode() & 0o7777 == 0o600
                && (1..=2 * 1024 * 1024).contains(&before.len()),
            "TREE_PACKET_INPUT"
        );
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(0x20000)
            .open(&input)
            .unwrap_or_else(|_| panic!("TREE_PACKET_INPUT"));
        let same = |a: &fs::Metadata, b: &fs::Metadata| {
            a.dev() == b.dev()
                && a.ino() == b.ino()
                && a.uid() == b.uid()
                && a.mode() == b.mode()
                && a.nlink() == b.nlink()
                && a.len() == b.len()
                && a.mtime() == b.mtime()
                && a.mtime_nsec() == b.mtime_nsec()
                && a.ctime() == b.ctime()
                && a.ctime_nsec() == b.ctime_nsec()
        };
        assert!(
            same(
                &before,
                &file
                    .metadata()
                    .unwrap_or_else(|_| panic!("TREE_PACKET_INPUT"))
            ),
            "TREE_PACKET_INPUT"
        );
        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut file)
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut raw)
            .unwrap_or_else(|_| panic!("TREE_PACKET_INPUT"));
        assert!(
            raw.len() as u64 == before.len()
                && same(
                    &before,
                    &file
                        .metadata()
                        .unwrap_or_else(|_| panic!("TREE_PACKET_INPUT"))
                )
                && same(
                    &before,
                    &fs::symlink_metadata(&input).unwrap_or_else(|_| panic!("TREE_PACKET_INPUT"))
                ),
            "TREE_PACKET_INPUT"
        );
        let value: serde_json::Value =
            serde_json::from_slice(&raw).unwrap_or_else(|_| panic!("TREE_PACKET_FORMAT"));
        let mut canonical =
            serde_json::to_vec(&value).unwrap_or_else(|_| panic!("TREE_PACKET_FORMAT"));
        canonical.push(b'\n');
        let fields = |v: &serde_json::Value, names: &[&str]| {
            v.as_object()
                .is_some_and(|o| o.len() == names.len() && names.iter().all(|k| o.contains_key(*k)))
        };
        assert!(
            raw == canonical
                && fields(&value, &["schema", "tree_source_sha256", "objects"])
                && value["schema"] == "S17_TREE_NATIVE_PACKET_V1",
            "TREE_PACKET_FORMAT"
        );
        let source = hex::encode(digest(include_bytes!("tree_pages.rs")));
        assert!(value["tree_source_sha256"] == source, "TREE_PACKET_SOURCE");
        let objects = value["objects"]
            .as_array()
            .unwrap_or_else(|| panic!("TREE_PACKET_FORMAT"));
        assert!((1..=32).contains(&objects.len()), "TREE_PACKET_BOUND");
        let mut seen = BTreeSet::new();
        let mut proofs = Vec::new();
        for object in objects {
            assert!(
                fields(object, &["sha256", "content_hex"]),
                "TREE_PACKET_FORMAT"
            );
            let encoded = object["content_hex"]
                .as_str()
                .unwrap_or_else(|| panic!("TREE_PACKET_FORMAT"));
            assert!(encoded.len() <= 2 * MAX_PAGE, "TREE_PACKET_BOUND");
            let bytes = hex::decode(encoded).unwrap_or_else(|_| panic!("TREE_PACKET_FORMAT"));
            let sha = hex::encode(digest(&bytes));
            assert!(
                hex::encode(&bytes) == encoded
                    && object["sha256"] == sha
                    && seen.insert(sha.clone()),
                "TREE_PACKET_DIGEST"
            );
            assert!(Page::decode(&bytes).is_ok(), "TREE_PACKET_NATIVE_DECODE");
            proofs.push(serde_json::json!({"sha256":sha,"bytes":bytes.len()}));
        }
        let proof = serde_json::json!({"schema":"S17_TREE_NATIVE_PROOF_V1",
            "packet_sha256":hex::encode(digest(&raw)),"tree_source_sha256":source,"objects":proofs});
        let mut encoded =
            serde_json::to_vec(&proof).unwrap_or_else(|_| panic!("TREE_PACKET_OUTPUT"));
        encoded.push(b'\n');
        assert!(encoded.len() <= 16384, "TREE_PACKET_BOUND");
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0x20000)
            .open(&output)
            .unwrap_or_else(|_| panic!("TREE_PACKET_OUTPUT"));
        out.write_all(&encoded)
            .unwrap_or_else(|_| panic!("TREE_PACKET_OUTPUT"));
        out.sync_all()
            .unwrap_or_else(|_| panic!("TREE_PACKET_OUTPUT"));
        File::open(
            output
                .parent()
                .unwrap_or_else(|| panic!("TREE_PACKET_OUTPUT")),
        )
        .and_then(|f| f.sync_all())
        .unwrap_or_else(|_| panic!("TREE_PACKET_OUTPUT"));
        println!("TREE_PACKET_NATIVE_VALIDATION_COMPLETE");
    }
    #[test]
    fn observations_preserve_descriptor_work_and_genuine_witnesses() {
        let directory = Directory::fresh();
        let leaves = commitments(0, 2);
        let mut plain = PagedCommitmentTree::create(&directory.0.join("plain"), 4, 8).unwrap();
        let mut observed =
            PagedCommitmentTree::create_observed(&directory.0.join("observed"), 4, 8, true)
                .unwrap();
        plain.append(&leaves).unwrap();
        observed.append(&leaves).unwrap();
        assert_eq!(plain.observation(), None);
        assert_eq!(plain.descriptor().encode(), observed.descriptor().encode());
        assert_eq!(plain.work(), observed.work());
        let mut reference = CommitmentTree::default();
        reference.append(&leaves).unwrap();
        equivalent(&mut observed, &reference, &[0, 1]);
        let observation = observed.observation().unwrap();
        assert_eq!(
            observation.publication_write.calls,
            observed.work().pages_written
        );
        assert_eq!(observation.publication_write.failures, 0);
        // Four newly published pages derive once; warm witnesses derive nothing.
        assert_eq!(observation.orchard_compute.calls, 4);
        // NAM hashes greatly outnumber page-level observations.
        assert!(observed.work().orchard_hash_calls > observation.orchard_compute.calls);
        assert_eq!(
            observation.file_sync.calls,
            observed.work().file_flush_attempts
        );
        assert_eq!(
            observation.directory_sync.calls,
            observed.work().directory_flush_attempts
        );
    }
    #[test]
    fn observation_reimport_reuses_bytes_but_recomputes_and_syncs() {
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let leaves = commitments(0, 2);
        let mut first = PagedCommitmentTree::create(&objects, 4, 8).unwrap();
        first.append(&leaves).unwrap();
        let expected = first.descriptor();
        drop(first);
        let mut second =
            PagedCommitmentTree::rebuild_empty_reusing_objects_observed(&objects, 4, 8, true)
                .unwrap();
        second.append(&leaves).unwrap();
        assert_eq!(second.descriptor(), expected);
        assert_eq!(second.work().pages_written, 0);
        assert_eq!(second.work().publication_reuses, 4);
        assert_eq!(second.work().file_flushes, 4);
        assert!(second.observation().unwrap().orchard_compute.calls > 0);
    }
    #[test]
    fn observations_count_failure_and_preserve_unselected_descriptor() {
        let directory = Directory::fresh();
        let mut tree =
            PagedCommitmentTree::create_observed(&directory.0.join("objects"), 4, 8, true).unwrap();
        tree.fail_next_directory_sync = true;
        assert!(matches!(
            tree.append(&commitments(0, 2)),
            Err(TreePageError::Io(_))
        ));
        assert!(tree.is_empty());
        let observation = tree.observation().unwrap();
        assert_eq!(observation.directory_sync.failures, 1);
        assert_eq!(observation.publication_write.failures, 1);
        assert_eq!(observation.publication_write.successes, 0);
        assert_eq!(observation.publication_write.incomplete, 0);
        assert_eq!(
            tree.work().directory_flush_attempts,
            tree.work().directory_flushes + 1
        );
    }
    #[test]
    fn observation_aggregate_excludes_nested_time_and_marks_omitted_tail() {
        let observations: Observations = Default::default();
        let mut parent = ObservationGuard::new(&observations, ObservationStage::PublicationWrite);
        let mut child = ObservationGuard::new(&observations, ObservationStage::EncodeValidate);
        child.success = Some(true);
        drop(child);
        parent.success = Some(true);
        drop(parent);
        drop(ObservationGuard::new(
            &observations,
            ObservationStage::LookupRead,
        ));
        let result = *observations.lock().unwrap();
        assert_eq!(
            result.publication_write.wall_ns,
            result.publication_write.exclusive_ns + result.encode_validate.wall_ns
        );
        assert_eq!(result.lookup_read.incomplete, 1);
        assert_eq!(result.lookup_read.successes, 0);
        assert_eq!(result.lookup_read.failures, 0);
        // Storage is fixed, independent of leaves or number of operations.
        assert_eq!(
            std::mem::size_of::<TreePageObservation>(),
            6 * std::mem::size_of::<TreePageSpan>()
        );
    }
    #[test]
    fn explicit_cold_rebuild_reuses_complete_unselected_objects_from_empty() {
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let leaves = commitments(0, 257);
        let mut first = PagedCommitmentTree::create(&objects, 4, MAX_PAGED_APPEND).unwrap();
        first.append(&leaves).unwrap();
        let expected = first.descriptor();
        first.append(&commitments(257, 17)).unwrap();
        let unselected = first.descriptor();
        let unselected_path = first.path(&unselected.root.unwrap().object);
        let unselected_bytes = fs::read(&unselected_path).unwrap();
        drop(first);
        assert!(PagedCommitmentTree::create(&objects, 4, MAX_PAGED_APPEND).is_err());
        let mut rebuilt =
            PagedCommitmentTree::rebuild_empty_reusing_objects(&objects, 4, MAX_PAGED_APPEND)
                .unwrap();
        assert!(rebuilt.is_empty());
        assert_eq!(rebuilt.root().unwrap(), CommitmentTree::default().root());
        rebuilt.append(&leaves).unwrap();
        assert_eq!(rebuilt.descriptor(), expected);
        assert_eq!(rebuilt.work().pages_written, 0);
        assert!(rebuilt.work().pages_read > 0);
        let mut reference = CommitmentTree::default();
        reference.append(&leaves).unwrap();
        equivalent(&mut rebuilt, &reference, &[0, 255, 256]);
        assert_eq!(fs::read(&unselected_path).unwrap(), unselected_bytes);
    }
    #[test]
    fn cold_rebuild_creates_missing_store_and_rejects_directory_symlink() {
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let tree = PagedCommitmentTree::rebuild_empty_reusing_objects(&objects, 1, 1).unwrap();
        assert!(tree.is_empty());
        assert_eq!(tree.work().directory_flushes, 2);
        let alias = directory.0.join("alias");
        std::os::unix::fs::symlink(&objects, &alias).unwrap();
        assert!(matches!(
            PagedCommitmentTree::rebuild_empty_reusing_objects(&alias, 1, 1),
            Err(TreePageError::UnsafePath)
        ));
    }
    #[test]
    fn cold_rebuild_refuses_broken_matching_immutable_object_without_replacing_it() {
        for fault in 0..3 {
            let directory = Directory::fresh();
            let objects = directory.0.join("objects");
            let leaves = commitments(0, 2);
            let mut first = PagedCommitmentTree::create(&objects, 2, 8).unwrap();
            first.append(&leaves).unwrap();
            let path = first.path(&first.descriptor().root.unwrap().object);
            let original = fs::read(&path).unwrap();
            drop(first);
            match fault {
                0 => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                    fs::write(&path, b"broken object under matching digest filename").unwrap();
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
                }
                1 => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
                _ => {
                    let target = directory.0.join("matching-bytes");
                    fs::write(&target, &original).unwrap();
                    fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).unwrap();
                    fs::remove_file(&path).unwrap();
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                }
            }
            let before = fs::symlink_metadata(&path).unwrap();
            let mut rebuilt =
                PagedCommitmentTree::rebuild_empty_reusing_objects(&objects, 2, 8).unwrap();
            let failure = rebuilt.append(&leaves);
            if fault == 0 {
                assert!(matches!(failure, Err(TreePageError::Corrupt)));
                assert_eq!(
                    fs::read(&path).unwrap(),
                    b"broken object under matching digest filename"
                );
            } else {
                assert!(matches!(failure, Err(TreePageError::UnsafePath)));
            }
            assert!(rebuilt.is_empty());
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), before.ino());
        }
    }
    #[test]
    fn boundaries_reopen_suffix_empty_and_original_snapshot_equivalence() {
        let directory = Directory::fresh();
        let mut tree =
            PagedCommitmentTree::create(&directory.0.join("objects"), 4, MAX_PAGED_APPEND).unwrap();
        let mut reference = CommitmentTree::default();
        assert_eq!(tree.root().unwrap(), reference.root());
        let initial_work = tree.work();
        tree.append(&[]).unwrap();
        assert_eq!(tree.work(), initial_work);
        for count in [1, 254, 1, 1, 255, 1, 257] {
            let leaves = commitments(reference.len() as usize, count);
            tree.append(&leaves).unwrap();
            reference.append(&leaves).unwrap();
            equivalent(
                &mut tree,
                &reference,
                &[0, reference.len() / 2, reference.len() - 1],
            );
            let descriptor = tree.descriptor();
            let encoded = descriptor.encode();
            assert_eq!(TreePageDescriptor::decode(&encoded).unwrap(), descriptor);
            tree = PagedCommitmentTree::open(
                &directory.0.join("objects"),
                &descriptor,
                4,
                MAX_PAGED_APPEND,
            )
            .unwrap();
            equivalent(&mut tree, &reference, &[0, reference.len() - 1]);
            assert!(tree.cache_pages() <= 4);
        }
        let old = tree.descriptor();
        let old_reference = reference.clone();
        let leaves = commitments(reference.len() as usize, 17);
        tree.append(&leaves).unwrap();
        reference.append(&leaves).unwrap();
        let mut old_tree =
            PagedCommitmentTree::open(&directory.0.join("objects"), &old, 1, MAX_PAGED_APPEND)
                .unwrap();
        equivalent(&mut old_tree, &old_reference, &[0, old_reference.len() - 1]);
        equivalent(&mut tree, &reference, &[reference.len() - 1]);
    }
    #[test]
    fn second_tier_boundary_and_bounded_historical_access() {
        let directory = Directory::fresh();
        let mut tree =
            PagedCommitmentTree::create(&directory.0.join("objects"), 8, MAX_PAGED_APPEND).unwrap();
        let mut reference = CommitmentTree::default();
        for start in (0..65536).step_by(MAX_PAGED_APPEND) {
            let leaves = commitments(start, MAX_PAGED_APPEND);
            tree.append(&leaves).unwrap();
            reference.append(&leaves).unwrap();
        }
        let leaves = commitments(65536, 1);
        tree.append(&leaves).unwrap();
        reference.append(&leaves).unwrap();
        let descriptor = tree.descriptor();
        tree = PagedCommitmentTree::open(
            &directory.0.join("objects"),
            &descriptor,
            4,
            MAX_PAGED_APPEND,
        )
        .unwrap();
        let before = tree.work();
        equivalent(&mut tree, &reference, &[0, 255, 256, 65535, 65536]);
        let after = tree.work();
        assert!(after.pages_read - before.pages_read <= 20);
        assert!(tree.cache_pages() <= 4);
        assert!(after.bytes_read - before.bytes_read <= 20 * MAX_PAGE as u64);
        assert!(after.orchard_hash_calls > before.orchard_hash_calls);
    }
    #[test]
    fn final_directory_sync_failure_then_exact_retry_rebinds_original_object() {
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let mut tree = PagedCommitmentTree::create(&objects, 4, MAX_PAGED_APPEND).unwrap();
        let original = tree.descriptor();
        let before = tree.work();
        let leaves = commitments(0, 2);
        tree.fail_next_directory_sync = true;
        assert!(matches!(tree.append(&leaves), Err(TreePageError::Io(_))));
        assert_eq!(tree.descriptor(), original);
        let failed = tree.work();
        assert_eq!(failed.pages_written - before.pages_written, 1);
        assert_eq!(
            failed.directory_flush_attempts - before.directory_flush_attempts,
            1
        );
        assert_eq!(failed.directory_flushes, before.directory_flushes);
        tree.append(&leaves).unwrap();
        let retried = tree.work();
        // The original leaf page was reused, and its formerly failed directory
        // bind was flushed again before the three new ancestor objects.
        assert_eq!(retried.pages_written - before.pages_written, 4);
        assert_eq!(retried.directory_flushes - before.directory_flushes, 4);
        assert_eq!(
            retried.directory_flush_attempts - before.directory_flush_attempts,
            5
        );
        let mut reference = CommitmentTree::default();
        reference.append(&leaves).unwrap();
        equivalent(&mut tree, &reference, &[0, 1]);
        let mut reopened =
            PagedCommitmentTree::open(&objects, &tree.descriptor(), 4, MAX_PAGED_APPEND).unwrap();
        equivalent(&mut reopened, &reference, &[0, 1]);
        assert!(fs::read_dir(&objects).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".pending")
        }));
    }
    #[test]
    fn create_flushes_new_directory_and_parent_name_binding() {
        let directory = Directory::fresh();
        let tree = PagedCommitmentTree::create(&directory.0.join("objects"), 1, 1).unwrap();
        assert_eq!(tree.work().directory_flush_attempts, 2);
        assert_eq!(tree.work().directory_flushes, 2);
        assert_eq!(tree.work().synchronous_flushes, 2);
    }
    #[test]
    fn strict_page_codec_rejects_unknown_height_trailing_wrong_position_and_duplicate_child() {
        let valid = Page {
            height: 8,
            start: 0,
            count: 1,
            entries: Entries::Leaves(commitments(0, 1)),
        }
        .encode()
        .unwrap();
        for (index, value) in [(8, 9), (9, 1), (17, 2)] {
            let mut altered = valid.clone();
            altered[index] = value;
            assert!(Page::decode(&altered).is_err());
        }
        let mut trailing = valid;
        trailing.push(0);
        assert!(Page::decode(&trailing).is_err());
        let r = Reference {
            object: [1; 32],
            hash: commitments(0, 1)[0],
            count: 256,
        };
        let duplicate = Page {
            height: 16,
            start: 0,
            count: 512,
            entries: Entries::Children(vec![r, r]),
        };
        assert!(matches!(duplicate.encode(), Err(TreePageError::Corrupt)));
    }
    #[test]
    fn capacity_arithmetic_refuses_overflow_without_a_sparse_tree_claim() {
        assert_eq!(checked_append_len(CAPACITY - 1, 1).unwrap(), CAPACITY);
        assert_eq!(checked_append_len(CAPACITY, 0).unwrap(), CAPACITY);
        assert!(matches!(
            checked_append_len(CAPACITY, 1),
            Err(TreePageError::TreeFull)
        ));
        assert!(matches!(
            checked_append_len(u64::MAX, 1),
            Err(TreePageError::TreeFull)
        ));
    }
    #[test]
    fn malformed_batch_limits_and_invalid_position_preserve_selected_descriptor() {
        let directory = Directory::fresh();
        let mut tree = PagedCommitmentTree::create(&directory.0.join("objects"), 2, 2).unwrap();
        tree.append(&commitments(0, 1)).unwrap();
        let old = tree.descriptor();
        let work = tree.work();
        assert!(matches!(
            tree.append(&[[0xff; 32]]),
            Err(TreePageError::Commitment)
        ));
        assert!(matches!(
            tree.append(&commitments(1, 3)),
            Err(TreePageError::Limit)
        ));
        assert_eq!(tree.descriptor(), old);
        assert_eq!(tree.work(), work);
        assert!(matches!(tree.witness(1), Err(TreePageError::Position)));
        let mut malformed = old.encode();
        malformed.push(0);
        assert!(matches!(
            TreePageDescriptor::decode(&malformed),
            Err(TreePageError::Corrupt)
        ));
        let mut wrong_root = old.clone();
        wrong_root.root.as_mut().unwrap().hash = commitments(123, 1)[0];
        assert!(matches!(
            PagedCommitmentTree::open(&directory.0.join("objects"), &wrong_root, 2, 2),
            Err(TreePageError::Corrupt)
        ));
    }
    #[test]
    fn corrupt_missing_and_symlink_pages_are_distinct_from_io() {
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let mut tree = PagedCommitmentTree::create(&objects, 2, 8).unwrap();
        tree.append(&commitments(0, 2)).unwrap();
        let descriptor = tree.descriptor();
        let root = descriptor.root.unwrap();
        let path = tree.path(&root.object);
        let original = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut corrupt = original.clone();
        corrupt[HEADER] ^= 1;
        fs::write(&path, &corrupt).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(matches!(
            PagedCommitmentTree::open(&objects, &descriptor, 2, 8),
            Err(TreePageError::Corrupt)
        ));
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            PagedCommitmentTree::open(&objects, &descriptor, 2, 8),
            Err(TreePageError::MissingPage)
        ));
        std::os::unix::fs::symlink(directory.0.join("absent"), &path).unwrap();
        assert!(matches!(
            PagedCommitmentTree::open(&objects, &descriptor, 2, 8),
            Err(TreePageError::UnsafePath)
        ));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            PagedCommitmentTree::open(&objects, &descriptor, 2, 8),
            Err(TreePageError::UnsafePath)
        ));
        assert!(matches!(
            PagedCommitmentTree::open(&directory.0.join("missing-store"), &descriptor, 2, 8),
            Err(TreePageError::Io(_))
        ));
    }
    #[test]
    fn omitted_child_and_substituted_positions_are_rejected_at_actual_read() {
        let directory = Directory::fresh();
        let objects = directory.0.join("objects");
        let mut tree = PagedCommitmentTree::create(&objects, 2, MAX_PAGED_APPEND).unwrap();
        tree.append(&commitments(0, 257)).unwrap();
        let descriptor = tree.descriptor();
        let root = descriptor.root.unwrap();
        let page = tree.load(root, 32, 0).unwrap();
        let Entries::Children(children) = &page.entries else {
            panic!("directory required")
        };
        let child = children[0];
        fs::remove_file(tree.path(&child.object)).unwrap();
        let mut reopened =
            PagedCommitmentTree::open(&objects, &descriptor, 1, MAX_PAGED_APPEND).unwrap();
        assert!(matches!(
            reopened.witness(0),
            Err(TreePageError::MissingPage)
        ));
        assert!(matches!(
            tree.load(root, 32, 1),
            Err(TreePageError::Corrupt)
        ));
    }
}
